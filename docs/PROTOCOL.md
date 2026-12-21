# Mirage v1 Wire Protocol Specification

## 1. Overview & Threat Model

Mirage v1 is a custom TCP/UDP proxy protocol designed for:
- **High wire randomness** (AEAD ciphertext, zero cleartext lengths, encrypted ephemeral DH public keys).
- **Irregular traffic patterns** (per-session stochastic morphing profile, aggressive early-flight TLS-in-TLS de-correlation, optional micro-jitter and cover chaff, tapering to high-throughput bulk framing).
- **Active-probe resistance** (timestamp window, bounded replay cache, anti-length-oracle handshake parsing, verbatim decoy TCP splicing, semaphore-capped silent-drain tarpit, and silent-drop UDP).
- **Dual native transport with failover** (native obfuscated TCP + native 0-RTT UDP, with automatic `UDP_OVER_TCP` failover).

### Forward Secrecy Scope
- **TCP & UDP-over-TCP**: 1-RTT forward secrecy via ephemeral `X25519` ECDH (`PSK || X25519(c_eph, s_eph) || transcript`). Both ephemeral public keys are AEAD-encrypted under `PSK + salt` to defeat Curve25519 algebraic distinguishers.
- **Native UDP**: 0-RTT per-datagram `XChaCha20Poly1305` keyed with hourly epoch keys derived from `PSK`. Eliminates fingerprintable UDP handshake packets at the trade-off of relying on PSK secrecy rather than ephemeral DH. Set `udp_mode = "over_tcp"` if forward secrecy is also required for UDP.

---

## 2. Cryptographic Primitives & Key Schedule

All keys are 32 bytes derived via `blake3::derive_key(context, ikm)`:

| Key | Context String | Input Key Material (IKM) |
|---|---|---|
| TCP Client Header Key | `"mirage-v1-tcp-client-hdr"` | `PSK \|\| client_salt[16]` |
| TCP Client Body Key | `"mirage-v1-tcp-client-body"` | `PSK \|\| client_salt[16]` |
| TCP Server Init Key | `"mirage-v1-tcp-server-hdr"` | `PSK \|\| client_salt[16] \|\| server_salt[16]` |
| TCP Session Master | `"mirage-v1-session-master"` | `PSK \|\| x25519_shared[32] \|\| blake3(client_salt \|\| server_salt \|\| c_eph_pub \|\| s_eph_pub)` |
| TCP Direction Keys | `"mirage-v1-{c2s,s2c}-{data,len}"` | `master[32]` |
| TCP Key Ratchet | `"mirage-v1-rekey-{data,len}"` | previous direction key (every `2^20` frames) |
| Native UDP Epoch Key | `"mirage-v1-udp-epoch"` | `PSK \|\| (unix_ts / 3600).to_be_bytes()` |

Ciphers:
- **TCP**: `ChaCha20Poly1305` (96-bit nonce `[0,0,0,0, seq_be_8]`).
- **Native UDP**: `XChaCha20Poly1305` (192-bit CSPRNG nonce).
- **X25519**: Enforces `shared.was_contributory() == true` to reject low-order points.

---

## 3. TCP Inner Wire Formats

### `ClientInit` (bounded `<= 2048 B` wire)
```
client_salt[16] || enc_hdr[48] || enc_body[body_len + 16]
```
- `enc_hdr = ChaCha20Poly1305(hdr_key, nonce=0, aad=camouflage_aad, pt=hdr[32])`
  - `hdr`: `version(1)=0x01 || flags(1) [0x01=TCP, 0x02=UoT] || timestamp(8 BE) || body_len(2 BE, <=1024) || pad_len(2 BE, <=512) || rand(18)`
- `enc_body = ChaCha20Poly1305(body_key, nonce=1, aad=client_salt||enc_hdr, pt=body[body_len])`
  - `body`: `c_eph_pub[32] || target_addr || random_pad[pad_len]`
- `target_addr`: `0x00` (None), `0x01 + IPv4[4] + port[2]`, `0x03 + len[1] + domain + port[2]`, `0x04 + IPv6[16] + port[2]`.

### `ServerInit`
```
server_salt[16] || enc_srv_hdr[56] || enc_srv_pad[pad_len + 16]
```
- `enc_srv_hdr = ChaCha20Poly1305(srv_key, nonce=0, aad=client_salt||server_salt, pt=srv_hdr[40])`
  - `srv_hdr`: `s_eph_pub[32] || pad_len(2 BE, 16..=256) || status(1)=0x00 || rand(5)`
- `enc_srv_pad = ChaCha20Poly1305(srv_key, nonce=1, aad=enc_srv_hdr, pt=random_pad[pad_len])`

### Data Frames (per-direction monotonic `seq: u64`, auto-rekey at `2^20`)
```
enc_len[21] || enc_body[payload_len + pad_len + 16]
```
- `enc_len = ChaCha20Poly1305(len_key, nonce=seq, aad="", pt=frame_type(1) || payload_len(2 BE, <=16384) || pad_len(2 BE, <=1024))`
- `frame_type`: `0x01` Data, `0x02` UdpOverTcp (`session_id[8] || target_addr || payload`), `0x03` Chaff (silently skipped), `0x04` Close (half-close).
- `enc_body = ChaCha20Poly1305(data_key, nonce=seq, aad=enc_len, pt=payload || random_pad)`

---

## 4. Wire Camouflage Modes

1. **`none`**: Raw Mirage wire bytes (~7.99 bits/byte Shannon entropy). `camouflage_aad = ""`.
2. **`printable`**: Prepends 24 fresh CSPRNG printable ASCII bytes (`0x21..=0x7E`) to `ClientInit`, authenticated as `camouflage_aad`. Satisfies entropy-detector printable exemptions (GFW USENIX '23 Ex2 & Ex4).
3. **`tls` (default)**:
   - Wraps `ClientInit` in a syntactically valid TLS 1.3 `ClientHello` (`0x16 0x03 0x01`):
     - `inner[0..32]` → `client_random`
     - `inner[32..64]` → `legacy_session_id`
     - `inner[64..96]` → `key_share` (`x25519` 32B)
     - `inner[96..]` → `session_ticket` extension
     - `server_name` (SNI) bound into `camouflage_aad = "mirage-tls-ch:" || sni`.
     - Optional random `padding` extension (`0..=32 B`).
   - Wraps `ServerInit` in TLS 1.3 `ServerHello` (`0x16 0x03 0x03`, echoing `client_session_id`) + `ChangeCipherSpec` (`0x14 0x03 0x03 0x00 0x01 0x01`) + `ApplicationData` (`0x17 0x03 0x03`).
   - Wraps subsequent frames in 5-byte TLS `ApplicationData` record headers (`0x17 0x03 0x03 <len_be16>`).

---

## 5. Native UDP Wire Format

```
nonce[24] || XChaCha20Poly1305(udp_epoch_key, nonce, aad="", pt)
```
- `pt`: `direction(1) [0x01=C2S, 0x02=S2C, 0x03=Chaff] || session_id(8 BE) || seq(8 BE) || timestamp(8 BE) || target_addr || payload_len(2 BE) || payload || random_pad`
- Total wire size clamped to `udp_max_wire_size` (default `1280 B`) to avoid IP fragmentation.
- Server checks current and boundary (`±1`) hourly epoch keys within `±max_clock_skew_secs`, commits 24-byte nonces to the `ReplayCache` only after authentication succeeds, enforces a 2048-bit per-session `SlidingWindow`, and silently drops invalid/replayed datagrams (0 bytes returned).

---

## 6. Stochastic Traffic Morphing

Each TCP writer samples an independent `SessionMorphProfile` per connection:
- **Early flight (`0..K`, `K ∈ [early_frames_min, early_frames_max]`)**: irregular chunk splitting (`early_chunk_min..=early_chunk_cap`), wide random padding (`early_pad_min..=early_pad_max`), optional micro-jitter (`0..=jitter_max_ms`), and probabilistic `Chaff` frames.
- **Bulk phase (`>= K`)**: tapers to large chunks (`bulk_chunk_min..=bulk_chunk_max`) and small padding (`0..=bulk_pad_max`, `< 2%` overhead).

---

## 7. Active-Probe & Replay Defense

- **TCP**: Every byte read during handshake is accumulated in `peek_buf`.
  - In `tls` mode, non-TLS prefixes fail in 0ms and splice immediately to `fallback_addr`. Real TLS ClientHellos read the exact TLS record length, fail AEAD verification, and splice verbatim to `fallback_addr` so the prober completes a real TLS handshake with the decoy.
  - In `none`/`printable` modes, partial reads wait a randomized `250..=500ms` deadline before splicing to `fallback_addr`.
  - Replayed `client_salt` values and expired timestamps fail identically and splice verbatim to `fallback_addr`.
  - When `fallback_addr` is unset or unreachable, the server drains a CSPRNG budget (`1024..=16384 B`), holds `2..=10s`, and closes (semaphore-capped at `max_probe_tasks`).
- **UDP**: All failures result in silent drop (0 bytes emitted).
- **SSRF Guard**: Server refuses dialing loopback, RFC1918, link-local, CGNAT, multicast, broadcast, documentation, and IPv6 ULA targets unless `allow_private_targets = true`.

---

## 8. Official `mirage://` Share URI Scheme

```
mirage://<base64url_psk>@<host>:<port>?camo=<tls|printable|none>&sni=<domain>&udp=<auto|native|over_tcp>[&udp_port=<port>][#<tag>]
```

- IPv6 hosts are bracketed (`[2001:db8::1]:443`).
- `psk` is a 32-byte key encoded with unpadded URL-safe Base64 (43 chars).
- `udp_port` is omitted when equal to `<port>`.
- Supported natively by `mirage export --format uri`, `mirage import <uri>`, Go SDK `mirage.ParseURI`, and C-ABI `mirage_client_new_from_uri`.

