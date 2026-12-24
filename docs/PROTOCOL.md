# Mirage v2 Wire Protocol Specification

## 1. Overview & Threat Model

Mirage v2 is a custom TCP/UDP proxy protocol designed for:
- **High wire randomness** (AEAD ciphertext, zero cleartext lengths, encrypted ephemeral DH public keys).
- **Hardware-accelerated throughput** (auto-negotiated `AES-256-GCM` with `ChaCha20Poly1305` fallback, single-AEAD TLS 1.3-style framing, C2SP `XAES-256-GCM` native UDP, session-seeded shaping PRNG, zero-filled encrypted padding, and bulk frame batching).
- **Irregular traffic patterns** (per-session stochastic morphing profile, aggressive early-flight TLS-in-TLS de-correlation, optional micro-jitter and cover chaff, tapering to high-throughput bulk framing).
- **Active-probe resistance** (timestamp window, bounded replay cache, anti-length-oracle handshake parsing, verbatim decoy TCP splicing, semaphore-capped silent-drain tarpit, and silent-drop UDP).
- **Dual native transport with failover** (native obfuscated TCP + native 0-RTT UDP, with automatic `UDP_OVER_TCP` failover).

### Forward Secrecy Scope
- **TCP & UDP-over-TCP**: 1-RTT forward secrecy via ephemeral `X25519` ECDH (`PSK || X25519(c_eph, s_eph) || transcript`). Both ephemeral public keys are AEAD-encrypted under `PSK + salt` to defeat Curve25519 algebraic distinguishers.
- **Native UDP**: 0-RTT per-datagram `XAES-256-GCM` keyed with hourly epoch keys derived from `PSK`. Eliminates fingerprintable UDP handshake packets at the trade-off of relying on PSK secrecy rather than ephemeral DH. Set `udp_mode = "over_tcp"` if forward secrecy is also required for UDP.

---

## 2. Cryptographic Primitives & Key Schedule

All keys are 32 bytes derived via `blake3::derive_key(context, ikm)`:

| Key | Context String | Input Key Material (IKM) |
|---|---|---|
| TCP Client Header Key | `"mirage-v2-tcp-client-hdr"` | `PSK \|\| client_salt[16]` |
| TCP Client Body Key | `"mirage-v2-tcp-client-body"` | `PSK \|\| client_salt[16]` |
| TCP Server Init Key | `"mirage-v2-tcp-server-hdr"` | `PSK \|\| client_salt[16] \|\| server_salt[16]` |
| TCP Session Master | `"mirage-v2-session-master"` | `PSK \|\| x25519_shared[32] \|\| blake3(client_salt \|\| server_salt \|\| c_eph_pub \|\| s_eph_pub \|\| version[1] \|\| chosen_cipher[1])` |
| TCP Direction Keys | `"mirage-v2-{c2s,s2c}-{data,len}"` | `master[32]` |
| TCP Key Ratchet | `"mirage-v2-rekey-{data,len}"` | previous direction key (every `2^20` frames) |
| Native UDP Epoch Key | `"mirage-v2-udp-epoch"` | `PSK \|\| (unix_ts / 3600).to_be_bytes()` |

Ciphers:
- **TCP Handshake Envelope (`ClientInit` / `ServerInit`)**: `ChaCha20Poly1305` (96-bit nonce `[0,0,0,0, seq_be_8]`).
- **TCP Data Frames**: Negotiated suite (96-bit nonce `[0,0,0,0, seq_be_8]`):
  - `0x01`: `AES-256-GCM` (bit `1 << 0`) — preferred when both peers report hardware AES + carryless-multiply (`AES-NI`/`PCLMULQDQ` on x86/x86_64, `AES`/`PMULL` on AArch64).
  - `0x02`: `ChaCha20Poly1305` (bit `1 << 1`) — fallback for devices without hardware AES or when pinned locally via `cipher = "chacha20poly1305"`.
- **Native UDP**: C2SP `XAES-256-GCM` (192-bit CSPRNG nonce).
- **X25519**: Enforces `shared.was_contributory() == true` to reject low-order points.

---

## 3. TCP Inner Wire Formats

### `ClientInit` (bounded `<= 2048 B` wire)
```
client_salt[16] || enc_hdr[48] || enc_body[body_len + 16]
```
- `enc_hdr = ChaCha20Poly1305(hdr_key, nonce=0, aad=camouflage_aad, pt=hdr[32])`
  - `hdr`: `version(1)=0x02 || flags(1) [0x01=TCP, 0x02=UoT, 0x03=PooledTCP, 0x04=Mux] || timestamp(8 BE) || body_len(2 BE, <=1024) || pad_len(2 BE, <=512) || cipher_offer(1 bitmask) || cipher_prefer(1) || rand(16)`
  - `cipher_offer` must contain the bit corresponding to `cipher_prefer`.
- `enc_body = ChaCha20Poly1305(body_key, nonce=1, aad=client_salt||enc_hdr, pt=body[body_len])`
  - `body`: `c_eph_pub[32] || target_addr || pad[pad_len]` (padding is zero-filled before AEAD encryption).
- `target_addr`: `0x00` (None), `0x01 + IPv4[4] + port[2]`, `0x03 + len[1] + domain + port[2]`, `0x04 + IPv6[16] + port[2]`.
- Mirage v2 servers reject v1 (`0x01`) handshakes cleanly and splice them as probes.

### `ServerInit`
```
server_salt[16] || enc_srv_hdr[56] || enc_srv_pad[pad_len + 16]
```
- `enc_srv_hdr = ChaCha20Poly1305(srv_key, nonce=0, aad=client_salt||server_salt, pt=srv_hdr[40])`
  - `srv_hdr`: `s_eph_pub[32] || pad_len(2 BE, 16..=256) || status(1)=0x00 || chosen_cipher(1) || rand(4)`
  - `chosen_cipher` must be present in `client_offer`; both peers bind `[0x02, chosen_cipher]` into the transcript hash.
- `enc_srv_pad = ChaCha20Poly1305(srv_key, nonce=1, aad=enc_srv_hdr, pt=pad[pad_len])`

### Data Frames (per-direction monotonic `seq: u64`, auto-rekey at `2^20`)

`frame_type`: `0x01` Data, `0x02` UdpOverTcp (`session_id[8] || target_addr || payload`), `0x03` Chaff (silently skipped; resets idle keepalive timer on `FLAG_MUX`), `0x04` Close (half-close / graceful mux close), `0x05` Connect (`target_addr`, pooled TCP), `0x06` MuxOpen, `0x07` MuxData, `0x08` MuxFin, `0x09` MuxReset, `0x0A` MuxWindowUpdate.

**`tls` mode (single-AEAD RFC 8446-style record framing):**
```
tls_hdr[5] (0x17 0x03 0x03 <rec_len_be16>) || AEAD(data_key, nonce=seq, aad=tls_hdr, pt)
```
- `pt`: `frame_type(1) || payload_len(2 BE, <=16384) || pad_len(2 BE, <=1024) || payload || pad` (padding zero-filled before AEAD).
- Receivers verify `21 <= rec_len <= 17429` before decryption, and verify `payload_len <= 16384`, `pad_len <= 1024`, and `5 + payload_len + pad_len == len(pt)` after authentication.

**`none` and `printable` modes (2-step authenticated length prefix):**
```
enc_len[21] || enc_body[payload_len + pad_len + 16]
```
- `enc_len = AEAD(len_key, nonce=seq, aad="", pt=frame_type(1) || payload_len(2 BE, <=16384) || pad_len(2 BE, <=1024))`
- `enc_body = AEAD(data_key, nonce=seq, aad=enc_len, pt=payload || pad)`
- Preserves resistance against active-probing length-oracle attacks on raw unframed TCP streams.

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
   - Wraps subsequent frames in 5-byte TLS `ApplicationData` record headers (`0x17 0x03 0x03 <len_be16>`) bound as AEAD AAD.

---

## 5. Native UDP Wire Format

```
nonce[24] || XAES-256-GCM(udp_epoch_key, nonce, aad="", pt)
```
- `pt`: `direction(1) [0x01=C2S, 0x02=S2C, 0x03=Chaff] || session_id(8 BE) || seq(8 BE) || timestamp(8 BE) || target_addr || payload_len(2 BE) || payload || pad` (padding zero-filled before encryption; nonce + pad length seed drawn from a single 26-byte OS CSPRNG read).
- Total wire size clamped to `udp_max_wire_size` (default `1280 B`) to avoid IP fragmentation.
- Server checks current and boundary (`±1`) hourly epoch keys within `±max_clock_skew_secs`, commits 24-byte nonces to the `ReplayCache` only after authentication succeeds, enforces a 2048-bit per-session `SlidingWindow`, and silently drops invalid/replayed datagrams (0 bytes returned).

---

## 6. Stochastic Traffic Morphing

Each TCP writer samples an independent `SessionMorphProfile` per connection backed by a session-seeded CSPRNG (`BLAKE3-XOF` in Rust, `ChaCha8` in Go) so framing makes zero per-frame OS randomness syscalls:
- **Early flight (`0..K`, `K ∈ [early_frames_min, early_frames_max]`)**: irregular chunk splitting (`early_chunk_min..=early_chunk_cap`, guaranteeing inner TLS ClientHello `>= 256 B` splits across `>= 2` frames), wide padding (`early_pad_min..=early_pad_max`), optional micro-jitter (`0..=jitter_max_ms`), per-frame flush, and probabilistic `Chaff` frames.
- **Bulk phase (`>= K`)**: tapers to large chunks (`bulk_chunk_min..=bulk_chunk_max`) and small padding (`0..=bulk_pad_max`, `< 2%` overhead), batched into single socket writes (`<= 64 KiB`).

---

## 7. Active-Probe & Replay Defense

- **TCP**: Every byte read during handshake is accumulated in `peek_buf`.
  - In `tls` mode, non-TLS prefixes fail in 0ms and splice immediately to `fallback_addr`. Real TLS ClientHellos read the exact TLS record length, fail AEAD verification, and splice verbatim to `fallback_addr` so the prober completes a real TLS handshake with the decoy.
  - In `none`/`printable` modes, partial reads wait a randomized `250..=500ms` deadline before splicing to `fallback_addr`.
  - Replayed `client_salt` values, wrong protocol versions, and expired timestamps fail identically and splice verbatim to `fallback_addr`.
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
- Cipher preference (`cipher = "auto" | "aes256gcm" | "chacha20poly1305"`) is local configuration only and omitted from URIs to keep share links unchanged.
- Supported natively by `mirage export --format uri`, `mirage import <uri>`, Go SDK `mirage.ParseURI`, and C-ABI `mirage_client_new_from_uri`.

---

## 9. Warm 1-to-1 Pooled TCP (`FLAG_POOLED_TCP`)

- **Purpose**: Eliminates the 1-RTT Mirage TCP handshake on new flows without introducing TCP-over-TCP multiplexing head-of-line blocking. Each idle connection is handed exclusively to one TCP flow.
- **Handshake**: Client sends `ClientInit` with `flags = 0x03` (`FLAG_POOLED_TCP`) and `target_addr = 0x00` (`None`). Server replies immediately with `ServerInit` and holds the session idle (bounded by `max_idle_pool_sessions` and `pool_idle_timeout_secs`, ignoring `Chaff` keepalives, sending `Close` on expiry).
- **0-RTT Optimistic Activation**: When popped for a flow, the client sends `FrameType::Connect` (`0x05`, payload = encoded `target_addr`) followed immediately by application `Data` frames (no `ConnectAck` RTT). Server decodes `target_addr`, enforces the SSRF guard, dials upstream, and enters normal bidirectional forwarding.
- **Configuration**: Opt-in local client configuration (`pool.min_idle = 0` default; not carried in `mirage://` URIs); clients back off exponentially (up to 30s) and fall back to direct `FLAG_TCP_STREAM` if pooling fails.

---

## 10. Mirage v2.1 Rotating Multi-Stream Multiplexing (`FLAG_MUX = 0x04`)

- **Handshake**: Client sends `ClientInit` with `version = 0x02`, `flags = 0x04` (`FLAG_MUX`), and `target_addr = 0x00` (`None`). Server replies with `ServerInit` (bounded by `max_mux_sessions`, default `64`).
- **Mux Frame Payloads**:
  - `MuxOpen (0x06)`: `stream_id[4 BE] || target_addr` (0-RTT optimistic; `stream_id >= 1`; max `128` concurrent streams per connection). Server enforces the SSRF guard and emits `MuxReset` on disallowed targets, duplicate/invalid IDs, capacity exhaustion, or upstream dial errors.
  - `MuxData (0x07)`: `stream_id[4 BE] || data[0..=16380]`.
  - `MuxFin (0x08)`: `stream_id[4 BE]` (logical half-close with `30 s` idle drain).
  - `MuxReset (0x09)`: `stream_id[4 BE]` (immediate stream abort).
  - `MuxWindowUpdate (0x0A)`: `stream_id[4 BE] || increment[4 BE]`. Each stream starts with a `512 KiB` per-stream receive window; receivers emit `MuxWindowUpdate` once `>= 128 KiB` has been consumed.
- **Keepalive & Graceful Close**: Outer `FrameType::Chaff` serves as an authenticated keepalive (resetting idle timers on the server without extending client idle-with-zero-streams shutdown). Outer `FrameType::Close` performs graceful mux shutdown.
- **Rotation & Fallback**: Clients maintain up to `mux.max_conns` (`0..=8`, `0` = disabled) rotating mux connections across random ports (when multi-port is active), retiring connections past `mux.max_lifetime_secs` (`30..=3600`, default `240`), closing idle connections past `mux.idle_timeout_secs` (`15..=600`, default `90`), and capping active streams per connection at `mux.max_streams` (`1..=128`, default `32`). If opening a mux connection fails, clients fall back automatically to pooled or direct TCP.

---

## 11. Shaping Presets (`shaping_profile`)

| Preset | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_max_wire_size` | `udp_pad_max` |
|---|---|---|---|---|---|---|---|---|---|
| `balanced` (default) | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `1280` | `96` |
| `fast` | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `1280` | `32` |
| `stealth` | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `1280` | `128` |

When `shaping_profile` is omitted, explicit `[shaping]` fields are used verbatim for backwards compatibility.
