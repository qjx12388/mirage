# Mirage

High-randomness anti-DPI TCP/UDP proxy protocol written in Rust (Edition 2024, MSRV 1.91), with a system-wide TUN client, native Go SDK (`Mihomo`, `sing-box`, and `Xray-core` adapters + core integration kits), and C-ABI library (`libmirage`).

## Screenshots

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/protocol-architecture.png" alt="Mirage v2 wire and proxy architecture diagram" width="100%" /><br />
      <sub><b>Protocol Architecture</b> — Clients, camouflage/morphing pipeline, encrypted TCP/UDP transports, and active-probe fallback</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/cli-export-import.png" alt="Mirage CLI help, keygen, and native export output" width="100%" /><br />
      <sub><b>CLI Keygen &amp; Export</b> — <code>mirage://</code> URI, native <code>sing-box</code> JSON, and <code>Mihomo</code> YAML output</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="Cargo clippy and cargo test results across all targets" width="100%" /><br />
      <sub><b>Rust Lint &amp; Test Suite</b> — Clippy clean plus 43 passing local tests (unit, anti-detection, FFI, integration, virtual TUN)</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="Go SDK race interop tests and libmirage dylib install_name" width="100%" /><br />
      <sub><b>Go Interop &amp; C-ABI</b> — Go client ↔ Rust server tests passing under <code>-race</code> and portable <code>@rpath/libmirage.dylib</code></sub>
    </td>
  </tr>
</table>

## Key Features

- **Wire Camouflage Modes**:
  - `tls` (default): Wraps `ClientInit` in a TLS 1.3 `ClientHello` with SNI bound into AEAD AAD, `ServerInit` in `ServerHello` + `ChangeCipherSpec` + `ApplicationData`, and data frames in TLS `ApplicationData` records.
  - `printable`: Prepends 24 fresh CSPRNG printable ASCII bytes (`0x21..=0x7E`) authenticated as AAD.
  - `none`: Raw AEAD ciphertext with encrypted lengths (~7.99 bits/byte entropy).
- **Cryptography & Forward Secrecy**:
  - **TCP & UDP-over-TCP**: 1-RTT forward secrecy via ephemeral `X25519` ECDH (public keys encrypted on the wire, contributory check enforced), `BLAKE3` v2 key derivation bound to the handshake transcript and negotiated cipher, auto-negotiated `AES-256-GCM` (hardware-accelerated) / `ChaCha20Poly1305` AEAD, single-AEAD TLS 1.3-style framing (with 2-step encrypted frame-length headers in `none`/`printable` modes), and automatic key ratcheting every `2^20` frames. Logical half-close sends an in-band encrypted `Close` frame to avoid middlebox RSTs on outer TCP FIN.
  - **Native UDP**: 0-RTT per-datagram C2SP `XAES-256-GCM` with 24-byte CSPRNG nonces, hourly epoch keys (`±1` boundary window), NAT rebinding, 2048-bit sliding replay window, and automatic failover to `UDP-over-TCP` in `udp_mode = "auto"`. Set `udp_mode = "over_tcp"` if forward secrecy is also required for UDP.
- **Stochastic Traffic Morphing**: Per-session `SessionMorphProfile` splits early-flight frames irregularly with wide random padding, micro-jitter, and probabilistic cover chaff, then tapers to large chunks with low padding (`<2%` overhead) for bulk throughput.
- **Active-Probe & SSRF Defenses**: Bounded timestamp window, two-generation fail-closed `ReplayCache` (committed only after AEAD succeeds), verbatim decoy splicing to `fallback_addr` (or semaphore-capped silent-drain tarpit) for invalid TCP probes, silent drop for invalid UDP packets, and an SSRF guard blocking loopback, RFC1918, CGNAT, link-local, multicast, `::/96`, `fec0::/10`, `100::/64`, ULA, and non-public NAT64 targets unless `allow_private_targets = true`.
- **Clients & Integrations**:
  - System TUN client via `tun-rs` + `netstack-smoltcp`, with opt-in RAII `--auto-route` split-default routing, `dns_override`, and `bypass_cidrs`.
  - Pure-Go SDK (`sdk/go/mirage`) with custom `DialContext` hook, `Close()`, and native `Mihomo`, `sing-box`, and `Xray-core` adapters (no SOCKS5 wrapper, zero extra deps in `sdk/go/go.mod`).
  - C-ABI shared/static library (`libmirage` + [include/mirage.h](include/mirage.h)) for iOS (`NEPacketTunnelProvider`), macOS, Android JNI, C, and C++.

## Repository Overview

| Path | Description |
| :--- | :--- |
| `src/` | Rust core: crypto, obfuscation/morphing, protocol framing, replay cache, server, TUN client, CLI, URI/export, C-ABI FFI |
| `include/mirage.h` | C-ABI header for `libmirage` |
| `sdk/go/mirage` | Pure-Go Mirage v2 client SDK (with optional `DialContext` hook for TCP and native UDP) |
| `sdk/go/adapters/` | Native `Mihomo` (`Clash.Meta`), `sing-box`, and `Xray-core` outbound adapters |
| `integrations/` | Minimal upstream core patches & scripts for [mihomo](integrations/mihomo/), [sing-box](integrations/singbox/), and [Xray-core](integrations/xray/) |
| `examples/` | Sample `server.toml` and `client.toml` configurations |
| `scripts/` | Manual split-default route helpers (`route-linux.sh`, `route-macos.sh`) |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md), [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md), [integrations/](docs/integrations/mihomo.md) ([sing-box](docs/integrations/singbox.md), [xray](docs/integrations/xray.md)), and `screenshots/` |
| `tests/` | Anti-detection, C-ABI FFI, integration, rootless virtual TUN, and ignored live-server E2E tests |

## Quick Start

### Build & Generate a Key

```bash
cargo build --release
./target/release/mirage keygen
```

For Linux musl static builds (e.g., cross-compiling from Apple Silicon), enable `--features pure-blake3` so BLAKE3 builds without C/assembly toolchains.

### Run the Server

Copy [examples/server.toml](examples/server.toml) to `server.toml`, insert the generated PSK, configure `tls_sni` and optional `fallback_addr` decoy, and keep `allow_private_targets = false` in production:

```bash
./target/release/mirage server -c server.toml
```

### Run the Client (TUN)

Copy [examples/client.toml](examples/client.toml) to `client.toml`, set `server_tcp`/`server_udp`, `psk`, and matching `camouflage`/`tls_sni`. `auto_route` defaults to `false`; pass `--auto-route` (with `sudo`) to install and automatically clean up IPv4 split-default routes on exit:

```bash
sudo ./target/release/mirage client -c client.toml --auto-route
```

Manual route helpers are also available in [scripts/route-macos.sh](scripts/route-macos.sh) and [scripts/route-linux.sh](scripts/route-linux.sh).

### Share URI & Third-Party Export/Import

```bash
# Export mirage:// URI, native sing-box JSON, Mihomo YAML, or Xray-core JSON
mirage export -c client.toml --format uri
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# Import a mirage:// URI back into client.toml
mirage import "mirage://<PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#MyNode" -o client.toml
```

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the full wire specification and [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) for the 5-client compatibility matrix, Go SDK, core patches, and C-ABI integration guides.

## Testing & Verification

```bash
# Rust lint & tests (default + pure-blake3)
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# Go SDK & adapters (cross-language interop against the Rust mirage binary)
cd sdk/go && go test -v -race ./... && go vet ./...

# Opt-in live remote server E2E test (ignored by default)
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```
