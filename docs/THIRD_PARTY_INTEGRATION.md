# Native Third-Party Integration (Pure Mirage v2)

Mirage v2 contains **no legacy proxy wrappers** — every client, SDK, and adapter speaks the **Mirage v2** wire protocol directly over the network.

---

## 1. Official `mirage://` Share URI Scheme & Native Export

Export a URI or native outbound config from `client.toml`:
```bash
mirage export -c examples/client.toml --format uri
mirage export -c examples/client.toml --format sing-box
mirage export -c examples/client.toml --format mihomo
mirage export -c examples/client.toml --format xray
mirage export -c examples/client.toml --format all
```

Import a `mirage://` URI back into a runnable `client.toml`:
```bash
mirage import "mirage://<PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#MyNode" -o client.toml
```

---

## 2. Native Go SDK (`sdk/go/mirage`) & Core Adapters

The pure-Go client SDK (`go 1.24`, zero core dependencies in [sdk/go/go.mod](../sdk/go/go.mod)) implements the exact Mirage v2 wire protocol (auto-negotiated `AES-256-GCM` / `ChaCha20Poly1305`, C2SP `XAES-256-GCM` native UDP, `X25519`, `BLAKE3`, TLS 1.3 single-AEAD / Printable / None camouflage, stochastic morphing, auto-rekeying, and native UDP / UDP-over-TCP auto failover).

- **Custom `DialContext` hook:** `mirage.Config.DialContext func(ctx context.Context, network, addr string) (net.Conn, error)` intercepts TCP (`openStream`), native UDP (`DialUDP`), and UDP port rotation (`rotateNative` / `hopNative`). When non-nil, `DialUDP` and rotation call `DialContext` directly without `net.ResolveUDPAddr`, preserving host-core socket controls (Android `VpnService.protect`, OpenWrt `fwmark`, `dialer-proxy`/`detour`, and Fake-IP/core DNS).
- **Port range rotation:** Optional `multi-port` (`multi_port` / `multiPort` boolean toggle), `ports` (e.g. `"30000-35000"`, comma-separated single ports or `start-end` ranges), and `hop-interval` (`hop_interval` / `hopInterval`, `5..=3600` seconds, default `30`) randomly rotate destination ports for every new TCP connection (including pool refills and mux flows) and periodically hop native UDP sockets with a 3-second drain on the previous socket. Set `multi-port: false` to stay on the fixed `port`/`udp-port` while keeping `ports` in the file, `true` to require `ports`, or omit to auto-enable when `ports` is non-empty. Pair with server-side `iptables -t nat -A PREROUTING -i <nic> -p {tcp,udp} --dport 30000:35000 -j REDIRECT --to-ports 30443` and matching firewall rules; no wire-protocol or server changes are needed.
- **Traffic shaping presets:** Optional `shaping` (Rust TOML: `shaping_profile` on both client and server; defaults to `"balanced"` when omitted):
  - `"balanced"` (default): `early_frames: 4..10`, `early_chunk: 128..1400`, `bulk_chunk: 4096..16384`, `early_pad: 48..512`, `bulk_pad_max: 48`, `jitter_max_ms: 12`, `chaff_prob: 0.15`, `udp_max_wire_size: 1280`, `udp_pad_max: 96`.
  - `"fast"`: `early_frames: 2..4`, `early_chunk: 256..1400`, `bulk_chunk: 8192..16384`, `early_pad: 16..160`, `bulk_pad_max: 16`, `jitter_max_ms: 0`, `chaff_prob: 0.0`, `udp_max_wire_size: 1280`, `udp_pad_max: 32`.
  - `"stealth"`: `early_frames: 6..14`, `early_chunk: 128..1200`, `bulk_chunk: 4096..16384`, `early_pad: 64..512`, `bulk_pad_max: 96`, `jitter_max_ms: 20`, `chaff_prob: 0.25`, `udp_max_wire_size: 1280`, `udp_pad_max: 128`.
- **Warm 1-to-1 TCP pool (`FLAG_POOLED_TCP`) & Mirage v2.1 multiplexing (`FLAG_MUX = 0x04`):**
  - The warm pool pre-establishes idle 1-to-1 TCP tunnels (serving direct streams when mux is off or as fallback if mux dialing fails), with transparent immediate-EOF/reset redial+replay on the first write (`<= 4096 B`) in the Go SDK.
  - Rotating multi-stream mux opens up to `mux_conns` outer TCP flows (across random ports when multi-port is active) carrying 0-RTT optimistic streams (`MuxOpen`/`MuxData`/`MuxFin`/`MuxReset`/`MuxWindowUpdate`, max `16380 B` `MuxData` payload, `512 KiB` per-stream initial window with updates at `>= 128 KiB` consumed, 30 s `MuxFin` idle drain, SSRF guard returning `MuxReset`, outer `Chaff` keepalive, graceful outer `Close`, and automatic fallback to warm pool / direct TCP). Leave core-native mux wrappers (e.g. Xray `mux`, sing-box `multiplex`, Mihomo `smux`) disabled on Mirage outbounds.
  - Field mapping & bounds across Rust TOML and all 3 cores:

| Parameter | Rust Client TOML | Mihomo YAML | sing-box JSON | Xray JSON / Proto | Bounds & Default |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Shaping preset | `shaping_profile` | `shaping` | `shaping` | `shaping` (`12`) | `"balanced"` (default), `"fast"`, `"stealth"` |
| Pool min idle | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` (`13`) | `0..=8` (default `0`) |
| Pool idle TTL (s) | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` (`14`) | `5..=300` (default `35`) |
| Mux connections | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` (`15`) | `0..=8` (`0` = off) |
| Mux max streams/conn | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` (`16`) | `1..=128` (default `32`) |
| Mux max lifetime (s) | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` (`17`) | `30..=3600` (default `240`) |
| Mux idle timeout (s) | `[mux] idle_timeout_secs` | *(SDK default)* | *(SDK default)* | *(SDK default)* | `15..=600` (default `90`) |

  On the Rust server TOML, `shaping_profile` configures server-side shaping and `max_mux_sessions` (default `64`) bounds concurrent inbound mux sessions.
- **Lifecycle cleanup:** `mirage.Client.Close()` and `Close() error` on all three adapters stop background pool refills and close idle pooled/muxed sessions.

Ready-to-wire native adapters and upstream core patch kits:

| Core | Go SDK Adapter | Core Integration Kit | Detailed Guide |
| :--- | :--- | :--- | :--- |
| **Mihomo (`Meta`)** | [sdk/go/adapters/mihomo](../sdk/go/adapters/mihomo) (`type: mirage`) | [integrations/mihomo/](../integrations/mihomo/) | [docs/integrations/mihomo.md](./integrations/mihomo.md) |
| **sing-box** | [sdk/go/adapters/singbox](../sdk/go/adapters/singbox) (`type: "mirage"`) | [integrations/singbox/](../integrations/singbox/) | [docs/integrations/singbox.md](./integrations/singbox.md) |
| **Xray-core** | [sdk/go/adapters/xray](../sdk/go/adapters/xray) (`protocol: "mirage"`) | [integrations/xray/](../integrations/xray/) | [docs/integrations/xray.md](./integrations/xray.md) |

Run cross-language interop tests (Go client & adapters ↔ live Rust `mirage server`):
```bash
cargo build
cd sdk/go && go test -race -v ./...
```

---

## 3. Five-Client Compatibility Matrix

Grounded in direct source inspection of each upstream repository (see the linked guides above for exact commits, line numbers, and build commands):

| Client | Core Path | Status with Patched Core | Key Findings & Notes |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo` (`Meta`) via `verge-mihomo` / `verge-mihomo-alpha` | Drop-in sidecar replacement (YAML profiles) | Passes `type: mirage` YAML straight through without Rust or React changes (`ProxyType::Unknown` renders `"Mirage"`). Re-stage/update SHA-256 if Service Mode is enabled. See [mihomo.md](./integrations/mihomo.md). |
| **v2rayN** | `Xray-core` (`bin/xray/xray`) **or** `sing-box` (`bin/sing_box/sing-box`) | Works via custom JSON (no C# changes) | Both `EConfigType.Custom` (full JSON) and outbound-only import (`mirage export --format xray` / `--format sing-box`) pass validation. Native `mirage://` UI import requires `ServiceLib` changes. See [xray.md](./integrations/xray.md) and [singbox.md](./integrations/singbox.md). |
| **FlClash** | Rust `concord` submodule (HEAD `3bd22c49`) | **HEAD cannot use Go `mihomo`** | FlClash HEAD no longer embeds Go `mihomo`; Concord quarantines unknown proxy types (`parse.rs`). Use native Rust Mirage in `concord` + schema regen, or apply [integrations/mihomo/](../integrations/mihomo/) only on legacy pre-Concord Go `mihomo`-based forks. See [mihomo.md](./integrations/mihomo.md). |
| **v2rayNG** | `Xray-core` via `AndroidLibXrayLite` (`libv2ray.aar`) | Rebuild `libv2ray.aar`; use `CUSTOM` full JSON | `EConfigType.CUSTOM` preserves raw Mirage JSON intact, whereas `CUSTOM_OUTBOUND` drops Mirage fields via `OutSettingsBean`. `CoreVpnService.kt` uses `addDisallowedApplication(selfPackageName)` (and any `RegisterDialerController` Protect hook applies automatically). See [xray.md](./integrations/xray.md). |
| **Hiddify** | `hiddify-core` (`f36157bd`, `go 1.27.5`) + `./hiddify-sing-box` submodule | Port patch into `hiddify-sing-box`; JSON import works | `setOutbounds` preserves registered `"mirage"` outbounds; `hiddify-app` maps unknown proxy types cleanly. **Security caveat:** `v2/config/sanitize.go` does not currently redact `psk` in diagnostic exports. See [singbox.md](./integrations/singbox.md). |

---

## 4. C-ABI Library (`libmirage` + `include/mirage.h`) — iOS / macOS / C / C++

`cargo build --release` produces:
- `target/release/libmirage.dylib` (shared library)
- `target/release/libmirage.a` (static library)
- Header: [include/mirage.h](../include/mirage.h)

Any iOS Swift (`NEPacketTunnelProvider`), macOS, Android JNI, or C/C++ app can embed Mirage v2 directly via `mirage_client_new_from_uri`, `mirage_tcp_connect`/`read`/`write`/`close_write`, and `mirage_udp_open`/`send`/`recv`.

---

## 5. Status on Closed-Source Clients (e.g. Shadowrocket)

Because App Store **Shadowrocket** is closed-source and compiles only protocols chosen by its author, an unmodified Shadowrocket binary cannot decode a newly invented wire protocol natively. To support Mirage v2 natively in Shadowrocket, its developer would need to adopt the specification in [PROTOCOL.md](./PROTOCOL.md) (and the `mirage://` URI format) or link `libmirage` ([include/mirage.h](../include/mirage.h)).
