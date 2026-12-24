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
- **Port range rotation:** Optional `multi-port` (`multi_port` / `multiPort` boolean toggle), `ports` (e.g. `"30000-35000"`, comma-separated single ports or `start-end` ranges), and `hop-interval` (`hop_interval` / `hopInterval`, `5..=3600` seconds, default `30`) randomly rotate destination ports for every new TCP connection (including pool refills) and periodically hop native UDP sockets with a 3-second drain on the previous socket. Set `multi-port: false` to stay on the fixed `port`/`udp-port` while keeping `ports` in the file, `true` to require `ports`, or omit to auto-enable when `ports` is non-empty. Pair with server-side `iptables -t nat -A PREROUTING -i <nic> -p {tcp,udp} --dport 30000:35000 -j REDIRECT --to-ports 30443` and matching firewall rules; no wire-protocol or server changes are needed.
- **Lifecycle cleanup:** `mirage.Client.Close()` and `Close() error` on all three adapters stop background pool refills and close idle pooled sessions.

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
