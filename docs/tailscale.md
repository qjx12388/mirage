# Tailscale & Headscale Integration

Mirage includes Shadowrocket-style built-in **real Tailscale and Headscale compatibility** running simultaneously alongside the Mirage anti-DPI proxy—with zero OS VPN/TUN conflicts.

## Architecture

| Tier | Component | Runtime |
| :--- | :--- | :--- |
| Shared Tailnet Engine | `sdk/go/tailnet` | Isolated Go module wrapping `tailscale.com/tsnet` (`v1.106.7`); `sdk/go/go.mod` stays dependency-free. |
| Desktop / Server CLI | `mirage-tailnet` companion | Pure-Go (`CGO_ENABLED=0`) local IPC server over mode-`0600` Unix socket (Unix) or `127.0.0.1` TCP (Windows), authenticated by a 256-bit `MIRAGE_TAILNET_TOKEN` env var. |
| Third-Party Cores | `mihomo-mirage`, `sing-box-mirage`, `xray-mirage`, `v2rayNG` | Native Tailscale support across Clash Verge Rev, v2rayN, and Android. |
| Mobile SDK | `libmirage_tailnet` + `include/mirage_tailscale.h` | In-process C-ABI (iOS XCFramework with 24 MiB memory cap & GC 20%; Android `libmirage_tailnet.so` with `VpnService.protect(fd)` callback). |

## Native Mirage Client & Server

Add `[tailscale]` to `client.toml` or `server.toml` (see [examples/client.toml](../examples/client.toml) and [examples/server.toml](../examples/server.toml)):

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# Omit auth_key to use interactive browser login (`mirage tailscale login -c client.toml`)
# auth_key = "tskey-auth-..."
# Omit control_url for login.tailscale.com, or point to Headscale:
control_url = "https://headscale.example.com"
accept_routes = true
advertise_routes = ["192.168.10.0/24"]
exit_node = ""
exit_node_mode = "tailnet_only" # or "all"
exit_node_allow_lan_access = true
advertise_exit_node = false
magic_dns = true
dns_domains = ["corp.internal"]
# Deny-by-default two-way inbound mesh: only explicitly listed forwards/ports are exposed.
inbound_allow_ports = []

[[tailscale.inbound_forwards]]
network = "tcp"
listen = ":2222"
target = "127.0.0.1:22"
```

### Split Routing & MagicDNS

- Flows to `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, and accepted subnet router CIDRs traverse Tailscale directly.
- Port-53 DNS queries to `100.100.100.100`, `*.ts.net`, your tailnet MagicDNS suffix, configured `dns_domains`, and short peer hostnames resolve via MagicDNS; all other DNS and internet traffic flows through Mirage.
- If `tun.bypass_cidrs` contains `100.64.0.0/10`, Mirage strips that entry automatically while `[tailscale]` is enabled so Tailnet and MagicDNS remain reachable.

### Security Defaults & SSRF Guard

- Inbound mesh access is **deny-all** unless listed in `inbound_forwards` or `inbound_allow_ports`.
- On `mirage server`, keeping `allow_private_targets = false` continues to block loopback (`127.0.0.0/8`, `::1`), cloud metadata (`169.254.169.254`), and non-accepted RFC1918 addresses even if `[tailscale]` is enabled or a peer advertises them.
- `auth_key` is redacted in `Debug` logs and in `mirage export` output unless `--include-secrets` is passed.

### CLI Commands

```bash
mirage tailscale login  -c client.toml   # Print interactive AuthURL until Running
mirage tailscale status -c client.toml   # Show state, self IPs, MagicDNS suffix, accepted routes
mirage tailscale peers  -c client.toml   # List peers and exit-node availability
mirage export -c client.toml --format mihomo            # Redacts auth_key
mirage export -c client.toml --format mihomo --include-secrets
```

Binary discovery order for `mirage-tailnet`: `tailscale.binary_path` -> `MIRAGE_TAILNET_BIN` -> sibling next to `mirage` -> `PATH`.

## Third-Party Core Integration

- **Mihomo / Clash Verge Rev**: Uses upstream `type: tailscale` extended via `integrations/mihomo/mihomo.patch` with `advertise-routes`, `advertise-exit-node`, `inbound-forwards`, `inbound-allow-ports`, an in-process `type: tailscale` proxy-provider (`Tailscale Peers` cards with `🟢`/`🔴` status and disco/TSMP RTT ping in **Proxies**), live online/offline transition messages in **Logs**, and `GET /tailscale/peers` on the Clash API (Unix socket or TCP). `mirage export --format mihomo` emits coexisting `mirage-node`, `tailscale-node`, `proxy-providers`, `proxy-groups`, MagicDNS `nameserver-policy`, and routing rules.
- **sing-box / v2rayN**: Built with `-tags with_tailscale`. `mirage export --format sing-box` emits the sing-box 1.12+ `"endpoints"` entry, `"type": "tailscale"` MagicDNS server, and `"route"` rules.
- **Xray-core / v2rayNG**: `integrations/xray/proxy/tailscale` adds native `"tailscale"` outbound and inbound handlers sharing a refcounted `tsnet` node registry and forwarding control-plane dials through Xray's `FinalMask` / `DialSystem` stack (so Android `VpnService.protect` applies automatically).

## Mobile C-ABI (`libmirage_tailnet`)

Include [`include/mirage_tailscale.h`](../include/mirage_tailscale.h):

- `mirage_tailscale_start(config_json, protect_cb, user_data, err_out)`
- `mirage_tailscale_status_json(handle, err_out)`
- `mirage_tailscale_dial_tcp`, `mirage_tailscale_stream_write`, `mirage_tailscale_stream_read`, `mirage_tailscale_stream_close`
- `mirage_tailscale_udp_exchange`, `mirage_tailscale_dns_query`, `mirage_tailscale_set_exit_node`
- `mirage_tailscale_stop`, `mirage_tailscale_string_free`

On iOS (`-tags ios`), `sdk/go/tailnet/cabi/memlimit_ios.go` sets `debug.SetMemoryLimit(24 << 20)` and `debug.SetGCPercent(20)` to stay under `NEPacketTunnelProvider`'s 50 MiB jetsam cap. On Android, pass a `mirage_protect_fd_cb` wrapping `VpnService.protect(fd)`.
