# Native `Mihomo` (Clash.Meta) Mirage v2 Outbound Adapter

Implements a native `type: mirage` proxy adapter wrapping `github.com/mirage-protocol/mirage-go/mirage` directly (no SOCKS5 or HTTP proxy layer).

## API Highlights
- `Option.DialContext` (`proxy:"-" json:"-"`): optional custom transport dialer forwarded to `mirage.Config.DialContext` for TCP and native UDP (bypasses `net.ResolveUDPAddr`, supporting `interface-name`, `routing-mark`, `dialer-proxy`, and Android `DefaultSocketHook`).
- `Adapter.Close() error`: stops background pool refills and closes idle pooled sessions.

## Registering in `Mihomo`
Ready-to-apply glue lives in [integrations/mihomo/](../../../../integrations/mihomo/) (`apply.sh`, `outbound_mirage.go`, `mihomo.patch`). See [docs/integrations/mihomo.md](../../../../docs/integrations/mihomo.md) for upstream commit details, Clash Verge Rev sidecar replacement, and FlClash (`concord`) notes.

Export a proxy block with:
```bash
mirage export -c examples/client.toml --format mihomo
```
