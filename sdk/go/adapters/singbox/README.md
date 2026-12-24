# Native `sing-box` Mirage v2 Outbound Adapter

Implements a native `type: "mirage"` outbound wrapping `github.com/mirage-protocol/mirage-go/mirage` directly (no SOCKS5 or HTTP proxy layer).

## API Highlights
- `Options.DialContext` (`json:"-"`): optional custom transport dialer forwarded to `mirage.Config.DialContext` for TCP and native UDP (bypasses `net.ResolveUDPAddr`, preserving `detour`, `domain_resolver`, `routing_mark`, `bind_interface`, and Android `Protect`).
- `Outbound.Close() error`: stops background pool refills and closes idle pooled sessions.

## Registering in `sing-box`
Ready-to-apply glue lives in [integrations/singbox/](../../../../integrations/singbox/) (`apply.sh`, `option/mirage.go`, `protocol/mirage/outbound.go`, `patches/register.patch`). See [docs/integrations/singbox.md](../../../../docs/integrations/singbox.md) for upstream commit details, `Hiddify` (`hiddify-core` / `hiddify-app`), and `v2rayN` (`ECoreType.sing_box`).

Export an outbound block with:
```bash
mirage export -c examples/client.toml --format sing-box
```
