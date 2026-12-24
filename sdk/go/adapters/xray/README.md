# Native `Xray-core` Mirage v2 Outbound Adapter

Implements a native `protocol: "mirage"` outbound adapter wrapping `github.com/mirage-protocol/mirage-go/mirage` directly (no SOCKS5 or HTTP proxy layer, and zero extra dependencies in `sdk/go/go.mod`).

## API Highlights
- `Settings.DialContext` (`json:"-"`): optional custom transport dialer forwarded to `mirage.Config.DialContext` for TCP and native UDP (bypasses `net.ResolveUDPAddr`, preserving `sockopt`, `dialerProxy`, and `internet.RegisterDialerController`).
- `Adapter.WithDialContext(dialFn) (*Adapter, error)`: returns a race-free clone using `dialFn` for per-call dialer overrides.
- `Adapter.Close() error`: stops background pool refills and closes idle pooled sessions.

## Registering in `Xray-core`
Ready-to-apply glue lives in [integrations/xray/](../../../../integrations/xray/) (`apply.sh`, `proxy/mirage/`, `infra/conf/mirage.go`, `patches/xray-core.patch`). See [docs/integrations/xray.md](../../../../docs/integrations/xray.md) for `Xray-core` `v26.12.22` registration details, `v2rayN` (`ECoreType.Xray`), and `v2rayNG` (`AndroidLibXrayLite` / `libv2ray.aar`).

Export an outbound block with:
```bash
mirage export -c examples/client.toml --format xray
```
