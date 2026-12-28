# `sing-box` Native Mirage v2 Integration

Minimal core-side integration adding a native `type: "mirage"` outbound to `SagerNet/sing-box` using [`sdk/go/adapters/singbox`](../../sdk/go/adapters/singbox).

Pinned upstream commit: `ad93cbc1c4088f025dcc57842f66e76cb8c29085` (`go 1.26.11` in `go.mod`).

## Files

- `option/mirage.go` — `option.MirageOutboundOptions` embedding `DialerOptions` and `ServerOptions`.
- `protocol/mirage/outbound.go` — `adapter.Outbound` + `adapter.Lifecycle` implementation using `dialer.New` for Android `Protect`, `routing_mark`, `bind_interface`, `detour`, and `domain_resolver`, and wrapping Mirage's `net.PacketConn` with `bufio.NewPacketConn` / `bufio.NewBindPacketConn`.
- `patches/register.patch` — adds `constant.TypeMirage` / `ProxyDisplayName` in `constant/proxy.go` and registers `mirage.RegisterOutbound(registry)` in `include/registry.go`.
- `apply.sh` — idempotently copies the files, applies `patches/register.patch`, and optionally configures `go.mod` `replace` to a local `sdk/go` checkout.

## Usage

```bash
./integrations/singbox/apply.sh /path/to/sing-box /path/to/mirage/sdk/go
cd /path/to/sing-box
GOTOOLCHAIN=auto go mod tidy
GOTOOLCHAIN=auto go build -tags with_gvisor,with_tailscale ./cmd/sing-box
```

See [docs/integrations/singbox.md](../../docs/integrations/singbox.md) for full upstream source analysis, Hiddify (`hiddify-core` / `hiddify-app`), and v2rayN (`ECoreType.sing_box`) details.
