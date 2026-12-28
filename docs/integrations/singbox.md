# Native Mirage v2 Integration for `sing-box`, Hiddify, and v2rayN

This guide documents the real upstream source code analysis and minimal core-side integration for running **Mirage v2** natively as a `type: "mirage"` outbound inside `SagerNet/sing-box`, and how downstream clients **Hiddify** and **v2rayN** (`ECoreType.sing_box`) consume it.

The integration assets live in [`integrations/singbox/`](../../integrations/singbox/) and wrap [`sdk/go/adapters/singbox`](../../sdk/go/adapters/singbox) directly (no SOCKS5 or HTTP loopback hop).

---

## 1. Inspected Upstream Commits & Go Toolchain Requirements

| Repository | Inspected Commit | Date | `go.mod` Requirement |
| --- | --- | --- | --- |
| `SagerNet/sing-box` | `ad93cbc1c4088f025dcc57842f66e76cb8c29085` | 2026-12-24 | `go 1.26.11` |
| `hiddify/hiddify-core` | `f36157bd3b550f39e591776a34ad260c1330261d` | 2026-12-24 | `go 1.27.5` |
| `hiddify/hiddify-app` | `773b0bd1bfed538bb16a3bbfb0f05164dc191513` | 2026-12-24 | Dart/Flutter client |
| `2dust/v2rayN` | `d03211ba6ef7f28d84782e1c00824353067c7c3f` | 2026-12-23 | .NET (`ServiceLib`) |

> **Go toolchain note:** On machines with an older local Go installation (for example `go1.26.5 darwin/arm64`), `GOTOOLCHAIN=local` rejects `sing-box`'s `go 1.26.11` directive (`Makefile` targets in `sing-box` export `GOTOOLCHAIN=local`). Use `GOTOOLCHAIN=auto` (Go's default) so Go downloads `go1.26.11` automatically while keeping `sdk/go/go.mod` at `go 1.24`.

---

## 2. Upstream `sing-box` Integration Architecture

### Key Upstream Files & Symbols (`ad93cbc1`)

| File | Key Symbols | Role |
| --- | --- | --- |
| `constant/proxy.go` | `TypeMirage = "mirage"`, `ProxyDisplayName` | Declares protocol constant and display label `"Mirage"`. |
| `option/outbound.go` | `OutboundOptionsRegistry`, `Outbound.UnmarshalJSONContext`, `DialerOptions`, `ServerOptions` | Dynamic registry-based JSON unmarshaling via `badjson.UnmarshallExcludedContext`; **no edit to `option/outbound.go` is required**. |
| `option/types.go` | `NetworkList` | Parses `"tcp"` / `"udp"` / `["tcp","udp"]` (defaults to both when omitted). |
| `adapter/outbound.go` | `adapter.Outbound`, `adapter.OutboundRegistry` | Interface requiring `Type()`, `Tag()`, `Network()`, `Dependencies()`, and `N.Dialer` (`DialContext`, `ListenPacket`). |
| `adapter/outbound/adapter.go` | `outbound.Adapter`, `outbound.NewAdapterWithDialerOptions` | Tracks outbound metadata and automatically records `dialOptions.Detour.Tag` in `Dependencies()`. |
| `adapter/outbound/registry.go` | `outbound.Register[Options]` | Registers both option factory (`new(Options)`) and outbound constructor. |
| `adapter/lifecycle.go` | `adapter.Lifecycle`, `adapter.StartStateInitialize`, `adapter.Scope.Add` | Cleanup hook on shutdown/reload (replaces legacy `Close() error` on outbounds). |
| `common/dialer/dialer.go` | `dialer.New`, `NewWithOptions`, `NewDNSQueryOptions` | Builds `N.Dialer` honoring `detour`, `domain_resolver`, `routing_mark`, `bind_interface`, `protect_path`, `netns`, and Android `PlatformInterface.AutoDetectInterfaceControl`. |
| `common/dialer/default.go` | `DefaultDialer.DialContext` | Supports both `N.NetworkTCP` and `N.NetworkUDP` directly (`dialer.Dialer.DialContext(ctx, network, address.String())`). |
| `common/dialer/detour.go` | `DetourDialer` | Chains outbound TCP/UDP dialing through a `detour` outbound tag. |
| `common/dialer/resolve.go` | `resolveDialer.DialContext` | Resolves domain server addresses via sing-box's DNS router before dialing IP literals. |
| `include/registry.go` | `OutboundRegistry()`, `Context(ctx)` | Central registration point shared by CLI (`cmd/sing-box`), embedded `box.Context`, and `experimental/libbox`. |
| `experimental/libbox/config.go` | `baseContext`, `ParseConfig`, `CheckConfig` | Uses `include.OutboundRegistry()`, so registering in `include/registry.go` automatically enables Mirage in `libbox` mobile/desktop bindings. |
| `experimental/libbox/ffi.json` + `Makefile` | `BUILD_LIBBOX` (`go tool sing-ffi build`) | Mobile/desktop FFI packaging (`lib_android` → `libbox.aar`, `lib_apple` → `Libbox` xcframework, `lib_windows` → NuGet). |

### How Mirage's Adapter Maps onto `sing-box`

1. **Options (`integrations/singbox/option/mirage.go`):**
   `MirageOutboundOptions` embeds `option.DialerOptions` and `option.ServerOptions`, adds `udp_port`, `multi_port`, `ports`, `hop_interval`, `psk`, `camouflage`, `tls_sni`, `udp_mode`, `shaping`, `pool_min_idle`, `pool_idle_ttl`, `mux_conns`, `mux_max_streams`, `mux_max_lifetime`, and `network`. Because `ServerOptions` implements `ServerOptionsWrapper`, `options.ServerIsDomain()` and downstream tools like Hiddify's `CountUsableProxies` work automatically. Note that `badjson.UnmarshallExcludedContext` rejects unknown fields, so the schema matches `mirage export --format sing-box` (plus the optional pool, mux, shaping, and multi-port keys) exactly.
   - `shaping`: `"balanced"` (default), `"fast"`, or `"stealth"` (matching Rust `shaping_profile`).
   - Warm TCP pool (`FLAG_POOLED_TCP`): `pool_min_idle` (`0..=8`, default `0`), `pool_idle_ttl` (`5..=300` s, default `35`).
   - Mirage v2.1 rotating multi-stream mux (`FLAG_MUX = 0x04`): `mux_conns` (`0..=8`, `0` = off), `mux_max_streams` (`1..=128`, default `32`), `mux_max_lifetime` (`30..=3600` s, default `600`), with SDK default `180` s idle timeout (`15..=600` s in Rust `[mux] idle_timeout_secs`). Leave sing-box's built-in `multiplex` block unset on Mirage outbounds.
   - See [docs/THIRD_PARTY_INTEGRATION.md](../THIRD_PARTY_INTEGRATION.md#2-native-go-sdk-sdkgomirage--core-adapters) for full preset parameters and Rust TOML equivalents.
2. **Dialer forwarding (`integrations/singbox/protocol/mirage/outbound.go`):**
   `NewOutbound` creates `outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())` and passes a `DialContext` closure into `miragesb.Options`:
   ```go
   DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
       dest := M.ParseSocksaddr(addr)
       if !dest.IsValid() {
           return nil, E.New("mirage: invalid dial address: ", addr)
       }
       return outboundDialer.DialContext(ctx, network, dest)
   }
   ```
   When `DialContext` is non-nil, `mirage.Client` invokes it directly for TCP streams and native UDP datagrams (including `rotateNative`) without calling Go's `net.ResolveUDPAddr`. This preserves:
   - Android `VpnService.protect` via `PlatformInterface.AutoDetectInterfaceControl`
   - Linux/OpenWrt `routing_mark` (`fwmark`), `bind_interface`, `netns`, and `protect_path`
   - Outbound chaining via `detour` (with `outbound.NewAdapterWithDialerOptions` guaranteeing initialization order)
   - `domain_resolver` / Fake-IP-safe DNS resolution in `resolveDialer`
3. **Packet connections:**
   - `ListenPacket(ctx, destination)` calls `o.client.ListenPacket(ctx)` (`net.PacketConn`) and wraps it with `bufio.NewPacketConn(pc)` to satisfy `N.NetPacketConn` (`ExtendedPacketConn` preserves domain targets via `M.Socksaddr.String()` and unwraps reply source addresses).
   - `DialContext(ctx, "udp", destination)` wraps the packet connection with `bufio.NewBindPacketConn(pc, destination)` (mirroring `protocol/trojan/outbound.go` and `protocol/shadowsocks/outbound.go`).
4. **Lifecycle cleanup:**
   `Start(stage, scope)` registers `o.client.Close` during `adapter.StartStateInitialize`, stopping background pool refill goroutines and closing idle pooled sessions on shutdown or reload.

---

## 3. Building & Verifying Patched `sing-box`

Apply the integration and build:

```bash
git clone --depth 1 https://github.com/SagerNet/sing-box.git /tmp/mirage-cores/singbox-work/sing-box
./integrations/singbox/apply.sh \
  /tmp/mirage-cores/singbox-work/sing-box \
  /path/to/mirage/sdk/go

cd /tmp/mirage-cores/singbox-work/sing-box
GOTOOLCHAIN=auto go mod edit -require=lukechampine.com/blake3@v1.4.0
GOTOOLCHAIN=auto go build -mod=mod -o sing-box ./cmd/sing-box
GOTOOLCHAIN=auto go vet -mod=mod ./option/... ./protocol/mirage/... ./constant/... ./include/...
```

> **Note:** Upstream `sing-box` (`ad93cbc1`) pins `lukechampine.com/blake3 v1.3.0 // indirect` while `sdk/go/go.mod` requires `v1.4.0` (the other shared dependencies — `golang.org/x/crypto v0.59.0`, `golang.org/x/sys v0.50.0`, `github.com/klauspost/cpuid/v2 v2.3.0` — are already newer in `sing-box`). Using `go mod edit -require=lukechampine.com/blake3@v1.4.0` with `go build -mod=mod` avoids fetching unused module metadata across `sing-box`'s full dependency graph.

Export a native outbound config from `examples/client.toml` and verify:

```bash
cargo run -- export -c examples/client.toml --format sing-box > /tmp/mirage-singbox.json
/tmp/mirage-cores/singbox-work/sing-box/sing-box check -c /tmp/mirage-singbox.json
```

### Verified Build & Check Output (`ad93cbc1`)

- Binary: `sing-box` (`51M`, `go1.26.11 darwin/arm64`, `Revision: ad93cbc1c4088f025dcc57842f66e76cb8c29085`, `CGO: enabled`).
- `go build -mod=mod -o sing-box ./cmd/sing-box`: exit `0` (benign macOS linker warning: `ld: warning: ignoring duplicate libraries: '-lobjc'`).
- `go vet -mod=mod ./option/... ./protocol/mirage/... ./constant/... ./include/...`: exit `0`.
- `sing-box check -c exported-singbox.json` (verbatim `examples/client.toml` export): exit `0`.
- `sing-box check -c full-mirage.json` (`mixed` inbound + `route.final: "mirage-out"`): exit `0`.
- `sing-box check -c bad-psk.json` (negative test): exit `1`, `FATAL[0000] initialize outbound[0]: mirage: invalid base64 PSK: illegal base64 data at input byte 3`.

### Mobile / Desktop `libbox` Bindings

Because `experimental/libbox/config.go` (`baseContext`) calls `include.OutboundRegistry()`, no extra patch to `experimental/libbox/` is needed. Build bindings with `sing-box`'s `Makefile` targets (`go tool sing-ffi build experimental/libbox/ffi.json`):

```bash
cd /tmp/mirage-cores/singbox-work/sing-box
GOTOOLCHAIN=auto make lib_android   # outputs libbox.aar + libbox-legacy.aar (requires NDK 28.0.13004108)
GOTOOLCHAIN=auto make lib_apple     # outputs Libbox xcframework (requires Xcode)
GOTOOLCHAIN=auto make lib_windows   # outputs SagerNet.Libbox NuGet package
```

---

## 4. Hiddify (`hiddify-core` + `hiddify-app`)

### How `hiddify-core` Vendors/Replaces `sing-box`

`hiddify-core` (`f36157bd`, `go.mod` requires `go 1.27.5`) does **not** import upstream `SagerNet/sing-box` directly. Its `.gitmodules` declares two submodules:

- `hiddify-sing-box` → `https://github.com/hiddify/hiddify-sing-box`
- `ray2sing` → `https://github.com/hiddify/ray2sing.git`

And `hiddify-core/go.mod` redirects `sing-box` and its forked dependencies to local submodule paths:

```go
replace github.com/hiddify/ray2sing => ./ray2sing
replace github.com/sagernet/sing-box => ./hiddify-sing-box
replace github.com/sagernet/sing => ./hiddify-sing-box/replace/sing
replace github.com/sagernet/sing-tun => ./hiddify-sing-box/replace/sing-tun
replace github.com/sagernet/sing-mux => ./hiddify-sing-box/replace/sing-mux
replace github.com/sagernet/sing-vmess => ./hiddify-sing-box/replace/sing-vmess
// ...plus wireguard-go, tailscale, quic-go, gvisor, sing-openvpn, sing-sstp, etc.
```

To enable Mirage inside `hiddify-core`, apply the equivalent `option/mirage.go`, `protocol/mirage/outbound.go`, `constant/proxy.go`, and `include/registry.go` changes inside the `./hiddify-sing-box` submodule and add the `replace github.com/mirage-protocol/mirage-go => <path>` directive to `hiddify-core/go.mod`.

### Does Hiddify Strip Unknown Outbound Types During Normalization?

**No** — once `"mirage"` is registered in `hiddify-sing-box`'s `OutboundOptionsRegistry`:

- `v2/config/parser.go` (`parseSingboxContent` → `patchConfigStr` → `options.UnmarshalJSONContext`) accepts full configs, single outbound objects, or arrays of outbounds. This is the **only** stage that rejects an unregistered `"type": "mirage"`.
- `v2/config/parser.go` (`patchConfigOptions`) only removes `isDNSOutbound` entries and patches Warp endpoints, then validates via `libbox.CheckConfigOptions(options)`.
- `v2/config/builder.go` (`setOutbounds`) skips only `PredefinedOutboundTags`, `isDNSOutbound`, `TypeBlock`, `TypeSelector`, `TypeURLTest`, `TypeCustom`, tags `"direct"`/`"bypass"`/`"block"`, and duplicate `TypePsiphon`. Its `default:` branch **preserves** every other outbound type (including `"mirage"`) and appends it to `outbounds`, `tags`, and `balancerTags`.
- `v2/config/outbound.go` (`patchOutbound`, `patchOutboundTLSTricks`, `patchOutboundDiscoveryCountry`) safely leaves non-TLS-wrapper / non-DNS-tunnel option structs untouched.
- `v2/config/keep_top.go` (`isUserProxy`) returns `true` for `"mirage"`.
- `v2/config/count_proxies.go` (`isUsableOutbound`) checks `option.ServerOptionsWrapper`, which `MirageOutboundOptions` satisfies via embedded `option.ServerOptions`.

> **Security caveat (`v2/config/sanitize.go`):** `sensitiveConfigKey` redacts `server`, `host`, `sni`, `address`, `password`, `secret`, `token`, `auth`, `user`, `uuid`, `key`, etc. when exporting diagnostics — it does **not** currently match `psk`. Add `psk` to `sensitiveConfigKey` in any Mirage-enabled `hiddify-core` fork before users share diagnostic bundles.

### Adding Native `mirage://` URI Import in `hiddify-core`

`v2/config/parser.go` (`parseShareLinks`) delegates URI parsing to `ray2sing.Ray2SingboxOptionsReport(ctx, string(content), configOpt.UseXrayCoreWhenPossible)`. Therefore:

1. **JSON import works immediately** once `hiddify-sing-box` registers `type: "mirage"` (paste the outbound JSON from `mirage export --format sing-box`).
2. **Native `mirage://` URI import** should be added in `ray2sing` (so `Ray2SingboxOptionsReport` emits a `type: "mirage"` `option.Outbound` directly) or pre-parsed in `v2/config/parser.go` (`parseShareLinks`) before falling through to `ray2sing`, reusing `mirage.ParseURI` from `github.com/mirage-protocol/mirage-go/mirage`.

### `hiddify-app` Flutter UI Behavior

- `lib/singbox/model/singbox_proxy_type.dart` (`ProxyType.fromJson`) maps unknown outbound type strings to `ProxyType.unknown` — it does **not** fail or drop unrecognized protocols. Adding `mirage("Mirage")` is purely cosmetic.
- `lib/features/profile/data/profile_parser.dart` (`ProfileParser.protocol`) already falls back to the URI fragment or capitalized scheme (`_schemeLabel(scheme)`) for any unrecognized `<scheme>://` link, so `mirage://...#MyNode` renders a sensible profile title even without Dart changes.
- `lib/utils/link_parsers.dart` (`LinkParser.deep`) handles app wrapper deep links (`hiddify://install-config?url=...`) rather than individual proxy protocols.

### Building `hiddify-core` Shared Libraries & Mobile Bindings

From `hiddify-core/Makefile` and `platform/ffi/ffi.json` (uses `go tool sing-ffi`, requires Go matching `hiddify-core/go.mod`, currently `go 1.27.5`, plus platform SDKs/cronet unless `NAIVE=0`):

```bash
# Android AAR (com.hiddify.core, libhiddifycore.so -> bin/hiddify-core.aar)
make NAIVE=0 android

# iOS xcframework (bin/HiddifyCore) — requires Xcode and local Go matching go.mod for hardware AES check
make NAIVE=0 ios

# macOS dylib (bin/hiddify-core.dylib) + optional tunnel xcframework
make NAIVE=0 macos-lite
make NAIVE=0 macos-tunnel

# Linux shared lib + CLI (bin/lib/hiddify-core.so + bin/HiddifyCli)
make linux-amd64   # or linux-arm64 (requires cronet env from build-cronet)

# Windows DLL + launchers (bin/hiddify-core.dll + HiddifyCore.exe)
make windows-amd64
```

(Pass `SMALL=0` to skip `smallstd` overlay / PGO / `-gcflags=all=-l` if iterating locally.)

---

## 5. v2rayN (`ECoreType.sing_box` Path)

### Exact Binary Replacement Path & Invocation

From `v2rayN/ServiceLib/Manager/CoreInfoManager.cs` (`ECoreType.sing_box`, lines 220–238), `CoreInfoManager.GetCoreExecFile` (lines 32–44), `Utils.GetBinPath` (`ServiceLib/Common/Utils.cs`, lines 1210–1225), and `CoreManager.RunProcessNormal` (`ServiceLib/Manager/CoreManager.cs`, lines 360–375):

- **Folder:** `<v2rayN_data_dir>/bin/sing_box/` (lowercase `ECoreType.sing_box.ToString()`)
- **Executable names searched (in order):** `sing-box-client`, `sing-box` (with `.exe` on Windows via `Utils.GetExeName`)
- **Exact replacement path:**
  - macOS / Linux: `bin/sing_box/sing-box` (run `chmod +x`; `CoreManager` also runs `SetLinuxChmod` on startup)
  - Windows: `bin\sing_box\sing-box.exe`
- **Invocation arguments:** `run -c {0} --disable-color` (with working directory `Utils.GetBinConfigPath()`).
- **Version check:** `sing-box version`, matched against `Match = "sing-box"`. Keep upstream `sing-box` version string formatting intact.

### What Works Out of the Box (Custom JSON & Custom Outbound)

1. **Full custom config (`EConfigType.Custom`):**
   In `ServiceLib/Handler/CoreConfigHandler.cs` (`GenerateClientConfig` → `GenerateClientCustomConfig`), when `node.ConfigType == EConfigType.Custom` and `node.CoreType == ECoreType.sing_box`, v2rayN copies the user's JSON file **verbatim** to `config.json` and launches `bin/sing_box/sing-box run -c config.json --disable-color`. No C# changes are needed for full custom configs containing a `"type": "mirage"` outbound alongside `inbounds` and `route`.
2. **Outbound-only JSON (`EConfigType.Outbound`):**
   In `ServiceLib/Handler/Fmt/SingboxFmt.cs`:
   - `ResolveToCustom` matches full configs (`inbounds` + `outbounds` where at least one outbound passes `IsValidSingboxOutbound`).
   - `ResolveToCustomOutbound` / `ResolveOutbound` wraps individual outbounds (even from `mirage export --format sing-box`, which emits `{"outbounds": [{"type": "mirage", "tag": "mirage-out", "server": ..., "server_port": ...}]}`) as `EConfigType.Outbound` with `CoreType = ECoreType.sing_box`!
   - `IsValidSingboxOutbound` checks only that `type` is non-empty and at least two of `{type, tag, server, server_port, tls}` are non-empty — a Mirage outbound matches 4 of 5.
   - `SingboxConfigTemplateService.cs` (`ApplyCustomOutboundReplace`) splices the raw JSON object straight into the generated `sing-box` config, substituting `{{tag}}`, `{{detour}}`, and `{{interface}}` placeholders (or setting `tag` / `detour` / `bind_interface` directly if absent).
   - Note: `CoreConfigHandler.cs` (`GenerateClientSpeedtestConfig`) also includes `it.ConfigType is EConfigType.Outbound`.

### Changes Required in `ServiceLib` for Native `mirage://` URI Import

To add first-class `mirage://` URI import, share-link export, and GUI editing (instead of importing custom JSON):

1. `ServiceLib/Enums/EConfigType.cs`: add `Mirage = 15`.
2. `ServiceLib/Global.cs`:
   - Add `{ EConfigType.Mirage, "mirage://" }` to `ProtocolShares`.
   - Add `{ EConfigType.Mirage, "mirage" }` to `ProtocolTypes`.
   - Add `EConfigType.Mirage` to `SingboxSupportConfigType` (and route it to `ECoreType.sing_box`).
3. `ServiceLib/Handler/Fmt/MirageFmt.cs` (new, mirroring `AnytlsFmt.cs`): implement `Resolve(string str, out string msg)` and `ToUri(ProfileItem? item)` for `mirage://<psk>@<host>:<port>?camo=&sni=&udp=&udp_port=#<tag>`.
4. `ServiceLib/Handler/Fmt/FmtHandler.cs`: dispatch `EConfigType.Mirage` in `GetShareUri` and `Global.ProtocolShares[EConfigType.Mirage]` in `ResolveConfig`.
5. `ServiceLib/Services/CoreConfig/Singbox/SingboxOutboundService.cs`: add a `case EConfigType.Mirage:` branch inside `FillOutbound` emitting `udp_port`, `psk`, `camouflage`, `tls_sni`, `udp_mode`, plus optional `shaping`, `pool_min_idle`, `pool_idle_ttl`, `mux_conns`, `mux_max_streams`, and `mux_max_lifetime` (and add matching nullable properties on `Outbound4Sbox` in `ServiceLib/Models/CoreConfigs/SingboxConfig.cs`).
6. `ServiceLib/Handler/Builder/NodeValidator.cs` & `ServiceLib/Handler/Data/ConfigDbHandler.cs`: allow `EConfigType.Mirage` on `ECoreType.sing_box` and default its `CoreType = ECoreType.sing_box`.

---

## Tailscale / Headscale Support

Release builds enable `-tags with_tailscale` so sing-box's native Tailscale endpoint and MagicDNS server work alongside `type: "mirage"`. `mirage export -c client.toml --format sing-box` emits the sing-box 1.12+ `"endpoints"` block, `"type": "tailscale"` DNS server, and `"route"` rules; see [docs/tailscale.md](../tailscale.md).
