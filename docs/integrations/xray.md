# Native Mirage v2 Integration for Xray-core, v2rayN, and v2rayNG

This integration adds a native `protocol: "mirage"` outbound to **Xray-core** backed by the dependency-free Go SDK adapter (`github.com/mirage-protocol/mirage-go/adapters/xray`), and documents how to run it in **v2rayN** (desktop) and **v2rayNG** (Android via **AndroidLibXrayLite**).

No upstream repositories are vendored in this repo. The minimal core glue lives in [`integrations/xray/`](../../integrations/xray/).

---

## 1. Inspected Upstream Commits & Toolchain Requirements

| Repository | Inspected Commit | Date | `go.mod` Requirement |
| --- | --- | --- | --- |
| `XTLS/Xray-core` | `cb0b20ee851d7fd68a903756b0c6ae3cd6486349` (`v26.12.22`) | 2026-12-22 | `go 1.27` |
| `2dust/AndroidLibXrayLite` | `00e805b705cbdb1bd935450e62bdf56558241e3c` | 2026-12-23 | `go 1.27` |
| `2dust/v2rayNG` | `8633817184b866300884336bdbcd065d1135ccd4` | 2026-12-23 | Android/Kotlin (submodule `AndroidLibXrayLite`) |
| `2dust/v2rayN` | `d03211ba6ef7f28d84782e1c00824353067c7c3f` | 2026-12-23 | .NET (`ServiceLib`) |

> **Go toolchain note:** `sdk/go/go.mod` stays at `go 1.24` with zero Xray-core/protobuf dependencies. Both `Xray-core` (`cb0b20ee`) and `AndroidLibXrayLite` (`00e805b7`) require `go 1.27`. On machines with an older Go install (tested with `go1.26.5 darwin/arm64`), leave `GOTOOLCHAIN=auto` enabled so Go automatically fetches `go1.27.0` into `GOMODCACHE`.

> **Protobuf codegen note:** `protoc` does not need to be installed locally. `Xray-core` ships `infra/vprotogen/main.go`, which compiles `.proto` files purely in Go via `github.com/bufbuild/protocompile` (`v0.14.1`) and `go tool protoc-gen-go` (`google.golang.org/protobuf v1.36.12`, declared in the `tool` block of `Xray-core/go.mod`). Pre-generated `config.pb.go` is included in `integrations/xray/proxy/mirage/config.pb.go`.

---

## 2. Xray-core `v26.12.22` Architecture & Patch Details

Upstream `Xray-core` `v26.12.22` differs substantially from older Xray 1.8.x examples:

1. **Outbound registration moved out of `main/distro/all/all.go`:**
   - `main/distro/all/all.go` is now a two-line compatibility stub (`// Package all is retained for compatibility. package all`).
   - Built-in outbounds are registered statically in `core/creators.go` inside `var ProxyOutbounds = map[string]ProxyOutboundCreator{...}` using `serial.GetMessageType((*<pkg>.ClientConfig)(nil)): outboundCreator(<pkg>.NewClient)`.
2. **New `proxy.Outbound` interface (`proxy/proxy.go`):**
   - `Process(context.Context, *buf.Link) error` (there is no longer an `internet.Dialer` parameter on `Process`).
   - Outbound constructors obtain their owning handler via `proxyman.FromContext(ctx)` (`*proxyman.Handler` in `app/proxyman/outbound/handler.go`) and runtime policy via `runtime.MustFromContext(ctx)` (`instance.Policy`).
3. **Outbound dialing & socket control (`sockopt`, `dialerProxy`, `Controllers`):**
   - `Client.dialSystem(ctx, network, addr)` routes Mirage's outer TCP and native UDP sockets through `c.parent.StreamSettings.FinalMask.DialTCP(ctx, dest)` / `DialUDP(ctx, dest)` (which call `internet.DialSystem` in `transport/internet/dialer.go`), wrapped with `c.parent.WrapStatConn(conn)` for uplink/downlink stats.
   - `internet.DialSystem` applies `sockopt`, `domainStrategy`, `dialerProxy` chaining (via `redirect()`), and `internet.Controllers` registered via `internet.RegisterDialerController` (`transport/internet/system_dialer.go:241`).
   - For UDP, `DefaultSystemDialer.Dial` returns `*net.PacketConnWrapper` (`common/net/packet.go:4`), which implements `net.Conn` so `mirage.PacketConn` can use it directly without a separate `net.ResolveUDPAddr` call inside Mirage.
   - `Client.Close()` delegates to `adapter.Close()` and is invoked by `proxyman.Handler.Close()` (`app/proxyman/outbound/handler.go:128`).
4. **TCP and FullCone UDP bridging (`integrations/xray/proxy/mirage/client.go`):**
   - Sets `ob.Name = "mirage"` and `ob.CanSpliceCopy = 3` (disabling raw kernel splice on encrypted streams, matching `proxy/hysteria/client.go`).
   - **TCP:** Bridges `link.Reader`/`link.Writer` to `adapter.DialContext(ctx, "tcp", target.NetAddr())` with `buf.Copy`, `signal.CancelAfterInactivity`, `context.AfterFunc` close-on-cancel, and half-close via `CloseWrite()`.
   - **UDP (FullCone):** Opens one `net.PacketConn` via `adapter.ListenPacketContext(ctx)`. `udpWriter` honors per-packet `b.UDP` destinations (preserving domain targets via `stringAddr` so Mirage sends them to the server without local resolution) and falls back to `target`. `udpReader` allocates `buf.Size` (8192-byte) buffers and attaches the reply source `*net.UDPAddr` back to `b.UDP` via `net.UDPDestination`.
5. **JSON config loader (`infra/conf/xray.go` + `infra/conf/mirage.go`):**
   - `outboundConfigLoader` in `infra/conf/xray.go` maps `"mirage"` to `new(MirageClientConfig)`.
   - `MirageClientConfig` decodes the JSON emitted by `mirage export --format xray` plus optional port-rotation, shaping, pool, and mux fields: `address`, `port`, `udpPort`, `multiPort`, `ports`, `hopInterval`, `psk`, `camouflage`, `sni`, `udpMode`, `cipher`, `shaping` (`"balanced"` default / `"fast"` / `"stealth"`, proto `12`), `poolMinIdle` (`0..=8`, proto `13`), `poolIdleTtl` (`5..=300` s, default `35`, proto `14`), `muxConns` (`0..=8`, `0` = off, proto `15`), `muxMaxStreams` (`1..=128`, default `32`, proto `16`), and `muxMaxLifetime` (`30..=3600` s, default `600`, proto `17`). The SDK uses its `180` s idle timeout default (configurable as `[mux] idle_timeout_secs` `15..=600` s in Rust TOML). Leave Xray's built-in outbound `"mux"` object disabled on Mirage outbounds — `muxConns` drives Mirage v2.1 `FLAG_MUX = 0x04` natively with automatic fallback to the warm pool / direct TCP. See [docs/THIRD_PARTY_INTEGRATION.md](../THIRD_PARTY_INTEGRATION.md#2-native-go-sdk-sdkgomirage--core-adapters) for full shaping preset parameters and Rust TOML equivalents.

### Files in `integrations/xray/`

- `proxy/mirage/config.proto` — `xray.proxy.mirage.ClientConfig`
- `proxy/mirage/config.pb.go` — generated via `go run ./infra/vprotogen -pwd .`
- `proxy/mirage/client.go` — `Client`, `NewClient`, `Close`, `Process`, `dialSystem`, `udpWriter`, `udpReader`
- `infra/conf/mirage.go` — `MirageClientConfig` + `Build()`
- `patches/xray-core.patch` — 3-line patch to `core/creators.go` and `infra/conf/xray.go`
- `apply.sh` — idempotent script copying files, applying `xray-core.patch`, and configuring `go mod edit -replace`

---

## 3. Building & Testing Patched Xray-core

```bash
# 1. Clone Xray-core outside this repo
git clone --depth 1 https://github.com/XTLS/Xray-core.git /tmp/Xray-core

# 2. Apply Mirage v2 integration (defaults second arg to ../../sdk/go)
./integrations/xray/apply.sh /tmp/Xray-core ./sdk/go

# 3. Build (GOTOOLCHAIN=auto fetches Go 1.27.0 if needed)
cd /tmp/Xray-core
go mod tidy
go build -o xray ./main

# 4. Export an Xray outbound from your client config (example uses placeholder PSK)
cargo run --manifest-path /path/to/mirage/Cargo.toml -- export -c /path/to/mirage/examples/client.toml --format xray > /tmp/mirage-out.json

# 5. Validate config via xray run -test (instantiates mirage.NewClient and validates PSK/modes)
./xray run -test -c /tmp/mirage-out.json
```

To regenerate `config.pb.go` after editing `config.proto` (no system `protoc` required):

```bash
cd /tmp/Xray-core && go run ./infra/vprotogen -pwd .
```

### Example Full Xray Client Config (SOCKS5 + Mirage Outbound)

```json
{
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "socks",
      "settings": { "udp": true }
    }
  ],
  "outbounds": [
    {
      "tag": "mirage-out",
      "protocol": "mirage",
      "settings": {
        "address": "203.0.113.10",
        "port": 30443,
        "udpPort": 30443,
        "psk": "<32-BYTE-BASE64URL-PSK>",
        "camouflage": "tls",
        "sni": "www.example.com",
        "udpMode": "auto",
        "shaping": "balanced",
        "poolMinIdle": 4,
        "poolIdleTtl": 35,
        "muxConns": 4,
        "muxMaxStreams": 32,
        "muxMaxLifetime": 600
      }
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": []
  }
}
```

---

## 4. Using Patched Xray-core in v2rayN (Desktop)

Inspected at `2dust/v2rayN` commit `d03211ba6ef7f28d84782e1c00824353067c7c3f`.

### Zero-C#-change path (Custom Configuration Server)

1. **Binary replacement path:**
   - `ServiceLib/Manager/CoreInfoManager.cs:150-171` defines `ECoreType.Xray` with `CoreExes = ["xray"]` and `Arguments = "run -c {0}"`.
   - `ServiceLib/Common/Utils.cs:1210` (`Utils.GetBinPath(filename, coreType)`) lowercases `coreType` (`"Xray"` -> `"xray"`).
   - Replace:
     - macOS / Linux: `<v2rayN-dir>/bin/xray/xray` (marked executable; `CoreManager.Init` at `ServiceLib/Manager/CoreManager.cs:51-58` also runs `SetLinuxChmod` on non-Windows).
     - Windows: `<v2rayN-dir>/bin/xray/xray.exe`.
2. **Importing & running a custom JSON config:**
   - Use **Servers -> Add custom configuration server** (`ConfigDbHandler.AddCustomServer` at `ServiceLib/Handler/Data/ConfigDbHandler.cs:324`) with a full Xray JSON file (containing `inbounds`, `outbounds`, and `routing` as shown above), selecting core type `Xray`.
   - `CoreConfigHandler.GenerateClientConfig` (`ServiceLib/Handler/CoreConfigHandler.cs:16-22`) delegates `EConfigType.Custom` (when `CoreType != ECoreType.mihomo`) directly to `GenerateClientCustomConfig`, which copies the JSON file verbatim into the runtime config passed to `xray run -c {0}`.
   - Note on `V2rayFmt.ResolveOutbound` / `IsValidV2rayOutbound` (`ServiceLib/Handler/Fmt/V2rayFmt.cs:135-167`): a single outbound JSON object is accepted if `protocol` is non-empty and at least **3** of `{protocol, settings, streamSettings, tag, mux}` are present — the JSON emitted by `mirage export --format xray` includes `protocol`, `settings`, and `tag` (3/3).

### Files needed later for native `mirage://` UI support in v2rayN

- `ServiceLib/Enums/EConfigType.cs` — add `Mirage`
- `ServiceLib/Global.cs` — add entries to `ProtocolShares` (line 240) and `ProtocolTypes` (line 254)
- `ServiceLib/Handler/Fmt/MirageFmt.cs` (new) + dispatch in `ServiceLib/Handler/Fmt/FmtHandler.cs` (`ResolveConfig` and `GetShareUri`)
- `ServiceLib/Services/CoreConfig/V2ray/V2rayOutboundService.cs` — emit `"protocol": "mirage"` + Mirage `"settings"` object (alongside `EConfigType.Hysteria2`, lines 171/212/264)

---

## 5. Using Patched Xray-core in v2rayNG (Android via AndroidLibXrayLite)

Inspected at `2dust/AndroidLibXrayLite` commit `00e805b705cbdb1bd935450e62bdf56558241e3c` and `2dust/v2rayNG` commit `8633817184b866300884336bdbcd065d1135ccd4`.

### Building `libv2ray.aar` with patched Xray-core

1. `v2rayNG` embeds `AndroidLibXrayLite` as a git submodule (`.gitmodules`).
2. `AndroidLibXrayLite/go.mod` requires `go 1.27` and pins `github.com/xtls/xray-core v1.260327.1-0.20261222153708-cb0b20ee851d`.
3. `AndroidLibXrayLite/libv2ray_main.go:17` still contains `_ "github.com/xtls/xray-core/main/distro/all"` (now a no-op stub; Mirage is already registered via `core/creators.go` in the patched Xray-core).
4. Point `AndroidLibXrayLite/go.mod` at both the patched `Xray-core` and `sdk/go`, then bind `libv2ray.aar` with `gomobile` (per `AndroidLibXrayLite/README.md`):

```bash
# Prerequisites: JDK, Android SDK (ANDROID_HOME), Android NDK, Go 1.27 (or GOTOOLCHAIN=auto),
# and `go install golang.org/x/mobile/cmd/gomobile@latest`.
cd /path/to/AndroidLibXrayLite
go mod edit \
  -replace="github.com/xtls/xray-core=/tmp/Xray-core" \
  -replace="github.com/mirage-protocol/mirage-go=/path/to/mirage/sdk/go"
go mod tidy -v
gomobile init
gomobile bind -v -androidapi 24 -trimpath -ldflags='-s -w -buildid= -checklinkname=0' ./
```

Copy the resulting `libv2ray.aar` into v2rayNG's Android libs directory when building the APK.

### How Android VPN bypass / `Protect` works at these commits

- **Important correction to older guides:** `AndroidLibXrayLite` (`00e805b7`) does **not** currently call `internet.RegisterDialerController`. Instead, `v2rayNG`'s `CoreVpnService.kt` (`configureVpnService`, lines 271, 278, 290) calls `builder.addDisallowedApplication(selfPackageName)` so the entire app process (including Xray/Mirage outbound sockets) bypasses the VPN tunnel without per-fd `VpnService.protect(fd)`.
- `CoreVpnService.vpnProtect(socket: Int)` (line 123, implementing `ServiceControl`) exists on the Kotlin side if a fork/embedder wires it to `internet.RegisterDialerController` (`Xray-core/transport/internet/system_dialer.go:241`). Because `integrations/xray/proxy/mirage/client.go` dials both TCP and native UDP through `FinalMask.DialTCP`/`DialUDP` -> `internet.DialSystem` -> `internet.Controllers`, any registered `Protect` controller automatically applies to Mirage sockets with no extra patch.

### Importing raw Xray JSON configs in v2rayNG without Kotlin changes

- **Use `EConfigType.CUSTOM` (full JSON config with `inbounds`, `outbounds`, and `routing`):**
  - `ServerCustomConfigActivity.kt:133` saves the verbatim `content` string alongside `CustomFmt.parse(content)`.
  - `AngConfigManager.kt:365` (`parseCustomConfigServer`) checks `server.contains("inbounds") && server.contains("outbounds") && server.contains("routing")` and stores the raw `server` string intact.
  - `CoreConfigManager.kt:100-170` parses the stored raw JSON as a generic Gson `JsonObject` (only adjusting `stats`/`policy` and injecting a `tun` inbound if needed), preserving all `"mirage"` outbound `"settings"` fields unchanged.
- **Avoid `EConfigType.CUSTOM_OUTBOUND` for Mirage without Kotlin changes:**
  - `CustomOutboundFmt.kt:13` deserializes a bare outbound fragment into the strongly-typed `V2rayConfig.OutboundBean`, whose `settings` field is `OutSettingsBean?` (`dto/V2rayConfig.kt:70`). Because `OutSettingsBean` does not declare `udpPort`, `psk`, `camouflage`, `sni`, `udpMode`, or `cipher`, re-serializing via `JsonUtil.toJsonPretty(it)` drops those fields.

### Files needed later for native `mirage://` URI import in v2rayNG

- `V2rayNG/app/src/main/java/com/v2ray/ang/AppConfig.kt` — add `const val MIRAGE = "mirage://"`
- `V2rayNG/app/src/main/java/com/v2ray/ang/enums/EConfigType.kt` — add `MIRAGE` enum value
- `V2rayNG/app/src/main/java/com/v2ray/ang/dto/V2rayConfig.kt` — extend `OutSettingsBean` with `udpPort`, `multiPort`, `ports`, `hopInterval`, `psk`, `camouflage`, `sni`, `udpMode`, `cipher`, `shaping`, `poolMinIdle`, `poolIdleTtl`, `muxConns`, `muxMaxStreams`, and `muxMaxLifetime` (which also fixes `CUSTOM_OUTBOUND`)
- `V2rayNG/app/src/main/java/com/v2ray/ang/fmt/MirageFmt.kt` (new) + register in `AngConfigManager.kt` (`configFmtParsers`, lines 44-58)
- `V2rayNG/app/src/main/java/com/v2ray/ang/core/CoreOutboundBuilder.kt` (`convert`, lines 25-38) — add `toOutboundMirage(profileItem)`

---

## Tailscale / Headscale Support

`integrations/xray/proxy/tailscale` adds native `"tailscale"` outbound and inbound handlers (plus `infra/conf/tailscale.go`) sharing a refcounted `tsnet` node registry backed by `sdk/go/tailnet`. Outbound dials route through Xray's `FinalMask` / `DialSystem` pipeline so Android `VpnService.protect` applies automatically; `infra/conf/xray.go` exempts `"tailscale"` inbounds from OS `port` validation. Export coexisting configs with `mirage export -c client.toml --format xray`; see [docs/tailscale.md](../tailscale.md).
