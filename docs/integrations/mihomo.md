# Mihomo (Clash.Meta), Clash Verge Rev & FlClash Integration

Native Mirage v2 (`type: mirage`) integration for **MetaCubeX/mihomo** and analysis of downstream clients (**Clash Verge Rev** and **FlClash**), backed by direct inspection of upstream source code.

---

## Inspected Upstream Commits & Toolchains

| Repository | Branch | Inspected Commit | Date | Notes |
| --- | --- | --- | --- | --- |
| `MetaCubeX/mihomo` | **`Meta`** | `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0` | `2026-12-12` | Upstream `go.mod` declares `go 1.20`; bumped to `go 1.24` by `apply.sh` to match `sdk/go/go.mod`. **Note:** default branch `main` (`008b91bfe8c0e2daca0ab69061efd9ea1ad71bd2`) is an unrelated Python package (`pyproject.toml`), not the Go core. |
| `clash-verge-rev/clash-verge-rev` | `dev`/HEAD | `bebdeb44c817111de0faa48abe8134e1678f8029` | `2026-12-24` | Tauri 2 + Rust + React frontend bundling `verge-mihomo` sidecar. Pins `tauri-plugin-mihomo` at `43648f00f599762d7db96179d6737046cbf293b4`. |
| `chen08209/FlClash` (redirects identically with `concord-net/FlClash`) | `main` | `3bd22c49e67c1ae805a6278d102bd317435ad844` | `2026-12-23` | **No longer uses Go `mihomo`.** Embeds the Rust **Concord** core submodule (`concord/` gitlink `75f4014f32e149732979cf167485820199263400`). |
| `concord-net/concord` (FlClash core submodule) | `main` | `fcd534e14290150415c52bff02509ad330499105` | `2026-12-21` | Public HEAD inspected separately (`crates/tsnet/go/go.mod` specifies `toolchain go1.27.3` for Tailscale only). |

> **Go toolchain note:** `sdk/go/go.mod` stays at `go 1.24`. Local verification ran with `go1.26.5 darwin/arm64` and `GOTOOLCHAIN=auto`. If an older local Go installation cannot satisfy a dependency directive, keep `GOTOOLCHAIN=auto` so Go downloads the required toolchain automatically.

---

## 1. Core Integration: `MetaCubeX/mihomo` (`Meta` branch)

### Upstream Extension Points

- **`constant/adapters.go`**
  - `AdapterType` enum (lines 18–58, ending at `GostRelay`) and `AdapterType.String()` (lines 175–257).
  - `C.ProxyAdapter` (lines 125–153): `Name()`, `Type()`, `Addr()`, `SupportUDP()`, `ProxyInfo()`, `MarshalJSON()`, `DialContext(ctx, metadata)`, `ListenPacketContext(ctx, metadata)`, `SupportUOT()`, `IsL3Protocol(metadata)`, `Unwrap(metadata, touch)`, `Close()`.
  - `C.Dialer` (lines 110–113): `DialContext(ctx, network, address)` and `ListenPacket(ctx, network, address, rAddrPort)`.
- **`adapter/outbound/base.go`**
  - `outbound.ProxyAdapter` (lines 23–27) embeds `C.ProxyAdapter` and adds `DialOptions() []dialer.Option` and `ResolveUDP(ctx, metadata) error`.
  - `Base` (lines 29–43) and `BaseOption` (lines 45–57) implement metadata, `DialOptions()` (lines 146–176), and `ResolveUDP()` (lines 178–187).
  - `BasicOption` (lines 193–207) parses `tfo`, `mptcp`, `interface-name`, `routing-mark`, `ip-version`, and `dialer-proxy` while marking internal fields `DialerForAPI`, `TunnelForAPI`, and `ProviderName` as `proxy:"-"`. `BasicOption.NewDialer(opts)` (lines 209–219) selects `DialerForAPI` first, then `proxydialer.NewByName(b.DialerProxy, b.NewTunnel())`, then `dialer.NewDialer(opts...)`.
  - `NewConn(c, a)` (lines 285–296) wraps non-`syscall.Conn` / non-`ipstackConn` connections with `N.NewDeadlineConn`. `NewPacketConn(pc, a)` (lines 329–340) wraps `net.PacketConn` with `N.NewEnhancePacketConn` and `N.NewDeadlineEnhancePacketConn`.
  - `NewAutoCloseProxyAdapter(proxy)` (lines 379–386) attaches ref-counted lifecycle cleanup calling `Close()` when outdated proxies are released.
- **`component/dialer/dialer.go` & `component/dialer/tfo.go`**
  - `dialer.Dialer.DialContext` (lines 423–425) supports both `"tcp"` and `"udp"`, resolves server hostnames through `resolver.ProxyServerHostResolver` (`parseAddr`, lines 380–408), and applies `DefaultSocketHook` (Android `VpnService.protect` in ClashMetaForAndroid), `interface-name` / `DefaultInterface` / `DefaultInterfaceFinder`, `routing-mark` / `DefaultRoutingMark`, `ip-version`, and `mptcp` inside `dialContext` (lines 140–192).
  - **TFO gotcha:** when `opt.tfo && !DisableTFO`, `dialContext` returns `dialTFO(...)` (`component/dialer/tfo.go`), a lazy TCP-only `*tfoConn` whose `Read` blocks until the first `Write`. Because Mirage calls `DialContext(ctx, "udp", ...)` for native UDP, `outbound_mirage.go` clears `tfo` on the UDP dialer when `option.TFO && option.DialerForAPI == nil && option.DialerProxy == ""`.
- **`component/proxydialer/byname.go` & `component/proxydialer/proxydialer.go`**
  - `byNameProxyDialer.DialContext` forwards to `proxyDialer.DialContext` (`proxydialer.go:24–51`). When `network` contains `"udp"`, `proxyDialer` opens `p.listenPacket(ctx, currentMeta)`, resolves the remote address via `pc.ResolveUDP`, and returns `N.NewBindPacketConn(pc, currentMeta.UDPAddr())`. That allows Mirage's `DialContext` hook to chain over `dialer-proxy` for both TCP and native UDP.
- **`adapter/parser.go` & `common/structure/structure.go`**
  - `ParseProxy` (lines 11–252) creates `structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})`, where `DefaultKeyReplacer` maps `_` → `-` (`common/structure/structure.go:22`), and `decodeStructFromMap` (`common/structure/structure.go:445`) automatically squashes anonymous embedded structs.
  - `ParseProxy` is called from `config/config.go:905` (main `proxies:`) and `adapter/provider/provider.go:449` (`proxy-providers:`).
  - `adapter/adapter.go:149` exposes `mapping["uot"] = p.SupportUOT()` on the REST API `/proxies` JSON payload.

### Files in `integrations/mihomo/`

- [`outbound_mirage.go`](../../integrations/mihomo/outbound_mirage.go) — copied to `adapter/outbound/mirage.go`. Embeds `*Base` and wraps `github.com/mirage-protocol/mirage-go/adapters/mihomo`, embedding `BasicOption` and `mirageadapter.Option` (so shaping, warm TCP pool, and rotating mux fields are inherited automatically via `structure.Decoder` with no extra glue). Wires `outbound.dialer.DialContext` into `adapterOpt.DialContext` (disabling `tfo` for UDP), calls `m.ResolveUDP(ctx, metadata)` in `ListenPacketContext`, returns `false` from `SupportUOT()` (Mirage runs UDP-over-TCP natively inside `ListenPacketContext`, not sing-box's `sp.udp-over-tcp.arpa` over `DialContext`), forwards `DialerProxy` in `ProxyInfo()`, and delegates `Close()`.
- [`mihomo.patch`](../../integrations/mihomo/mihomo.patch) — minimal diff against `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0` (also verified `git apply --check` clean on `Meta` `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`) adding `C.Mirage` in `constant/adapters.go` and `case "mirage":` in `adapter/parser.go`.
- [`apply.sh`](../../integrations/mihomo/apply.sh) — copies `outbound_mirage.go`, applies `mihomo.patch` (idempotently), bumps `go.mod` to `go 1.24`, adds `require`/`replace` for `github.com/mirage-protocol/mirage-go`, and optionally runs `go mod tidy`.

### Build & Verify

```bash
git clone --depth 1 --branch Meta https://github.com/MetaCubeX/mihomo.git /tmp/mihomo
./integrations/mihomo/apply.sh /tmp/mihomo --mirage-go-dir ./sdk/go --tidy
cd /tmp/mihomo
GOTOOLCHAIN=auto go build -o mihomo .
GOTOOLCHAIN=auto go vet ./adapter/outbound/... ./constant/...
# Note: bumping go.mod from go 1.20 to go 1.24 enables Go 1.24+'s printf vet check,
# which flags a pre-existing non-constant format string in upstream
# adapter/provider/override_expr.go:1081; pass -vet=off when running ./adapter/... tests.
GOTOOLCHAIN=auto go test -vet=off ./adapter/...

# Export a sample config (never use a file containing a real PSK in CI/docs)
cargo run -- export -c examples/client.toml --format mihomo > /tmp/mirage-mihomo.yaml
./mihomo -t -f /tmp/mirage-mihomo.yaml
```

For production builds referencing a published module version instead of a local checkout, omit `--mirage-go-dir`.

### Sample Mihomo YAML

Generated directly by `mirage export -c client.toml --format mihomo`:

```yaml
proxies:
  - name: mirage-node
    type: mirage
    server: "203.0.113.10"
    port: 30443
    udp-port: 30443
    # Optional TCP + UDP destination port range rotation (requires server REDIRECT -> 30443)
    # multi-port: false  # true = require `ports`, false = force fixed port/udp-port, omit = auto
    # ports: "30000-35000"
    # hop-interval: 30
    psk: "<BASE64URL_32BYTE_PSK>"
    camouflage: tls
    sni: "www.example.com"
    udp-mode: auto
    udp: true
    # Optional shaping preset: "balanced" (default), "fast", or "stealth"
    # shaping: balanced
    # Optional warm 1-to-1 TCP pool (FLAG_POOLED_TCP; fallback when mux fails)
    # pool-min-idle: 4   # 0..=8 (default 0)
    # pool-idle-ttl: 35  # 5..=300 s (default 35)
    # Optional Mirage v2.1 rotating multi-stream mux (FLAG_MUX = 0x04; leave mihomo smux off)
    # mux-conns: 4         # 0..=8 (0 = off)
    # mux-max-streams: 32  # 1..=128 (default 32)
    # mux-max-lifetime: 600 # 30..=3600 s (default 600)
    # Optional standard mihomo BasicOption fields (all supported):
    # interface-name: en0
    # routing-mark: 0
    # ip-version: dual
    # dialer-proxy: upstream-group
    # tfo: false  # applied to TCP only; native UDP ignores tfo
```

For full shaping preset parameters, Rust `[pool]` / `[mux]` TOML equivalents, and protocol details, see [docs/THIRD_PARTY_INTEGRATION.md](../THIRD_PARTY_INTEGRATION.md#2-native-go-sdk-sdkgomirage--core-adapters).

---

## 2. Clash Verge Rev (Drop-In Sidecar Replacement)

Based on `clash-verge-rev/clash-verge-rev` commit `bebdeb44c817111de0faa48abe8134e1678f8029`:

### Does Clash Verge Rev filter or reject `type: mirage`?

**No — YAML profiles with `type: mirage` work without modifying Clash Verge Rev.**

- **Config pipeline (Rust):** `src-tauri/src/enhance/chain.rs:54–60` loads `proxies` overrides as generic `clash_verge_config_render::SeqMap` with no proxy-type allowlist. `crates/clash-verge-proxy-view/src/groups.rs` only inspects `proxy-groups` / `proxy-providers`.
- **Validation (Rust):** `src-tauri/src/core/validate.rs:345–348` shells out directly to `core_command(clash_core)` with `["-t", "-d", app_dir_str, "-f", config_path]`, so the patched `verge-mihomo` binary validates `type: mirage` itself.
- **REST API `/proxies` (Rust):** `tauri-plugin-mihomo` (`src-tauri/Cargo.toml:99`, rev `43648f00f599762d7db96179d6737046cbf293b4`) deserializes unknown types into `ProxyType::Unknown(value)`. `src-tauri/src/feat/proxy_view.rs:44–47` maps `ProxyType::Unknown(value) => value.into()`, passing `"Mirage"` straight to the UI.
- **React UI:** `src/components/profile/proxy-item.tsx:59` renders `{proxy.type}` verbatim. `src/types/global.d.ts:720–741` restricts `IProxyConfig['type']` at TypeScript compile time only — there is no runtime filter.

### Sidecar Packaging & Replacement

- `src-tauri/src/config/verge.rs:240–242` restricts `clash_core` to `IVerge::VALID_CLASH_CORES = &["verge-mihomo", "verge-mihomo-alpha"]`, with `IVerge::BUNDLED_CLASH_CORE = "verge-mihomo"`.
- `src-tauri/src/utils/dirs.rs:78–91` and `src-tauri/src/core/manager/mod.rs:24–32`:
  - **`verge-mihomo` (bundled Tauri sidecar):** declared in `src-tauri/tauri.conf.json:17` (`externalBin: ["sidecar/verge-mihomo"]`) and `src-tauri/tauri.linux.conf.json:27–31` (`./sidecar/verge-mihomo`), resolved via `tauri::utils::platform::external_bin_dir()?` and launched with `shell.sidecar("verge-mihomo")`.
  - **`verge-mihomo-alpha` (external core):** resolved from `dirs::data_dir()/{APP_ID}-cores/verge-mihomo-alpha[.exe]` and launched with `shell.command(...)`.
- **Prebuild script:** `scripts/build/prebuild.mjs:68,219–230,276–316` expects `src-tauri/sidecar/verge-mihomo-<target-triple>[.exe]` and skips downloading if the file already exists (unless `FORCE` is set).
- **Service Mode SHA-256 verification:** `src-tauri/src/core/service.rs:506–590` (`install_service`, `stage_approved_core`, `ensure_approved_core`) computes `clash_verge_service_ipc::management::sha256_file` and compares it against the service's approved `CoreRequirement`. On Windows, `src-tauri/packages/windows/installer.nsi:715–716,1048–1050` invokes `clash-verge-service-install.exe --install-core "$INSTDIR\verge-mihomo.exe" --sha256 "${MIHOMO_SHA256}"`.

**To run Mirage in Clash Verge Rev:**
1. **Quick test (no app rebuild):** copy the patched `mihomo` binary to `<data_dir>/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha` (with `.exe` on Windows, `chmod +x` on Unix) and select **Mihomo Alpha** in Settings. If Service Mode is enabled, stage the updated core into the privileged helper with its SHA-256 digest:
   ```bash
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" \
     --install-core "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha" \
     --sha256 "$(shasum -a 256 '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha' | awk '{print $1}')"
   ```
   (Without `--install-core`, Service Mode silently keeps running the previously approved copy in `/Library/Application Support/clash-verge-service/cores/`.) Note that `IVerge::VALID_CLASH_CORES` does not accept custom names like `verge-mihomo-mirage`.
2. **Custom bundled build:** place the built binary at `src-tauri/sidecar/verge-mihomo-<rustc-host-triple>[.exe]` (e.g., `verge-mihomo-aarch64-apple-darwin`, `verge-mihomo-x86_64-unknown-linux-gnu`, `verge-mihomo-x86_64-pc-windows-msvc.exe`) before running the Tauri build (do not pass `FORCE` to `scripts/build/prebuild.mjs`, or it will overwrite the custom sidecar). On Windows installers, update `MIHOMO_SHA256` to match.

### Optional Changes for Native `mirage://` URI Import in Clash Verge Rev

Only needed if users should paste `mirage://...` links directly instead of YAML profiles:
1. Add `src/utils/uri-parser/mirage.ts` and register `mirage: URI_Mirage` in `URI_PARSERS` (`src/utils/uri-parser/index.ts:17–35`).
2. Add `'mirage'` (and `IProxyMirageConfig`) to `src/types/global.d.ts:720–741`.
3. Optionally add `ProxyType::Mirage` in `clash-verge-rev/tauri-plugin-mihomo` (otherwise `ProxyType::Unknown("Mirage")` already works).

---

## 3. FlClash (Important Architecture Change: Now Concord, Not Go `mihomo`)

Based on `chen08209/FlClash` commit `3bd22c49e67c1ae805a6278d102bd317435ad844` (`2026-12-23`):

### Current FlClash HEAD Cannot Use `integrations/mihomo/`

Contrary to older documentation (and one stale line in `FlClash/README.md` mentioning "The Go core"), **FlClash HEAD no longer contains `core/` or builds Go `mihomo` into `libclash`.**

- FlClash now embeds **Concord** (`concord-net/concord`), a **Rust** proxy core checked out as a git submodule at `concord/` (gitlink pinned to `75f4014f32e149732979cf167485820199263400` in FlClash HEAD; public `concord-net/concord` HEAD inspected at `fcd534e14290150415c52bff02509ad330499105`).
- Go is now only used to compile Concord's optional Tailscale library (`concord/crates/tsnet/go/go.mod`, requiring `toolchain go1.27.3`).
- `Makefile`'s `clean-core` target still removes `libclash` as a legacy cleanup path.

### How Current FlClash Builds Its Core

- **Desktop:** `plugins/setup/setup_hooks/lib/src/dist.dart` executes:
  ```bash
  cargo run --locked --target host-tuple -p xtask -- dist --target <triple> --out <out> --remap <root>=.
  ```
  with `CONCORD_PRODUCT_NAME` set, and publishes the resulting `concord` executable as `FlClashCore` (see `.agents/architecture.md`).
- **Android:** `android/core/build.gradle.kts` (`CargoBuild` task `cargoCore`) runs `xtask dist` for `armeabi-v7a`, `arm64-v8a`, and `x86_64` to produce `libconcord.so` (plus the Tailscale library), then compiles the Rust JNI glue in `android/core/jni` (`android/core/jni/src/concord.rs` over Concord's C ABI) into `libcore_jni.so` and stages all `.so` files into `jniLibs/<abi>/`.

### How Current FlClash & Concord Handle Proxy Types & URIs

- **Concord parser quarantines unknown types:** in `concord/crates/config/src/proxy/parse.rs:202,251`, any `type` outside `T0_PROXY_TYPES` / `T1_PROXY_TYPES` (including `mirage`) is **quarantined** with `"unknown proxy type 'mirage'"` instead of loaded.
- **Dart model & editor schema:**
  - `lib/models/clash_config.dart:230–258` (`customProxyTypes`) lists proxy types accepted by the custom-profile UI.
  - `lib/features/editor/generated/concord_tiers.dart:266–295` is generated from `concord/schema/config-schema.json` via `dart run tool/generate_concord_tiers.dart` (paired with hand-listed fields in `lib/features/editor/clash_schema.dart`).
- **URI schemes:** `lib/common/protocol.dart:8` defines `protocolSchemes = ['clash', 'clashmeta', 'flclash']`, and `lib/common/link.dart:36` only handles `install-config` subscription URLs — there is no per-node `mirage://` URI importer.

### Options for Running Mirage in FlClash

1. **Current FlClash HEAD (Concord-based):** implement Mirage in **Rust** inside the `concord` submodule (`crates/config/src/proxy/` + `crates/proxy/`, either porting or linking this repository's Rust Mirage crate / `libmirage` C ABI), then regenerate `concord/schema/config-schema.json` (`make core-schema`), regenerate `lib/features/editor/generated/concord_tiers.dart` (`dart run tool/generate_concord_tiers.dart`), and add `'mirage'` to `lib/models/clash_config.dart` and `lib/features/editor/clash_schema.dart`. Build packages with `dart run tool/package.dart <platform>`.
2. **Legacy pre-Concord FlClash forks (Go `mihomo`-based):** those older tags/forks that still compile Go `mihomo` into `libclash` (desktop shared library / Android `.aar` or JNI) can apply `integrations/mihomo/` directly to their `mihomo` source/replace tree and rebuild `libclash` via their Go/gomobile build script. (Not cloned or verified here; commit analysis above covers HEAD `3bd22c49` only.)

---

## Tailscale / Headscale Support

`integrations/mihomo/mihomo.patch` extends Mihomo's upstream `adapter/outbound/tailscale.go` (`with_gvisor && !no_tailscale`) with `advertise-routes`, `advertise-exit-node`, `inbound-forwards`, and `inbound-allow-ports` (deny-by-default two-way TCP/UDP mesh, lazy startup so `mihomo -t` never dials). It also adds an in-process `type: tailscale` proxy-provider (`adapter/provider/tailscale.go`) so Clash Verge Rev's **Proxies** tab shows live `🟢`/`🔴` peer cards with RTT ping, **Logs** prints online/offline transitions, and `GET /tailscale/peers` serves JSON over the Unix socket or TCP controller. Export coexisting configs with `mirage export -c client.toml --format mihomo`; see [docs/tailscale.md](../tailscale.md).
