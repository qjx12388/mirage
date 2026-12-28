<div align="center">

# Mirage

**High-randomness anti-DPI TCP/UDP proxy protocol**  
Rust Edition 2024 (MSRV 1.91) · Pure-Go SDK (`Mihomo`, `sing-box`, `Xray-core`) · C-ABI Library (`libmirage`)

**English** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [Español](README.es.md) | [العربية](README.ar.md)

[![Release](https://img.shields.io/badge/release-v2.1.1-38bdf8?style=flat-square)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)
[![Protocol](https://img.shields.io/badge/wire-Mirage%20v2.1-818cf8?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/rust-1.91%2B%20%28Edition%202024%29-f97316?style=flat-square)](#build-from-source)
[![Go SDK](https://img.shields.io/badge/go%20sdk-1.24%2B-06b6d4?style=flat-square)](sdk/go)
[![Tests](https://img.shields.io/badge/tests-68%20Rust%20%2B%2036%20Go%20--race-4ade80?style=flat-square)](#testing--verification)

[Pre-Built Downloads](#pre-built-downloads-v211) · [Server Deployment](#server-installation--configuration) · [Client Setup](#client-configuration--cli-workflow) · [App Integrations](#client-application-integrations) · [Performance](#performance-highlights-v211) · [Troubleshooting](#troubleshooting--faq)

</div>

---

## Table of Contents

- [Key Features & Architecture](#key-features--architecture)
- [Pre-Built Downloads (`v2.1.1`)](#pre-built-downloads-v211)
- [Server Installation & Configuration](#server-installation--configuration)
  - [Step 1: Install Binary & Verify Checksum](#step-1-install-binary--verify-checksum)
  - [Step 2: Generate Key & Configure `server.toml`](#step-2-generate-key--configure-servertoml)
  - [Step 3: Deploy with `systemd`](#step-3-deploy-with-systemd)
  - [Step 4: Firewall & Optional Multi-Port Rotation](#step-4-firewall--optional-multi-port-rotation)
  - [Step 5: Linux Kernel & TCP BBR Tuning](#step-5-linux-kernel--tcp-bbr-tuning)
  - [Step 6: Active-Probe Decoy & Health Check](#step-6-active-probe-decoy--health-check)
- [Client Configuration & CLI Workflow](#client-configuration--cli-workflow)
  - [Native Rust System TUN Client](#native-rust-system-tun-client)
  - [`mirage://` Share URI & Export/Import](#mirage-share-uri--exportimport)
  - [Shaping Presets, Pool & Mux Tuning](#shaping-presets-pool--mux-tuning)
- [Client Application Integrations](#client-application-integrations)
  - [Compatibility Matrix](#compatibility-matrix)
  - [Clash Verge Rev (Mihomo Core)](#clash-verge-rev-mihomo-core)
  - [v2rayN (`sing-box` & `Xray-core`)](#v2rayn-sing-box--xray-core)
  - [v2rayNG (Android)](#v2rayng-android)
  - [Hiddify, FlClash & Native Mobile SDK (`libmirage`)](#hiddify-flclash--native-mobile-sdk-libmirage)
- [Performance Highlights (`v2.1.1`)](#performance-highlights-v211)
- [Repository Overview](#repository-overview)
- [Testing & Verification](#testing--verification)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Tailscale & Headscale Coexistence](#tailscale--headscale-coexistence)

---

## Key Features & Architecture

Mirage v2.1 is a clean-sheet anti-DPI proxy protocol with zero legacy proxy wrappers—every binary, Go SDK adapter, and C-ABI library speaks the **Mirage v2** wire protocol directly.

<p align="center">
  <img src="docs/screenshots/protocol-architecture.png" alt="Mirage v2.1 wire and proxy architecture diagram" width="100%" />
</p>

- **Wire Camouflage Modes**:
  - `tls` *(default)*: Wraps `ClientInit` in a valid TLS 1.3 `ClientHello` with SNI bound into AEAD AAD, `ServerInit` in `ServerHello` + `ChangeCipherSpec` + `ApplicationData`, and data frames in RFC 8446-style `ApplicationData` records.
  - `printable`: Prepends 24 fresh CSPRNG printable ASCII bytes (`0x21..=0x7E`) authenticated as AAD (satisfies entropy-detector printable exemptions Ex2/Ex4).
  - `none`: Raw AEAD ciphertext with encrypted frame lengths (~7.99 bits/byte entropy).
- **Cryptography & Forward Secrecy**:
  - **TCP & UDP-over-TCP**: 1-RTT forward secrecy via ephemeral `X25519` ECDH (public keys encrypted on the wire, contributory check enforced), `BLAKE3` v2 key derivation bound to the handshake transcript, auto-negotiated hardware **`AES-256-GCM`** with **`ChaCha20Poly1305`** fallback, single-AEAD TLS framing, 64 KiB buffered lazy read-ahead + bulk write batching, and automatic key ratcheting every `2^20` frames. Half-close sends an in-band encrypted `Close` frame to avoid middlebox RSTs.
  - **Native UDP**: 0-RTT per-datagram C2SP `XAES-256-GCM` (24-byte nonce), hourly epoch keys (`±1` boundary window), NAT rebinding, 2048-bit sliding replay window, 32-packet burst drains, and automatic failover to `UDP-over-TCP` in `udp_mode = "auto"`. Set `udp_mode = "over_tcp"` if forward secrecy is also required for UDP.
- **Multiplexing, Pooling & Port Rotation**:
  - **`FLAG_MUX` (`0x04`)**: Rotating multi-stream multiplexing with 4 MiB per-stream receive windows, `MuxOpen` + first `MuxData` coalescing (2 ms timer fallback for server-speaks-first protocols), explicit `Warmup()`, 15 s proactive pre-rotation overlap dial, and automatic fallback to warm `FLAG_POOLED_TCP` / direct TCP.
  - **Optional TCP+UDP Multi-Port Rotation**: Rotate new TCP flows and native UDP sockets randomly across a port range (e.g., `30000-35000`) paired with server-side `REDIRECT` rules—toggleable via `multi_port = true | false`.
- **Stochastic Traffic Morphing**: Per-session `SessionMorphProfile` backed by a zero-syscall session PRNG (`BLAKE3-XOF` in Rust, `ChaCha8` in Go) splits early-flight frames with irregular lengths, random padding, optional jitter, and cover chaff, then tapers to bulk framing (`<2%` overhead). Built-in presets: `balanced` *(default)*, `fast`, and `stealth`.
- **Active-Probe, DNS & SSRF Defenses**: Bounded timestamp window (`±60s`), two-generation fail-closed `ReplayCache` (committed only after AEAD succeeds), verbatim decoy splicing to `fallback_addr` (or semaphore-capped silent-drain tarpit) for invalid TCP probes, silent drop for invalid UDP packets, server-side bounded TTL `DnsCache` (`30s`, max 1024 entries) + IPv4-first Happy Eyeballs (`150 ms` stagger), and an SSRF guard blocking loopback, RFC1918, CGNAT, link-local, multicast, ULA, and non-public NAT64 targets (`allow_private_targets = false`).

---

## Pre-Built Downloads (`v2.1.1`)

Download pre-compiled packages from [GitHub Releases (`v2.1.1`)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1) (or [`releases/latest`](https://github.com/qjx12388/mirage/releases/latest)). All archives ship with checksum manifests:

- `SHA256SUMS.txt` — SHA-256 digests of the release `.tar.gz` / `.zip` / `.aar` archives.
- `BINARY_SHA256SUMS.txt` — SHA-256 digests of the **extracted executables** (usable directly with Clash Verge Rev's `--sha256` Service Mode staging flag).

| Package Family | Platforms & Architectures | Use Case |
| :--- | :--- | :--- |
| **`mirage-v2.1.1-*`** | `linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64` (`.tar.gz`), `windows-amd64` (`.zip`) | VPS server, native Rust TUN client, CLI (`keygen`, `export`, `import`) |
| **`mihomo-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | Clash Verge Rev (`verge-mihomo-alpha`) & standalone Mihomo (`Meta`) |
| **`sing-box-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN (`bin/sing_box/`) & standalone `sing-box` |
| **`xray-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN (`bin/xray/`) & standalone `Xray-core` |
| **`v2rayNG-libv2ray-mirage-v2.1.1-android.aar`** | Android (API 24+) | v2rayNG / `AndroidLibXrayLite` custom build |
| **`libmirage-v2.1.1-ios-xcframework.zip`** | iOS / macOS (`XCFramework`) | Swift `NEPacketTunnelProvider` apps & Apple native integration |
| **`libmirage-v2.1.1-android-jni.tar.gz`** | Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | Native Android JNI / C / C++ integration |

---

## Server Installation & Configuration

<p align="center">
  <img src="docs/screenshots/server-deploy-workflow.png" alt="Linux VPS server installation and deployment workflow" width="100%" />
</p>

> **Prerequisites:** A Linux VPS (Debian/Ubuntu recommended) with root/`sudo` access, synchronized system clock (NTP), and at least ~64 MiB free RAM (live RSS is typically `1.6–3.4 MiB`).

### Step 1: Install Binary & Verify Checksum

Download the static release archive matching your CPU architecture (`amd64` or `arm64`) and verify its SHA-256 digest:

```bash
VER=v2.1.1
ARCH=amd64   # change to arm64 on ARM servers
BASE="https://github.com/qjx12388/mirage/releases/download/${VER}"

curl -fsSLO "${BASE}/mirage-${VER}-linux-${ARCH}.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "mirage-${VER}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/mirage /etc/mirage
sudo tar -xzf "mirage-${VER}-linux-${ARCH}.tar.gz" -C /opt/mirage
sudo chmod 755 /opt/mirage/mirage
/opt/mirage/mirage --version
```

<details id="build-from-source">
<summary><b>Alternative: Build from Source (Rust 1.91+ / musl static)</b></summary>

```bash
cargo build --release
./target/release/mirage --version

# Static Linux musl build (enable pure-blake3 to avoid C/asm toolchains when cross-compiling)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --features pure-blake3
```

</details>

### Step 2: Generate Key & Configure `server.toml`

Generate a fresh 256-bit base64url pre-shared key and create `/etc/mirage/server.toml` (readable only by the service user):

```bash
/opt/mirage/mirage keygen
```

You can also start from [examples/server.toml](examples/server.toml). Paste the generated key into `psk`:

```toml
# /etc/mirage/server.toml
tcp_listen = "0.0.0.0:30443"
udp_listen = "0.0.0.0:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# Wire camouflage: "tls" (recommended), "printable", or "none"
camouflage = "tls"
tls_sni = "www.example.com"

# Optional decoy server for active-probe fallback (receives verbatim initial bytes).
# Comment out to use the built-in semaphore-capped silent-drain tarpit.
fallback_addr = "127.0.0.1:8443"

# Data-plane cipher: "auto" (prefers AES-256-GCM on hardware AES), "aes256gcm", or "chacha20poly1305"
cipher = "auto"
# Traffic shaping preset: "balanced" (default), "fast", or "stealth"
shaping_profile = "balanced"

# Keep false in production to block SSRF into loopback/RFC1918/ULA/NAT64 networks
allow_private_targets = false
max_clock_skew_secs = 60
max_probe_tasks = 256
max_idle_pool_sessions = 128
pool_idle_timeout_secs = 60
max_mux_sessions = 64
```

<details>
<summary><b>Full <code>ServerConfig</code> Reference (from <code>src/config.rs</code>)</b></summary>

| Field | Default | Bounds / Values | Description |
| :--- | :--- | :--- | :--- |
| `tcp_listen` | *(required)* | `SocketAddr` | TCP listen address (e.g., `"0.0.0.0:30443"` or `"[::]:30443"`) |
| `udp_listen` | `tcp_listen` | `SocketAddr` | Optional separate UDP listen address for native UDP |
| `psk` | *(required)* | 43-char base64url | 256-bit pre-shared key from `mirage keygen` |
| `camouflage` | `"tls"` | `tls` / `printable` / `none` | Outer wire camouflage mode (must match clients) |
| `tls_sni` | `"www.example.com"` | ASCII domain (`<= 253 B`) | SNI bound into TLS `ClientHello` AEAD AAD (must match clients) |
| `fallback_addr` | `None` | `host:port` | Decoy endpoint receiving verbatim invalid TCP probe bytes |
| `cipher` | `"auto"` | `auto` / `aes256gcm` / `chacha20poly1305` | TCP data-plane AEAD preference |
| `shaping_profile` | `None` (uses `[shaping]` = `balanced`) | `balanced` / `fast` / `stealth` | Server-to-client traffic shaping preset |
| `allow_private_targets` | `false` | `bool` | **Keep `false` in production** (SSRF protection) |
| `max_clock_skew_secs` | `60` | `1..=600` | Accepted handshake timestamp drift window (`±N` seconds) |
| `max_probe_tasks` | `256` | `>= 1` | Semaphore cap on concurrent decoy/tarpit tasks |
| `max_idle_pool_sessions` | `128` | `>= 1` | Max concurrent idle `FLAG_POOLED_TCP` sessions |
| `pool_idle_timeout_secs` | `60` | `5..=600` | Idle timeout before closing unused pooled TCP sessions |
| `max_mux_sessions` | `64` | `>= 1` | Max concurrent inbound `FLAG_MUX` sessions |
| `[shaping]` | `balanced` values | See [PROTOCOL.md](docs/PROTOCOL.md#11-shaping-presets-shaping_profile) | Fine-grained shaping overrides (used when `shaping_profile` is omitted) |

</details>

### Step 3: Deploy with `systemd`

Create an unprivileged `mirage` user, lock down config permissions, and install a hardened unit file:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mirage 2>/dev/null || true
sudo chown root:mirage /etc/mirage/server.toml
sudo chmod 640 /etc/mirage/server.toml

sudo tee /etc/systemd/system/mirage.service > /dev/null <<'EOF'
[Unit]
Description=Mirage v2 Anti-DPI Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mirage
Group=mirage
ExecStart=/opt/mirage/mirage server -c /etc/mirage/server.toml
Restart=on-failure
RestartSec=3
MemoryMax=128M
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
AmbientCapabilities=
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now mirage
sudo systemctl status mirage --no-pager
```

### Step 4: Firewall & Optional Multi-Port Rotation

Open the base TCP + UDP port on both the host firewall and your cloud provider VPC / Security Group:

```bash
sudo ufw allow 30443/tcp
sudo ufw allow 30443/udp
```

*(Optional)* To enable client-side TCP + UDP port hopping (e.g., `30000-35000`), redirect that range to `30443` in the kernel—**no `server.toml` changes or restarts are required**:

```bash
# Replace eth0 with your public interface (`ip route get 1.1.1.1`)
IFACE=eth0

# iptables
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p tcp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo ufw allow 30000:35000/tcp
sudo ufw allow 30000:35000/udp

# Persist across reboots (Debian/Ubuntu)
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

<details>
<summary><b>Alternative: <code>nftables</code> Redirect Rule</b></summary>

```bash
sudo nft add table ip mirage_nat
sudo nft 'add chain ip mirage_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
sudo nft add rule ip mirage_nat prerouting iifname "eth0" tcp dport 30000-35000 redirect to :30443
sudo nft add rule ip mirage_nat prerouting iifname "eth0" udp dport 30000-35000 redirect to :30443
```

</details>

### Step 5: Linux Kernel & TCP BBR Tuning

Recommended sysctl settings for high-BDP WAN links and responsive muxed streams:

```bash
sudo tee /etc/sysctl.d/99-mirage-tuning.conf > /dev/null <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.ipv4.tcp_rmem = 4096 87380 8388608
net.ipv4.tcp_wmem = 4096 65536 8388608
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_fastopen = 3
EOF

sudo sysctl --system
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc
```

### Step 6: Active-Probe Decoy & Health Check

- **Decoy (`fallback_addr`)**: When set (e.g., to a local Nginx/Caddy HTTPS listener on `127.0.0.1:8443` serving a certificate matching `tls_sni`), invalid/replayed TCP handshakes are spliced verbatim so active probers complete a genuine TLS handshake with the decoy. If omitted or unreachable, invalid TCP probes enter a semaphore-capped randomized silent-drain tarpit. Invalid UDP packets are always silently dropped (`0` bytes emitted).
- **NTP Clock Check**: Handshakes enforce `±max_clock_skew_secs` (default `60s`). Confirm time sync with `timedatectl status`.
- **Logs & Memory**: Inspect with `sudo journalctl -u mirage -n 50 --no-pager` and verify `MemoryCurrent` / `NRestarts=0` with `systemctl show mirage -p ActiveState,NRestarts,MemoryCurrent`.

---

## Client Configuration & CLI Workflow

<p align="center">
  <img src="docs/screenshots/client-config-workflow.png" alt="Native Rust client configuration, TUN launch, and export pipeline" width="100%" />
</p>

### Native Rust System TUN Client

Start from [examples/client.toml](examples/client.toml) (or import a `mirage://` URI). Replace `203.0.113.10` and `<BASE64URL_32BYTE_PSK>` with your server details:

```toml
# client.toml
server_tcp = "203.0.113.10:30443"
server_udp = "203.0.113.10:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# Optional TCP + UDP destination port range rotation (requires server REDIRECT -> 30443)
# multi_port = true
# ports = "30000-35000"
# hop_interval_secs = 30

# Must match server camouflage mode & SNI
camouflage = "tls"
tls_sni = "www.example.com"
udp_mode = "auto"            # "auto" | "native" | "over_tcp"
cipher = "auto"              # "auto" | "aes256gcm" | "chacha20poly1305"
shaping_profile = "balanced" # "balanced" | "fast" | "stealth"
max_clock_skew_secs = 60

[tun]
enabled = true
address = "10.88.0.2"
peer = "10.88.0.1"
prefix_len = 24
mtu = 1400
auto_route = false           # defaults to false; pass --auto-route with sudo
# dns_override = "1.1.1.1:53"
bypass_cidrs = []
tcp_window_bytes = 1048576   # 1 MiB (~45+ Mbps/flow @ 180 ms RTT)
offload = false              # opt-in Linux IFF_VNET_HDR GSO/GRO (no-op on macOS)

[pool]
min_idle = 2                 # 0-RTT FLAG_POOLED_TCP fallback pool (0 disables)
idle_ttl_secs = 35

[mux]
max_conns = 4                # FLAG_MUX rotating connections (0 disables, max 8)
max_streams = 32             # max concurrent streams per mux connection
max_lifetime_secs = 600      # v2.1.1 default (15 s proactive overlap dial)
idle_timeout_secs = 180      # v2.1.1 default
```

Run with `--auto-route` (RAII automatically restores routes on exit / `Ctrl-C`):

```bash
sudo ./mirage client -c client.toml --auto-route
```

Manual split-default route helpers are also provided in [scripts/route-macos.sh](scripts/route-macos.sh) and [scripts/route-linux.sh](scripts/route-linux.sh).

### `mirage://` Share URI & Export/Import

One `client.toml` exports natively to every supported format (no wrapper conversions):

```bash
mirage export -c client.toml --format uri
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# Import a share URI back into client.toml (written with mode 0600 on Unix)
mirage import "mirage://<BASE64URL_32BYTE_PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#Mirage-v2" -o client.toml
```

<p align="center">
  <img src="docs/screenshots/cli-export-import.png" alt="Mirage v2.1.1 CLI help, keygen, and native export output" width="100%" />
</p>

| URI Parameter | Example | Description |
| :--- | :--- | :--- |
| `<psk>` | 43-char base64url | 256-bit pre-shared key (`+`/`/`/`=` standard Base64 accepted & canonicalized) |
| `camo` | `tls` / `printable` / `none` | Outer wire camouflage mode |
| `sni` | `www.example.com` | TLS SNI (percent-encoded if needed) |
| `udp` | `auto` / `native` / `over_tcp` | UDP transport & failover mode |
| `udp_port` | `30443` | Optional separate UDP port (omitted when equal to TCP port) |
| `multi_port` | `1` / `0` / `true` / `false` | Optional toggle for TCP+UDP port range rotation |
| `ports` | `30000-35000` | Comma-separated ports or ranges (required when `multi_port=1`) |
| `hop_interval` | `30` | UDP hop interval in seconds (`5..=3600`, default `30`) |
| `#<tag>` | `#Mirage-v2` | Optional display node label |

### Shaping Presets, Pool & Mux Tuning

| Preset | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_pad_max` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`** *(default)* | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `96` |
| **`fast`** | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `32` |
| **`stealth`** | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `128` |

Cross-core field mapping for shaping, warm TCP pool, and `FLAG_MUX` (see [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) for full details):

| Parameter | Rust TOML | Mihomo YAML | `sing-box` JSON | `Xray-core` JSON | Bounds & Default |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Shaping preset | `shaping_profile` | `shaping` | `shaping` | `shaping` | `balanced` (default), `fast`, `stealth` |
| Pool min idle | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` | `0..=8` (default `0`) |
| Pool idle TTL (s) | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` | `5..=300` (default `35`) |
| Mux connections | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` | `0..=8` (`0` = off) |
| Mux max streams/conn | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` | `1..=128` (default `32`) |
| Mux max lifetime (s) | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` | `30..=3600` (default `600`) |
| Mux idle timeout (s) | `[mux] idle_timeout_secs` | *(SDK default)* | *(SDK default)* | *(SDK default)* | `15..=600` (default `180`) |

> **Important:** Leave core-native mux wrappers (Mihomo `smux`, `sing-box` `multiplex`, Xray `mux`) **disabled** on Mirage outbounds. `mux-conns` / `mux_conns` / `muxConns` drives Mirage v2.1's native `FLAG_MUX` directly.

---

## Client Application Integrations

### Compatibility Matrix

| Client | Core / Binding | Integration Path | Guide |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo` (`Meta`) | Drop-in `verge-mihomo-alpha` + YAML (zero app rebuild) | [mihomo.md](docs/integrations/mihomo.md) |
| **v2rayN** | `sing-box` **or** `Xray-core` | Drop-in core binary + Custom JSON (zero C# changes) | [singbox.md](docs/integrations/singbox.md) · [xray.md](docs/integrations/xray.md) |
| **v2rayNG** (Android) | `AndroidLibXrayLite` (`libv2ray.aar`) | Prebuilt `.aar` + **`CUSTOM` full JSON** | [xray.md](docs/integrations/xray.md) |
| **Hiddify** | `hiddify-core` (`hiddify-sing-box`) | Port patch into `hiddify-sing-box` submodule | [singbox.md](docs/integrations/singbox.md) |
| **FlClash** | Rust **Concord** (HEAD) | Cannot use Go `mihomo` on HEAD; integrate Rust Mirage in `concord/` | [mihomo.md](docs/integrations/mihomo.md) |
| **iOS / Android / C / C++** | `libmirage` + [include/mirage.h](include/mirage.h) | Prebuilt `XCFramework` / Android JNI `.so` | [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) |

### Clash Verge Rev (Mihomo Core)

<p align="center">
  <img src="docs/screenshots/clash-verge-workflow.png" alt="Clash Verge Rev integration workflow with Mihomo Alpha, Service Mode staging, and profile UI" width="100%" />
</p>

1. **Download & place the patched Mihomo binary** in Clash Verge Rev's external core slot (`verge-mihomo-alpha`), matching your OS/architecture (`darwin-arm64` Apple Silicon, `darwin-amd64` Intel Mac, `linux-amd64`, `linux-arm64`, `windows-amd64`, `windows-arm64`):
   - **macOS:** `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`
     *(Run `xattr -dr com.apple.quarantine <path> && chmod +x <path>` to clear Gatekeeper quarantine.)*
   - **Linux:** `~/.local/share/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha` (`chmod +x`)
   - **Windows:** `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-cores\verge-mihomo-alpha.exe`
2. **Select the core in Settings**: Open **Settings → Clash Core**, select **Mihomo Alpha**, and **do NOT click the Core Update button** (updating overwrites your Mirage build with stock Mihomo).
3. **Stage for Service Mode / TUN Mode (Clash Verge Rev 2.6+)**: Verify the executable hash against `BINARY_SHA256SUMS.txt`, then register the core with the privileged helper. Without this step, Service Mode keeps launching the old stock binary and returns `proxy 0: unsupport proxy type: mirage`:
   ```bash
   # macOS
   CORE="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha"
   SHA="$(shasum -a 256 "$CORE" | awk '{print $1}')"
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" --install-core "$CORE" --sha256 "$SHA"
   ```
   *(On Windows, use `clash-verge-service-install.exe --install-core "<path>\verge-mihomo-alpha.exe" --sha256 "<sha256>"` from an elevated prompt. See [docs/integrations/mihomo.md](docs/integrations/mihomo.md) for bundled sidecar builds.)*
4. **Create or extend a YAML profile** (you can generate the `proxies:` block directly with `mirage export -c client.toml --format mihomo`):
   ```yaml
   proxies:
     - name: Mirage-v2
       type: mirage
       server: "203.0.113.10"
       port: 30443
       udp-port: 30443
       psk: "<BASE64URL_32BYTE_PSK>"
       camouflage: tls
       sni: "www.example.com"
       udp-mode: auto
       udp: true
       shaping: balanced
       pool-min-idle: 2
       mux-conns: 4
       mux-max-streams: 32
       mux-max-lifetime: 600
       # Optional multi-port rotation:
       # multi-port: true
       # ports: "30000-35000"
       # hop-interval: 30

   proxy-groups:
     - name: PROXY
       type: select
       proxies:
         - Mirage-v2
         - DIRECT

   rules:
     - MATCH,PROXY
   ```
   > **Tip when layering rules onto an existing profile:** Save enhancements in order: **Edit Groups → Edit Rules → Extend Config** *(per-profile right-click → **Extend Config**; omit `tun.enable` from the YAML so the UI TUN toggle stays in control)*. On macOS Clash Verge Rev 2.6+, config validation (`-t`) runs `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` while Service Mode runs the copy staged via `clash-verge-service-install --install-core`, so update **both** copies to `v2.2.2+` (if `cp` hits `Operation not permitted`, grant App Management permission or replace it via Finder → **Show Package Contents**). Validate locally with `verge-mihomo-alpha -t -f config.yaml`.

### v2rayN (`sing-box` & `Xray-core`), v2rayNG & Mobile SDKs

<p align="center">
  <img src="docs/screenshots/multi-app-integrations.png" alt="Client ecosystem integration workflows for v2rayN, v2rayNG, libmirage, Hiddify, and FlClash" width="100%" />
</p>

#### v2rayN (`sing-box` & `Xray-core`)

No C# changes are required—replace the core executable inside v2rayN's `bin/` directory and import custom JSON:

- **`sing-box` path**: Replace `<v2rayN>/bin/sing_box/sing-box` (`.exe` on Windows) with `sing-box-mirage-v2.1.1-*`. Run `mirage export -c client.toml --format sing-box > mirage-sb.json`, verify with `sing-box check -c mirage-sb.json`, and import as a **Custom Outbound** or **Full Custom JSON** (`Core: sing_box`). Leave `multiplex` unset. See [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **`Xray-core` path**: Replace `<v2rayN>/bin/xray/xray` (`.exe` on Windows) with `xray-mirage-v2.1.1-*`. Use **Servers → Add custom configuration server** (`Core: Xray`) with a full JSON config (`inbounds` + `outbounds` from `mirage export --format xray` + `routing`), and verify with `xray run -test -c mirage-xray-full.json`. Leave Xray's built-in `"mux"` disabled. See [docs/integrations/xray.md](docs/integrations/xray.md).

```json
{
  "inbounds": [
    { "tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": { "udp": true } }
  ],
  "outbounds": [
    {
      "tag": "mirage-out",
      "protocol": "mirage",
      "settings": {
        "address": "203.0.113.10",
        "port": 30443,
        "udpPort": 30443,
        "psk": "<BASE64URL_32BYTE_PSK>",
        "camouflage": "tls",
        "sni": "www.example.com",
        "udpMode": "auto",
        "shaping": "balanced",
        "poolMinIdle": 2,
        "muxConns": 4,
        "muxMaxStreams": 32,
        "muxMaxLifetime": 600
      }
    }
  ],
  "routing": { "domainStrategy": "AsIs", "rules": [] }
}
```

#### v2rayNG (Android)

1. Use the prebuilt `v2rayNG-libv2ray-mirage-v2.1.1-android.aar` release asset (copied as `libv2ray.aar` into v2rayNG's Android libs directory; see [docs/integrations/xray.md](docs/integrations/xray.md) for rebuilding via `gomobile`).
2. Import via **`CUSTOM` (Full Custom JSON)** using the full Xray config above. **Do NOT use `CUSTOM_OUTBOUND`**—upstream `OutSettingsBean` drops Mirage fields (`psk`, `udpPort`, `camouflage`, `sni`, `muxConns`, etc.).
3. `CoreVpnService` applies `addDisallowedApplication(selfPackageName)` automatically so Mirage outbound sockets bypass the Android VPN loop.

#### Hiddify, FlClash & Native Mobile SDK (`libmirage`)

- **Hiddify (`hiddify-core`)**: Port the `sing-box` Mirage outbound into the `./hiddify-sing-box` submodule (JSON import works immediately once registered). **Security caveat:** `v2/config/sanitize.go` does not currently redact `psk` in diagnostic exports—add `"psk"` to `sensitiveConfigKey` before sharing bundles. See [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **FlClash**: Current HEAD embeds the Rust **Concord** core (not Go `mihomo`), so `integrations/mihomo/` applies only to legacy pre-Concord forks. Concord integration requires linking Rust Mirage inside `concord/` and regenerating schemas. See [docs/integrations/mihomo.md](docs/integrations/mihomo.md).
- **iOS / macOS / Android Native (`libmirage`)**: Link `libmirage-v2.1.1-ios-xcframework.zip` (`NEPacketTunnelProvider`) or `libmirage-v2.1.1-android-jni.tar.gz` with [include/mirage.h](include/mirage.h) (`mirage_client_new_from_uri`, `mirage_tcp_connect`/`read`/`write`/`close_write`, `mirage_udp_open`/`send`/`recv`).
- **Closed-source apps (e.g., Shadowrocket)**: Unmodified App Store binaries cannot decode a newly invented wire protocol natively. Supporting Mirage in Shadowrocket requires upstream adoption of [docs/PROTOCOL.md](docs/PROTOCOL.md) or linking `libmirage`.

---

## Performance Highlights (`v2.1.1`)

Local in-memory micro-benchmarks (Apple M2 Max, `darwin/arm64`, release profile) and production server measurements (1 GB RAM `e2-micro` class x86_64 VPS):

| Benchmark / Metric | Result | Notes |
| :--- | ---: | :--- |
| Rust 64 MiB duplex TLS (`AES-256-GCM`) | **`1,383.9–1,417.0 MiB/s`** | Hardware AES + single-AEAD TLS + 64 KiB read-ahead & batching (**~5.1×** vs v1 `274.3 MiB/s`) |
| Rust 64 MiB duplex TLS (`ChaCha20Poly1305`) | **`340.8 MiB/s`** | Fallback for devices without hardware AES (`+24.2%` vs v1) |
| Go `BenchmarkMuxThroughput` (`FLAG_MUX`) | **`1,074.86 MB/s`** | Dedicated `writeLoop` + 64 KiB bulk batching + pooled chunk FIFO |
| Go `BenchmarkUDPDatagram` (`XAES-256-GCM`) | **`1,118 ns/op`** | 14 allocs/op, `ChaCha8` nonce generator, hourly cached epoch keys |
| Linux VPS live RSS (`mirage.service`) | **`1.6–3.4 MiB`** | Well within `MemoryMax=128M` |

Full v1 → v2 analysis and attribution: **[English](docs/PERFORMANCE_REPORT.md)** · **[简体中文](docs/PERFORMANCE_REPORT.zh-CN.md)**. *(Real WAN throughput remains bounded by ISP bandwidth, RTT, and early-flight shaping when `jitter_max_ms > 0`.)*

---

## Repository Overview

| Path | Description |
| :--- | :--- |
| `src/` | Rust core: crypto, obfuscation/morphing, framing, replay cache, DNS cache/Happy Eyeballs, server, TUN client, CLI, URI/export, C-ABI FFI |
| `include/mirage.h` | C-ABI header for `libmirage` |
| `sdk/go/mirage` | Pure-Go Mirage v2 client SDK (`DialContext` hook, `Warmup()`, `FLAG_MUX`, warm pool, `Close()`) |
| `sdk/go/adapters/` | Native `Mihomo`, `sing-box`, and `Xray-core` outbound adapters |
| `integrations/` | Minimal upstream core patches & scripts for [mihomo](integrations/mihomo/), [sing-box](integrations/singbox/), and [Xray-core](integrations/xray/) |
| `examples/` | Sample [server.toml](examples/server.toml) and [client.toml](examples/client.toml) |
| `scripts/` | Manual split-default route helpers ([route-linux.sh](scripts/route-linux.sh), [route-macos.sh](scripts/route-macos.sh)) |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md), [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md), [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) ([zh-CN](docs/PERFORMANCE_REPORT.zh-CN.md)), [integrations/](docs/integrations/mihomo.md) ([sing-box](docs/integrations/singbox.md), [xray](docs/integrations/xray.md)), and `screenshots/` |
| `tests/` | Anti-detection, C-ABI FFI, integration, rootless virtual TUN, and ignored live-server E2E tests |

---

## Testing & Verification

```bash
# Rust lint & tests (68 local tests passed; 4 ignored: bench + live E2E)
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# Go SDK & adapters (36 top-level tests passed under -race against live Rust server)
cd sdk/go && go test -v -race ./... && go vet ./...

# Opt-in live remote server E2E test (ignored by default)
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="Cargo clippy and cargo test results across all targets on v2.1.1" width="100%" /><br />
      <sub><b>Rust Lint &amp; Test Suite</b> — Clippy clean + 68 passing local tests across unit, anti-detection, FFI, integration, and virtual TUN</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="Go SDK race interop tests and libmirage dylib install_name on v2.1.1" width="100%" /><br />
      <sub><b>Go Interop &amp; C-ABI</b> — 36 Go SDK &amp; adapter tests passing under <code>-race</code> + portable <code>@rpath/libmirage.dylib</code></sub>
    </td>
  </tr>
</table>

---

## Troubleshooting & FAQ

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Clash Verge Rev: `proxy 0: unsupport proxy type: mirage` | Service Mode runs an older approved core copy, or **Core Update** overwrote `verge-mihomo-alpha` | Replace `verge-mihomo-alpha`, verify SHA-256 against `BINARY_SHA256SUMS.txt`, and re-run `clash-verge-service-install --install-core ... --sha256 ...`. Never click Core Update. |
| macOS blocks `mirage` or `mihomo` binary | Gatekeeper quarantine attribute on downloaded archive | Run `xattr -dr com.apple.quarantine <binary> && chmod +x <binary>`. |
| Handshake fails / falls back to decoy on both clients | Clock skew `> 60s`, mismatched `psk`, `camouflage`, or `tls_sni` | Sync clocks with NTP (`timedatectl status`) and verify `psk`, `camouflage`, and `tls_sni` match verbatim on client and server. |
| Multi-port rotation (`30000-35000`) times out | Missing `iptables`/`nftables` `REDIRECT` or closed VPC/host firewall range | Verify `sudo iptables -t nat -L PREROUTING -n -v` increments packet counters and open `30000:35000` TCP+UDP in both `ufw` and cloud Security Groups. |
| UDP fails on restrictive Wi-Fi / ISP | Network drops/throttles outbound UDP | Set `udp_mode = "auto"` (automatic failover to `UDP-over-TCP`) or pin `udp_mode = "over_tcp"`. |
| v2rayNG strips Mirage fields on import | Imported via `CUSTOM_OUTBOUND` instead of `CUSTOM` | Import a full Xray JSON (`inbounds` + `outbounds` + `routing`) using **`CUSTOM`**. |

---

## Tailscale & Headscale Coexistence

Mirage supports Shadowrocket-style built-in **Tailscale & Headscale** running simultaneously alongside the Mirage proxy without OS VPN/TUN conflicts across native Rust (`mirage-tailnet` companion + `mirage tailscale login|status|peers`), Mihomo, sing-box (`with_tailscale`), Xray/v2rayNG, and mobile C-ABI (`libmirage_tailnet` + `include/mirage_tailscale.h`). Inbound mesh access is deny-by-default and `allow_private_targets = false` continues to block loopback, metadata, and non-accepted RFC1918 addresses. See [docs/tailscale.md](docs/tailscale.md).

### Clash Verge Rev (Mihomo Core) — Step-by-Step Setup

**Prerequisite (core `v2.2.2+`):** Download `mihomo-mirage-v2.2.2-*` (`darwin-arm64` Apple Silicon, `darwin-amd64` Intel Mac, Linux, or Windows), place it at the `verge-mihomo-alpha` core path, and stage its SHA-256 from `BINARY_SHA256SUMS.txt` with `clash-verge-service-install --install-core ... --sha256 ...`. On **macOS**, also copy the same binary to `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` (if `cp` returns `Operation not permitted`, grant App Management permission to your terminal or replace it via Finder → **Show Package Contents → `Contents/MacOS/`**), because Clash Verge Rev 2.6 validates profiles using the app-bundle copy while running Service Mode with the staged copy.

In **Profiles**, **right-click** your active profile card and **Save the 4 overrides in this exact order** (Clash Verge validates immediately on every Save):

1. **Save 1 — Edit Proxies** *(leave `dialer-proxy` unset so Tailscale's own underlay dials `DIRECT`)*:
   ```yaml
   prepend: []
   append:
     - name: tailscale-node
       type: tailscale
       hostname: mac-clash-verge
       # Generate a Reusable key at https://login.tailscale.com/admin/settings/keys
       # (or delete/comment out `auth-key` to use interactive browser login via Logs)
       auth-key: "tskey-auth-REPLACE_ME"
       # control-url: "https://headscale.example.com"  # Optional: self-hosted Headscale
       accept-routes: true
       udp: true
   delete: []
   ```
2. **Save 2 — Extend Config** *(right-click the profile card → **Extend Config**; avoid **Global Extend Config → Merge** if you also switch to profiles without `tailscale-node`)*:
   - Remove `- 100.64.0.0/10` from `tun.route-exclude-address` so TUN forwards Tailscale traffic into `tailscale-node`.
   - Under `dns.nameserver-policy`, route `+.ts.net` to `tailscale://tailscale-node` and pin `+.tailscale.com` / `+.tailscale.io` to direct resolvers (so control-plane/DERP DNS lookups never traverse `PROXY`).
   - Add top-level `proxy-providers:`:
     ```yaml
     dns:
       nameserver-policy:
         "+.ts.net": "tailscale://tailscale-node"
         "+.tailscale.com":
           - 223.5.5.5
           - 119.29.29.29
         "+.tailscale.io":
           - 223.5.5.5
           - 119.29.29.29

     proxy-providers:
       tailscale-peers:
         type: tailscale
         proxy: tailscale-node
         interval: 30
     ```
     *(Merge into your existing `dns:` / `tun:` / `proxy-providers:` blocks rather than duplicating top-level keys, and omit `tun.enable` so the UI TUN toggle stays in control.)*
3. **Save 3 — Edit Groups** *(switch to raw YAML view if the visual group editor drops `use:`)*:
   ```yaml
   prepend:
     - name: 'PROXY'
       type: 'select'
       include-all-proxies: true
       exclude-filter: '^tailscale-node$'
     - name: 'Tailscale Peers'
       type: 'select'
       use:
         - tailscale-peers
   append: []
   delete: []
   ```
   *(Do **not** add raw `proxies: [tailscale-node]` under `Tailscale Peers`, or group latency tests will time out on public URLs unless an `exit-node` is configured.)*
4. **Save 4 — Edit Rules**:
   ```yaml
   prepend:
     # MagicDNS before any DST-PORT,53 proxy rule
     - IP-CIDR,100.100.100.100/32,tailscale-node,no-resolve
     # Keep Tailscale control plane, DERP, STUN, and WireGuard DIRECT (never via proxy IP)
     - DOMAIN-SUFFIX,tailscale.io,DIRECT
     - DOMAIN-SUFFIX,tailscale.com,DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,41641)),DIRECT
     # Route tailnet peers & MagicDNS domains into built-in tailscale-node
     - DOMAIN-SUFFIX,ts.net,tailscale-node
     - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve
     - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve
     # ... your existing rules & MATCH,PROXY ...
   append: []
   delete: []
   ```

**Verify:**
- **Logs tab**: look for `[Tailscale](tailscale-node) connected (100.x.y.z): N/M peers online` (if `auth-key` was omitted, open the printed `https://login.tailscale.com/a/...` browser login URL).
- **Proxies → Tailscale Peers**: shows `🟢 <self> (<ip>) [self]` plus `🟢`/`🔴` MagicDNS peer cards; latency-testing `[self]` verifies backend status and latency-testing online `🟢` peers measures disco/TSMP RTT.
- **REST API**: query `GET /tailscale/peers` on the External Controller or Service Mode Unix socket (e.g., `curl -s --unix-socket <socket> -H "Authorization: Bearer <secret>" http://localhost/tailscale/peers`).

### Native Mirage CLI + `mirage-tailnet`

Uncomment `[tailscale]` in `client.toml` (see [examples/client.toml](examples/client.toml)):

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# Omit auth_key for interactive browser login (`mirage tailscale login`)
# auth_key = "tskey-auth-REPLACE_ME"
# control_url = "https://headscale.example.com"  # Optional: Headscale
accept_routes = true
magic_dns = true
```

```bash
mirage tailscale login  -c client.toml            # Print browser AuthURL until Running
mirage tailscale status -c client.toml            # State, self IPs, MagicDNS suffix, subnets
mirage tailscale peers  -c client.toml            # Online/offline peers & [exit:available]
mirage export -c client.toml --format mihomo      # Also supports sing-box and xray
```

### Tailscale Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `parse proxy provider tailscale-peers error: unsupport vehicle type: tailscale` | App-bundle `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` or Service Mode core is older than `v2.2.2` | Update **both** copies to `mihomo-mirage-v2.2.2-*` and re-run `clash-verge-service-install --install-core ... --sha256 ...`. |
| `proxy group[0]: Tailscale Peers: 'use' or 'proxies' missing` | **Edit Groups** was saved before **Extend Config** (`proxy-providers.tailscale-peers`), or `use:` was mis-indented / stripped by the visual editor | Save in order `1. Edit Proxies → 2. Extend Config → 3. Edit Groups → 4. Edit Rules` using the raw YAML view. |
| `🔑 Login Required` / `TryLogin: invalid key: API key ... not valid` | Auth key is revoked, typoed, single-use already spent, or has unmatched tags | Generate a fresh **Reusable** key (or remove `auth-key` to use browser login). Note offline `🔴` peers always fail latency pings until they come online. |
