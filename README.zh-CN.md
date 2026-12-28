<div align="center">

# Mirage

**高随机性抗 DPI TCP/UDP 代理协议**  
Rust Edition 2024（MSRV 1.91）· 纯 Go SDK（`Mihomo`、`sing-box`、`Xray-core`）· C-ABI 库（`libmirage`）

[English](README.md) | **简体中文** | [日本語](README.ja.md) | [Español](README.es.md) | [العربية](README.ar.md)

[![Release](https://img.shields.io/badge/release-v2.1.1-38bdf8?style=flat-square)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)
[![Protocol](https://img.shields.io/badge/wire-Mirage%20v2.1-818cf8?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/rust-1.91%2B%20%28Edition%202024%29-f97316?style=flat-square)](#源码编译)
[![Go SDK](https://img.shields.io/badge/go%20sdk-1.24%2B-06b6d4?style=flat-square)](sdk/go)
[![Tests](https://img.shields.io/badge/tests-68%20Rust%20%2B%2036%20Go%20--race-4ade80?style=flat-square)](#测试与验证)

[预编译包下载](#预编译包下载v211) · [服务端部署](#服务端安装与配置) · [客户端配置](#客户端配置与-cli-工作流) · [应用接入指南](#客户端应用接入) · [性能表现](#性能表现v211) · [常见问题](#常见问题与排障)

</div>

---

## 目录

- [核心特性与架构](#核心特性与架构)
- [预编译包下载（`v2.1.1`）](#预编译包下载v211)
- [服务端安装与配置](#服务端安装与配置)
  - [步骤 1：下载二进制并校验 SHA-256](#步骤-1下载二进制并校验-sha-256)
  - [步骤 2：生成密钥并编写 `server.toml`](#步骤-2生成密钥并编写-servertoml)
  - [步骤 3：使用 `systemd` 托管运行](#步骤-3使用-systemd-托管运行)
  - [步骤 4：防火墙与可选多端口轮换](#步骤-4防火墙与可选多端口轮换)
  - [步骤 5：Linux 内核与 TCP BBR 调优](#步骤-5linux-内核与-tcp-bbr-调优)
  - [步骤 6：主动探测回落与健康检查](#步骤-6主动探测回落与健康检查)
- [客户端配置与 CLI 工作流](#客户端配置与-cli-工作流)
  - [原生 Rust 系统级 TUN 客户端](#原生-rust-系统级-tun-客户端)
  - [`mirage://` 分享链接与导入导出](#mirage-分享链接与导入导出)
  - [流量整形预设、连接池与多路复用](#流量整形预设连接池与多路复用)
- [客户端应用接入](#客户端应用接入)
  - [客户端兼容性矩阵](#客户端兼容性矩阵)
  - [Clash Verge Rev（Mihomo 内核）](#clash-verge-revmihomo-内核)
  - [v2rayN（`sing-box` 与 `Xray-core`）](#v2raynsing-box-与-xray-core)
  - [v2rayNG（Android）](#v2rayngandroid)
  - [Hiddify、FlClash 与移动端 SDK（`libmirage`）](#hiddifyflclash-与移动端-sdklibmirage)
- [性能表现（`v2.1.1`）](#性能表现v211)
- [仓库结构](#仓库结构)
- [测试与验证](#测试与验证)
- [常见问题与排障](#常见问题与排障)
- [Tailscale 与 Headscale 共存模式](#tailscale-与-headscale-共存模式)

---

## 核心特性与架构

Mirage v2.1 是一款从零设计的抗 DPI 代理协议，**不包含任何传统代理套壳封装**——所有可执行文件、Go SDK 适配器与 C-ABI 库均直接通过网络传输 **Mirage v2** 原生线缆协议。

<p align="center">
  <img src="docs/screenshots/protocol-architecture.png" alt="Mirage v2.1 协议与代理架构图" width="100%" />
</p>

- **三种外层伪装模式**：
  - `tls`（默认）：将 `ClientInit` 包装为合法 TLS 1.3 `ClientHello`（SNI 绑定进 AEAD AAD），`ServerInit` 包装为 `ServerHello` + `ChangeCipherSpec` + `ApplicationData`，数据帧采用 RFC 8446 风格 `ApplicationData` 记录。
  - `printable`：在握手前附带 24 字节 CSPRNG 可打印 ASCII 前缀（`0x21..=0x7E`）并作为 AAD 认证（满足高熵检测可打印豁免特征 Ex2/Ex4）。
  - `none`：纯 AEAD 密文 + 加密长度前缀（信息熵约 7.99 bits/byte）。
- **现代密码学与前向安全**：
  - **TCP 与 UDP-over-TCP**：基于临时 `X25519` ECDH 的 1-RTT 前向安全（公钥在线缆上加密传输并强制 contributory 检查）、绑定握手转录的 `BLAKE3` v2 密钥派生、自动协商硬件加速 **`AES-256-GCM`**（无硬件支持时回退 **`ChaCha20Poly1305`**）、TLS 单次 AEAD 封装、64 KiB 懒加载预读缓冲 + 批量写入，每 `2^20` 帧自动密钥棘轮轮换；半关闭通过带内加密 `Close` 帧完成以避免中间盒 RST。
  - **原生 UDP**：0-RTT 逐包 C2SP `XAES-256-GCM`（24 字节随机数）、按小时轮换的 Epoch 密钥（`±1` 边界容错）、NAT 重绑定、2048 位滑动重放窗口、32 包突发批量排空；`udp_mode = "auto"` 下遇丢包/拒连自动故障切换至 `UDP-over-TCP`。若 UDP 也要求前向安全，请设 `udp_mode = "over_tcp"`。
- **多路复用、预热池与多端口轮换**：
  - **`FLAG_MUX`（`0x04`）**：轮换式多流复用，单流初始接收窗口 4 MiB，支持 `MuxOpen` + 首帧 `MuxData` 合并发送（2 ms 定时器兜底服务端先说协议）、显式 `Warmup()`、提前 15 s 预轮换重叠拨号，异常时自动回退至预热 `FLAG_POOLED_TCP` 或直连 TCP。
  - **可选 TCP+UDP 多端口轮换**：在指定端口范围（如 `30000-35000`）随机轮换新 TCP 连接与原生 UDP 目标端口，配合服务端 `REDIRECT` 规则即可生效，并通过 `multi_port = true | false` 独立开关。
- **随机流量整形**：每条连接采样独立的 `SessionMorphProfile`（Rust 使用 `BLAKE3-XOF`，Go 使用 `ChaCha8`，稳态零随机数系统调用），早期飞行帧进行不规则分片、大范围随机填充、可选微抖动及诱饵帧混淆，进入批量阶段后平滑收敛至低开销大帧（`<2%`）。内置三档预设：`balanced`（默认）、`fast`、`stealth`。
- **抗主动探测、DNS 缓存与 SSRF 防护**：`±60s` 时间戳窗口、双代 fail-closed `ReplayCache`（仅在 AEAD 验证成功后提交）、无效 TCP 探测原样拼接回落至 `fallback_addr` 诱饵服务（未配置则进入信号量限流静默排空 tarpit）、无效 UDP 包静默丢弃；服务端内置有界 TTL `DnsCache`（`30s`，上限 1024 条）与 IPv4 优先 Happy Eyeballs（`150 ms` 错峰）；SSRF 守卫默认拦截回环、RFC1918、CGNAT、链路本地、组播、ULA 及非公网 NAT64 地址（`allow_private_targets = false`）。

---

## 预编译包下载（`v2.1.1`）

从 [GitHub Releases (`v2.1.1`)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)（或 [`releases/latest`](https://github.com/qjx12388/mirage/releases/latest)）下载对应平台压缩包。发布附件提供两份校验清单：

- `SHA256SUMS.txt`：发布压缩包（`.tar.gz` / `.zip` / `.aar`）的 SHA-256 校验值。
- `BINARY_SHA256SUMS.txt`：**解压后可执行文件**的 SHA-256 校验值（可直接用于 Clash Verge Rev Service Mode 的 `--sha256` 参数）。

| 安装包系列 | 支持平台与架构 | 适用场景 |
| :--- | :--- | :--- |
| **`mirage-v2.1.1-*`** | `linux-amd64`、`linux-arm64`、`darwin-arm64`、`darwin-amd64`（`.tar.gz`）、`windows-amd64`（`.zip`） | VPS 服务端、原生 Rust TUN 客户端、CLI 工具（`keygen` / `export` / `import`） |
| **`mihomo-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-{amd64,arm64}`、`android-arm64` | Clash Verge Rev（`verge-mihomo-alpha`）及独立 Mihomo（`Meta`） |
| **`sing-box-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-{amd64,arm64}`、`android-arm64` | v2rayN（`bin/sing_box/`）及独立 `sing-box` |
| **`xray-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-{amd64,arm64}`、`android-arm64` | v2rayN（`bin/xray/`）及独立 `Xray-core` |
| **`v2rayNG-libv2ray-mirage-v2.1.1-android.aar`** | Android（API 24+） | v2rayNG / `AndroidLibXrayLite` 自定义构建 |
| **`libmirage-v2.1.1-ios-xcframework.zip`** | iOS / macOS（`XCFramework`） | Swift `NEPacketTunnelProvider` 及 Apple 原生集成 |
| **`libmirage-v2.1.1-android-jni.tar.gz`** | Android（`arm64-v8a`、`armeabi-v7a`、`x86_64`） | 原生 Android JNI / C / C++ 集成 |

---

## 服务端安装与配置

<p align="center">
  <img src="docs/screenshots/server-deploy-workflow.png" alt="Linux VPS 服务端安装与部署流程示意图" width="100%" />
</p>

> **环境要求：** Linux VPS（推荐 Debian / Ubuntu），具备 `sudo` / root 权限，系统时钟已开启 NTP 同步，可用内存 ≥ 64 MiB（实测常驻 RSS 约 `1.6–3.4 MiB`）。

### 步骤 1：下载二进制并校验 SHA-256

按 VPS 架构选择 `amd64` 或 `arm64`，下载静态编译包并校验完整性：

```bash
VER=v2.1.1
ARCH=amd64   # ARM 服务器改为 arm64
BASE="https://github.com/qjx12388/mirage/releases/download/${VER}"

curl -fsSLO "${BASE}/mirage-${VER}-linux-${ARCH}.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "mirage-${VER}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/mirage /etc/mirage
sudo tar -xzf "mirage-${VER}-linux-${ARCH}.tar.gz" -C /opt/mirage
sudo chmod 755 /opt/mirage/mirage
/opt/mirage/mirage --version
```

<details id="源码编译">
<summary><b>备选：从源码编译（Rust 1.91+ / musl 静态二进制）</b></summary>

```bash
cargo build --release
./target/release/mirage --version

# Linux musl 静态编译（交叉编译时开启 pure-blake3 免除 C/汇编工具链依赖）
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --features pure-blake3
```

</details>

### 步骤 2：生成密钥并编写 `server.toml`

生成 256 位 base64url 预共享密钥，然后创建 `/etc/mirage/server.toml`：

```bash
/opt/mirage/mirage keygen
```

也可从 [examples/server.toml](examples/server.toml) 复制模板，填入生成的 `psk`：

```toml
# /etc/mirage/server.toml
tcp_listen = "0.0.0.0:30443"
udp_listen = "0.0.0.0:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# 外层伪装模式："tls"（推荐）、"printable" 或 "none"
camouflage = "tls"
tls_sni = "www.example.com"

# 可选主动探测回落诱饵地址（原样转发探测首包）。
# 注释掉则启用内置信号量限流的静默排空 tarpit。
fallback_addr = "127.0.0.1:8443"

# 数据面加密套件："auto"（硬件 AES 上优先 AES-256-GCM）、"aes256gcm" 或 "chacha20poly1305"
cipher = "auto"
# 流量整形预设："balanced"（默认）、"fast" 或 "stealth"
shaping_profile = "balanced"

# 生产环境务必保持 false，防止 SSRF 探测回环/内网/ULA/NAT64 地址
allow_private_targets = false
max_clock_skew_secs = 60
max_probe_tasks = 256
max_idle_pool_sessions = 128
pool_idle_timeout_secs = 60
max_mux_sessions = 64
```

<details>
<summary><b>完整 <code>ServerConfig</code> 参数参考表（与 <code>src/config.rs</code> 一致）</b></summary>

| 参数 | 默认值 | 取值范围 / 可选值 | 说明 |
| :--- | :--- | :--- | :--- |
| `tcp_listen` | *（必填）* | `SocketAddr` | TCP 监听地址（如 `"0.0.0.0:30443"` 或 `"[::]:30443"`） |
| `udp_listen` | 同 `tcp_listen` | `SocketAddr` | 可选独立原生 UDP 监听地址 |
| `psk` | *（必填）* | 43 字符 base64url | `mirage keygen` 生成的 256 位密钥 |
| `camouflage` | `"tls"` | `tls` / `printable` / `none` | 外层线缆伪装模式（需与客户端一致） |
| `tls_sni` | `"www.example.com"` | ASCII 域名（`<= 253 B`） | 绑定进 TLS `ClientHello` AEAD AAD 的 SNI（需与客户端一致） |
| `fallback_addr` | `None` | `host:port` | 无效 TCP 探测原样拼接的诱饵服务地址 |
| `cipher` | `"auto"` | `auto` / `aes256gcm` / `chacha20poly1305` | TCP 数据面 AEAD 算法偏好 |
| `shaping_profile` | `None`（使用 `[shaping]`，默认 `balanced`） | `balanced` / `fast` / `stealth` | 服务端下行流量整形预设 |
| `allow_private_targets` | `false` | `bool` | **生产环境保持 `false`**（SSRF 防护） |
| `max_clock_skew_secs` | `60` | `1..=600` | 允许的握手时间戳偏差（`±N` 秒） |
| `max_probe_tasks` | `256` | `>= 1` | 并发诱饵回落/tarpit 任务上限 |
| `max_idle_pool_sessions` | `128` | `>= 1` | 空闲 `FLAG_POOLED_TCP` 会话上限 |
| `pool_idle_timeout_secs` | `60` | `5..=600` | 空闲预热 TCP 会话超时回收时间 |
| `max_mux_sessions` | `64` | `>= 1` | 服务端并发 `FLAG_MUX` 会话上限 |
| `[shaping]` | 同 `balanced` | 见 [PROTOCOL.md](docs/PROTOCOL.md#11-shaping-presets-shaping_profile) | 细粒度整形参数（未设置 `shaping_profile` 时生效） |

</details>

### 步骤 3：使用 `systemd` 托管运行

创建低权限专用用户 `mirage`，收紧配置文件权限并写入加固后的 `systemd` 服务单元：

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

### 步骤 4：防火墙与可选多端口轮换

在系统防火墙与云厂商 VPC / 安全组中放行基础端口（TCP + UDP）：

```bash
sudo ufw allow 30443/tcp
sudo ufw allow 30443/udp
```

*（可选）* 如需配合客户端开启 TCP + UDP 多端口轮换（例如 `30000-35000`），只需配置内核端口重定向，**服务端配置无需任何改动或重启**：

```bash
# 将 eth0 替换为公网网卡名（可用 `ip route get 1.1.1.1` 查看）
IFACE=eth0

# iptables 重定向
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p tcp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo ufw allow 30000:35000/tcp
sudo ufw allow 30000:35000/udp

# 重启持久化（Debian/Ubuntu）
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

<details>
<summary><b>备选：<code>nftables</code> 端口重定向规则</b></summary>

```bash
sudo nft add table ip mirage_nat
sudo nft 'add chain ip mirage_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
sudo nft add rule ip mirage_nat prerouting iifname "eth0" tcp dport 30000-35000 redirect to :30443
sudo nft add rule ip mirage_nat prerouting iifname "eth0" udp dport 30000-35000 redirect to :30443
```

</details>

### 步骤 5：Linux 内核与 TCP BBR 调优

针对高延迟大带宽（高 BDP）跨洋链路与多路复用流的推荐内核参数：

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

### 步骤 6：主动探测回落与健康检查

- **诱饵服务（`fallback_addr`）**：建议指向本地 Nginx / Caddy HTTPS 服务（如 `127.0.0.1:8443`，证书域名与 `tls_sni` 一致）。所有非法或重放的 TCP 探测连接都会被原样拼接转发，探测器将完成一次真实 TLS 握手。若未配置或不可达，则会落入信号量限流的随机时长静默排空 tarpit。非法 UDP 包始终静默丢弃（返回 `0` 字节）。
- **NTP 时钟校准**：握手校验 `±max_clock_skew_secs`（默认 `60s`），可通过 `timedatectl status` 确认时间已同步。
- **日志与资源状态**：使用 `sudo journalctl -u mirage -n 50 --no-pager` 查看日志，并用 `systemctl show mirage -p ActiveState,NRestarts,MemoryCurrent` 确认 `NRestarts=0` 及内存占用。

---

## 客户端配置与 CLI 工作流

<p align="center">
  <img src="docs/screenshots/client-config-workflow.png" alt="原生 Rust 客户端配置、TUN 启动与多格式导出流程" width="100%" />
</p>

### 原生 Rust 系统级 TUN 客户端

参考 [examples/client.toml](examples/client.toml)（或通过 `mirage import` 从分享链接生成），替换 `203.0.113.10` 与 `<BASE64URL_32BYTE_PSK>`：

```toml
# client.toml
server_tcp = "203.0.113.10:30443"
server_udp = "203.0.113.10:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# 可选 TCP + UDP 目标端口范围轮换（需配合服务端 REDIRECT -> 30443）
# multi_port = true
# ports = "30000-35000"
# hop_interval_secs = 30

# 必须与服务端伪装模式及 SNI 一致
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
auto_route = false           # 默认 false；配合 sudo --auto-route 接管路由
# dns_override = "1.1.1.1:53"
bypass_cidrs = []
tcp_window_bytes = 1048576   # 1 MiB（180 ms RTT 下单流约 45+ Mbps）
offload = false              # 可选 Linux IFF_VNET_HDR GSO/GRO（macOS 上无操作）

[pool]
min_idle = 2                 # 0-RTT FLAG_POOLED_TCP 回退连接池（0 为关闭）
idle_ttl_secs = 35

[mux]
max_conns = 4                # FLAG_MUX 轮换复用连接数（0 为关闭，最大 8）
max_streams = 32             # 单复用连接最大并发流
max_lifetime_secs = 600      # v2.1.1 默认值（提前 15 s 预轮换重叠拨号）
idle_timeout_secs = 180      # v2.1.1 默认值
```

使用 `--auto-route` 启动（RAII 守卫在退出或 `Ctrl-C` 时自动恢复系统默认路由）：

```bash
sudo ./mirage client -c client.toml --auto-route
```

如需手动管理分流路由，也可使用 [scripts/route-macos.sh](scripts/route-macos.sh) 与 [scripts/route-linux.sh](scripts/route-linux.sh)。

### `mirage://` 分享链接与导入导出

同一份 `client.toml` 可直接导出为全部受支持客户端的原生配置格式：

```bash
mirage export -c client.toml --format uri
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# 将分享链接反向导入为 client.toml（Unix 下自动设置 0600 权限）
mirage import "mirage://<BASE64URL_32BYTE_PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#Mirage-v2" -o client.toml
```

<p align="center">
  <img src="docs/screenshots/cli-export-import.png" alt="Mirage v2.1.1 CLI 帮助、密钥生成及多格式导出示例" width="100%" />
</p>

| URI 参数 | 示例 | 说明 |
| :--- | :--- | :--- |
| `<psk>` | 43 字符 base64url | 256 位预共享密钥（兼容标准 Base64 并自动规范化） |
| `camo` | `tls` / `printable` / `none` | 外层线缆伪装模式 |
| `sni` | `www.example.com` | TLS SNI（必要时做 URL 编码） |
| `udp` | `auto` / `native` / `over_tcp` | UDP 传输与自动故障切换模式 |
| `udp_port` | `30443` | 可选独立 UDP 端口（与 TCP 相同时省略） |
| `multi_port` | `1` / `0` / `true` / `false` | TCP+UDP 多端口轮换开关 |
| `ports` | `30000-35000` | 逗号分隔的单端口或端口段（`multi_port=1` 时必填） |
| `hop_interval` | `30` | UDP 跳频间隔（秒，`5..=3600`，默认 `30`） |
| `#<tag>` | `#Mirage-v2` | 可选节点备注名称 |

### 流量整形预设、连接池与多路复用

| 预设 | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_pad_max` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`**（默认） | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `96` |
| **`fast`** | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `32` |
| **`stealth`** | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `128` |

跨内核字段映射表（完整细节见 [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)）：

| 参数 | Rust TOML | Mihomo YAML | `sing-box` JSON | `Xray-core` JSON | 范围与默认值 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 整形预设 | `shaping_profile` | `shaping` | `shaping` | `shaping` | `balanced`（默认）、`fast`、`stealth` |
| 预热池最小空闲 | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` | `0..=8`（默认 `0`） |
| 预热池空闲 TTL（秒） | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` | `5..=300`（默认 `35`） |
| 复用连接数 | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` | `0..=8`（`0` 为关闭） |
| 单连接最大并发流 | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` | `1..=128`（默认 `32`） |
| 复用最大寿命（秒） | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` | `30..=3600`（默认 `600`） |
| 复用空闲超时（秒） | `[mux] idle_timeout_secs` | *（SDK 默认）* | *（SDK 默认）* | *（SDK 默认）* | `15..=600`（默认 `180`） |

> **注意：** 在 Mirage 出站上请保持各内核自带的复用开关（Mihomo `smux`、`sing-box` `multiplex`、Xray `mux`）处于**关闭**状态，`mux-conns` / `mux_conns` / `muxConns` 会直接驱动 Mirage v2.1 原生 `FLAG_MUX`。

---

## 客户端应用接入

### 客户端兼容性矩阵

| 客户端 | 内核 / 绑定方式 | 接入路径 | 详细文档 |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo`（`Meta`） | 替换 `verge-mihomo-alpha` + YAML（免重编译客户端） | [mihomo.md](docs/integrations/mihomo.md) |
| **v2rayN** | `sing-box` **或** `Xray-core` | 替换内核二进制 + 自定义 JSON（免改 C# 代码） | [singbox.md](docs/integrations/singbox.md) · [xray.md](docs/integrations/xray.md) |
| **v2rayNG**（Android） | `AndroidLibXrayLite`（`libv2ray.aar`） | 使用预编译 `.aar` + **`CUSTOM` 完整 JSON** | [xray.md](docs/integrations/xray.md) |
| **Hiddify** | `hiddify-core`（`hiddify-sing-box`） | 将补丁移植进 `hiddify-sing-box` 子模块 | [singbox.md](docs/integrations/singbox.md) |
| **FlClash** | Rust **Concord**（HEAD） | HEAD 不再使用 Go `mihomo`，需在 `concord/` 中集成 Rust Mirage | [mihomo.md](docs/integrations/mihomo.md) |
| **iOS / Android / C / C++** | `libmirage` + [include/mirage.h](include/mirage.h) | 使用预编译 `XCFramework` / Android JNI `.so` | [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) |

### Clash Verge Rev（Mihomo 内核）

<p align="center">
  <img src="docs/screenshots/clash-verge-workflow.png" alt="Clash Verge Rev 集成流程：替换 Mihomo Alpha 内核、Service Mode 登记与 YAML 界面预览" width="100%" />
</p>

1. **下载并放置补丁版 Mihomo 内核**到外部内核槽位 `verge-mihomo-alpha`（根据系统选择 `darwin-arm64` Apple Silicon、`darwin-amd64` Intel Mac、`linux-amd64`、`linux-arm64`、`windows-amd64` 或 `windows-arm64`）：
   - **macOS**：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`
     *（下载后执行 `xattr -dr com.apple.quarantine <路径> && chmod +x <路径>` 移除隔离属性。）*
   - **Linux**：`~/.local/share/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`（`chmod +x`）
   - **Windows**：`%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-cores\verge-mihomo-alpha.exe`
2. **在设置中切换内核**：打开 **设置 → Clash 内核（Clash Core）**，选择 **Mihomo Alpha**，且**切勿点击“更新内核”按钮**（会用官方原版覆盖 Mirage 构建）。
3. **Service Mode / TUN 模式内核登记（Clash Verge Rev 2.6+ 必做）**：对比 `BINARY_SHA256SUMS.txt` 确认文件哈希后，将新内核注册到特权服务中。跳过此步会导致服务仍运行旧版原内核并报错 `proxy 0: unsupport proxy type: mirage`：
   ```bash
   # macOS
   CORE="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha"
   SHA="$(shasum -a 256 "$CORE" | awk '{print $1}')"
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" --install-core "$CORE" --sha256 "$SHA"
   ```
   *（Windows 在管理员终端执行 `clash-verge-service-install.exe --install-core "<路径>\verge-mihomo-alpha.exe" --sha256 "<sha256>"`。若需自行打包内置 sidecar，见 [docs/integrations/mihomo.md](docs/integrations/mihomo.md)。）*
4. **导入或扩展 YAML 配置**（可用 `mirage export -c client.toml --format mihomo` 自动生成 `proxies:` 段）：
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
       # 可选多端口轮换：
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
   > **叠加已有订阅规则时的保存顺序：** 依次保存 **Edit Groups（编辑代理组） → Edit Rules（编辑规则） → Extend Config（扩展配置）** *（右键订阅卡片选择 **Extend Config**；YAML 中不要写死 `tun.enable`，避免覆盖界面 TUN 开关）*。在 macOS Clash Verge Rev 2.6+ 上，配置校验（`-t`）调用 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha`，而 Service Mode 运行 `clash-verge-service-install --install-core` 登记的副本，因此**两处都必须更新到 `v2.2.2+`**（若 `cp` 报 `Operation not permitted`，请授予终端“App 管理”权限或通过访达 → **显示包内容** 替换）。本地校验命令：`verge-mihomo-alpha -t -f config.yaml`。

### v2rayN（`sing-box` 与 `Xray-core`）、v2rayNG 与移动端 SDK

<p align="center">
  <img src="docs/screenshots/multi-app-integrations.png" alt="v2rayN、v2rayNG、libmirage、Hiddify 与 FlClash 接入生态总览" width="100%" />
</p>

#### v2rayN（`sing-box` 与 `Xray-core`）

无需修改任何 C# 代码，直接替换 v2rayN 的 `bin/` 目录内核并导入自定义 JSON 即可：

- **`sing-box` 路径**：将 `<v2rayN>/bin/sing_box/sing-box`（Windows 为 `.exe`）替换为 `sing-box-mirage-v2.1.1-*`。执行 `mirage export -c client.toml --format sing-box > mirage-sb.json` 并通过 `sing-box check -c mirage-sb.json` 校验，再作为 **自定义出站** 或 **完整自定义 JSON** 导入（内核选择 `sing_box`），保持 `multiplex` 未设置。详见 [docs/integrations/singbox.md](docs/integrations/singbox.md)。
- **`Xray-core` 路径**：将 `<v2rayN>/bin/xray/xray`（Windows 为 `.exe`）替换为 `xray-mirage-v2.1.1-*`。通过 **服务器 → 添加自定义配置服务器**（内核选择 `Xray`）导入包含 `inbounds`、`outbounds`（由 `mirage export --format xray` 生成）与 `routing` 的完整 JSON，并通过 `xray run -test -c mirage-xray-full.json` 校验，保持 Xray 内置 `"mux"` 关闭。详见 [docs/integrations/xray.md](docs/integrations/xray.md)。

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

#### v2rayNG（Android）

1. 将预编译的 `v2rayNG-libv2ray-mirage-v2.1.1-android.aar` 重命名为 `libv2ray.aar` 放入 v2rayNG 的 Android `libs` 目录重新打包（源码编译方式见 [docs/integrations/xray.md](docs/integrations/xray.md)）。
2. 在 v2rayNG 中选择 **`CUSTOM`（完整自定义 JSON）** 导入上面的完整 Xray 配置。**切勿使用 `CUSTOM_OUTBOUND`**——上游 `OutSettingsBean` 会丢弃 `psk`、`udpPort`、`camouflage`、`sni`、`muxConns` 等 Mirage 字段。
3. `CoreVpnService` 自动调用 `addDisallowedApplication(selfPackageName)`，出站流量自动绕过 Android VPN 回路。

#### Hiddify、FlClash 与移动端 SDK（`libmirage`）

- **Hiddify（`hiddify-core`）**：将 `sing-box` Mirage 出站补丁移植进 `./hiddify-sing-box` 子模块后即可直接导入 JSON。**安全提示：** 上游 `v2/config/sanitize.go` 目前在导出诊断信息时不会脱敏 `psk`，对外分发前请先将 `"psk"` 加入 `sensitiveConfigKey`。详见 [docs/integrations/singbox.md](docs/integrations/singbox.md)。
- **FlClash**：当前 HEAD 已切换为 Rust **Concord** 内核（不再使用 Go `mihomo`），`integrations/mihomo/` 仅适用于旧版 Go 内核分支。最新分支需在 `concord/` 中接入 Rust Mirage 并重新生成配置 Schema。详见 [docs/integrations/mihomo.md](docs/integrations/mihomo.md)。
- **iOS / macOS / Android 原生（`libmirage`）**：直接链接 `libmirage-v2.1.1-ios-xcframework.zip`（`NEPacketTunnelProvider`）或 `libmirage-v2.1.1-android-jni.tar.gz`，配合 [include/mirage.h](include/mirage.h) 中的 `mirage_client_new_from_uri`、`mirage_tcp_connect`/`read`/`write`/`close_write`、`mirage_udp_open`/`send`/`recv` 调用。
- **闭源客户端（如 Shadowrocket）**：未修改的 App Store 闭源应用无法原生解析自定义新协议，如需支持需由上游依据 [docs/PROTOCOL.md](docs/PROTOCOL.md) 实现或集成 `libmirage`。

---

## 性能表现（`v2.1.1`）

本地内存微基准（Apple M2 Max，`darwin/arm64`，`--release`）与生产 VPS 实测（1 GB 内存 `e2-micro` 级别 x86_64）：

| 基准 / 指标 | 实测结果 | 说明 |
| :--- | ---: | :--- |
| Rust 64 MiB 双工 TLS（`AES-256-GCM`） | **`1,383.9–1,417.0 MiB/s`** | 硬件 AES + 单次 AEAD TLS + 64 KiB 预读与批量写（较 v1 `274.3 MiB/s` 提升约 **5.1×**） |
| Rust 64 MiB 双工 TLS（`ChaCha20Poly1305`） | **`340.8 MiB/s`** | 无硬件 AES 设备回退套件（较 v1 提升 `+24.2%`） |
| Go `BenchmarkMuxThroughput`（`FLAG_MUX`） | **`1,074.86 MB/s`** | 独立 `writeLoop` + 64 KiB 批量聚合 + 池化分块队列 |
| Go `BenchmarkUDPDatagram`（`XAES-256-GCM`） | **`1,118 ns/op`** | 14 allocs/op，`ChaCha8` nonce 生成器，按小时缓存 Epoch 密钥 |
| Linux VPS 服务端常驻 RSS | **`1.6–3.4 MiB`** | 远低于 `MemoryMax=128M` 限额 |

完整 v1 → v2 性能分析与归因报告：**[简体中文](docs/PERFORMANCE_REPORT.zh-CN.md)** · **[English](docs/PERFORMANCE_REPORT.md)**。*（实际公网吞吐仍受限于物理带宽、RTT 以及 `jitter_max_ms > 0` 时的早期飞行阶段整形。）*

---

## 仓库结构

| 路径 | 说明 |
| :--- | :--- |
| `src/` | Rust 核心：密码学、伪装/整形、帧协议、重放缓存、DNS 缓存/Happy Eyeballs、服务端、TUN 客户端、CLI、URI/导出、C-ABI FFI |
| `include/mirage.h` | `libmirage` C-ABI 头文件 |
| `sdk/go/mirage` | 纯 Go Mirage v2 客户端 SDK（`DialContext` 钩子、`Warmup()`、`FLAG_MUX`、预热池、`Close()`） |
| `sdk/go/adapters/` | 原生 `Mihomo`、`sing-box`、`Xray-core` 出站适配器 |
| `integrations/` | [mihomo](integrations/mihomo/)、[sing-box](integrations/singbox/)、[Xray-core](integrations/xray/) 上游最小补丁与自动化脚本 |
| `examples/` | 示例配置 [server.toml](examples/server.toml) 与 [client.toml](examples/client.toml) |
| `scripts/` | 手动分流路由辅助脚本（[route-linux.sh](scripts/route-linux.sh)、[route-macos.sh](scripts/route-macos.sh)） |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md)、[THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)、[PERFORMANCE_REPORT.zh-CN.md](docs/PERFORMANCE_REPORT.zh-CN.md)（[EN](docs/PERFORMANCE_REPORT.md)）、[integrations/](docs/integrations/mihomo.md)（[sing-box](docs/integrations/singbox.md)、[xray](docs/integrations/xray.md)）及 `screenshots/` |
| `tests/` | 抗检测、C-ABI FFI、集成测试、无特权虚拟 TUN 以及默认忽略的实网 E2E 测试 |

---

## 测试与验证

```bash
# Rust 静态检查与测试（68 项本地测试通过；4 项 ignored：基准与实网 E2E）
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# Go SDK 与适配器（36 项顶层测试在 -race 下与真实 Rust 服务端互通通过）
cd sdk/go && go test -v -race ./... && go vet ./...

# 可选实网 E2E 测试（默认忽略）
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="Mirage v2.1.1 cargo clippy 与 cargo test 全部测试结果" width="100%" /><br />
      <sub><b>Rust 检查与测试套件</b> — Clippy 零警告 + 68 项本地测试通过（单测、抗检测、FFI、集成、虚拟 TUN）</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="Mirage v2.1.1 Go SDK -race 互通测试与 libmirage.dylib 输出" width="100%" /><br />
      <sub><b>Go 互通与 C-ABI</b> — 36 项 Go SDK 与适配器测试 <code>-race</code> 通过，可移植 <code>@rpath/libmirage.dylib</code></sub>
    </td>
  </tr>
</table>

---

## 常见问题与排障

| 现象 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| Clash Verge Rev 提示 `proxy 0: unsupport proxy type: mirage` | Service Mode 仍在运行旧版已批准内核，或点击了“更新内核”覆盖了补丁内核 | 重新放入 `verge-mihomo-alpha`，核对 `BINARY_SHA256SUMS.txt`，并重新执行 `clash-verge-service-install --install-core ... --sha256 ...`；切勿点击更新内核。 |
| macOS 拦截运行 `mirage` 或 `mihomo` | 下载压缩包带有 Gatekeeper 隔离属性 | 执行 `xattr -dr com.apple.quarantine <二进制路径> && chmod +x <二进制路径>`。 |
| 握手失败或双方都回落至诱饵服务 | 时钟偏差 `> 60s`，或 `psk` / `camouflage` / `tls_sni` 不一致 | 使用 NTP 校准时间（`timedatectl status`），确认客户端与服务端的 `psk`、`camouflage`、`tls_sni` 完全一致。 |
| 开启多端口轮换（`30000-35000`）后无法连通 | 缺少 `iptables` / `nftables` `REDIRECT` 规则，或云安全组/防火墙未放行端口段 | 检查 `sudo iptables -t nat -L PREROUTING -n -v` 计数是否递增，并在 `ufw` 与云厂商安全组同时放行 `30000:35000` TCP+UDP。 |
| 某些 Wi-Fi / 运营商网络下 UDP 不通 | 网络环境拦截或限速出站 UDP | 使用 `udp_mode = "auto"`（自动切换至 `UDP-over-TCP`），或直接固定 `udp_mode = "over_tcp"`。 |
| v2rayNG 导入后 Mirage 参数丢失 | 误选了 `CUSTOM_OUTBOUND` 模式 | 请使用 **`CUSTOM`** 模式导入包含 `inbounds` + `outbounds` + `routing` 的完整 Xray JSON。 |

---

## Tailscale 与 Headscale 共存模式

Mirage 提供类似 Shadowrocket 的内置 **Tailscale / Headscale** 兼容性，可与 Mirage 代理同时运行而无系统 VPN/TUN 冲突，覆盖原生 Rust（`mirage-tailnet` 伴生进程 + `mirage tailscale login|status|peers`）、Mihomo、sing-box（`with_tailscale`）、Xray/v2rayNG 以及移动端 C-ABI（`libmirage_tailnet` + `include/mirage_tailscale.h`）。入站 Mesh 默认全部拒绝，且 `allow_private_targets = false` 始终阻止回环、云元数据与未接受的 RFC1918 网段。详见 [docs/tailscale.md](docs/tailscale.md)。

### Clash Verge Rev（Mihomo 内核）分步配置

**前置要求（内核 `v2.2.2+`）：** 下载对应平台的 `mihomo-mirage-v2.2.2-*`（Apple Silicon 选 `darwin-arm64`，Intel Mac 选 `darwin-amd64`），放入 `verge-mihomo-alpha` 槽位，并用 `BINARY_SHA256SUMS.txt` 中的哈希执行 `clash-verge-service-install --install-core ... --sha256 ...`。在 **macOS** 上，还必须同步替换 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha`（若 `cp` 提示 `Operation not permitted`，请授予终端“App 管理”权限或通过访达 → **显示包内容 → `Contents/MacOS/`** 替换），因为 Clash Verge Rev 2.6 用应用包内副本做配置校验，而 Service Mode 运行已登记的副本。

打开 **Profiles（订阅）**，**右键**当前生效的订阅卡片，**严格按以下顺序保存 4 个扩展文件**（Clash Verge 每次点击保存都会立即校验）：

1. **第 1 次保存 — Edit Proxies（编辑代理）** *（不要设置 `dialer-proxy`，确保 Tailscale 自身底层流量直连 `DIRECT`）*：
   ```yaml
   prepend: []
   append:
     - name: tailscale-node
       type: tailscale
       hostname: mac-clash-verge
       # 在 https://login.tailscale.com/admin/settings/keys 生成勾选 Reusable 的密钥
       # （或删除/注释 auth-key 行，改用 Logs 中的链接进行浏览器登录）
       auth-key: "tskey-auth-REPLACE_ME"
       # control-url: "https://headscale.example.com"  # 可选：自建 Headscale
       accept-routes: true
       udp: true
   delete: []
   ```
2. **第 2 次保存 — Extend Config（扩展配置）** *（右键订阅卡片 → **Extend Config**；若同时使用其他不含 `tailscale-node` 的订阅，请勿写入 **Global Extend Config → Merge**）*：
   - 从 `tun.route-exclude-address` 中**移除 `- 100.64.0.0/10`**，让 TUN 将 Tailscale 流量交给 `tailscale-node`。
   - 在 `dns.nameserver-policy` 中将 `+.ts.net` 指向 `tailscale://tailscale-node`，并将 `+.tailscale.com` / `+.tailscale.io` 固定到直连 DNS（避免控制面与 DERP 解析走 `PROXY`）。
   - 在顶层添加 `proxy-providers:`：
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
     *（请合并进已有的 `dns:` / `tun:` / `proxy-providers:` 节点，不要重复写顶层键，也不要写死 `tun.enable`。）*
3. **第 3 次保存 — Edit Groups（编辑代理组）** *（如可视化编辑器会丢弃 `use:`，请切换为原始 YAML 视图保存）*：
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
   *（**不要**在 `Tailscale Peers` 下手动加入 `proxies: [tailscale-node]`，否则在未配置 `exit-node` 时整组延迟测试会因访问公网测试地址而超时。）*
4. **第 4 次保存 — Edit Rules（编辑规则）**：
   ```yaml
   prepend:
     # MagicDNS 必须放在所有 DST-PORT,53 代理规则之前
     - IP-CIDR,100.100.100.100/32,tailscale-node,no-resolve
     # Tailscale 控制面、DERP、STUN 与 WireGuard 强制直连（不走代理 IP）
     - DOMAIN-SUFFIX,tailscale.io,DIRECT
     - DOMAIN-SUFFIX,tailscale.com,DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,41641)),DIRECT
     # 将 Tailnet 设备与 MagicDNS 域名交给内置 tailscale-node
     - DOMAIN-SUFFIX,ts.net,tailscale-node
     - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve
     - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve
     # ... 保留原有规则与 MATCH,PROXY ...
   append: []
   delete: []
   ```

**验证步骤：**
- **Logs（日志）**：看到 `[Tailscale](tailscale-node) connected (100.x.y.z): N/M peers online`（若省略 `auth-key`，请打开日志打印的 `https://login.tailscale.com/a/...` 完成浏览器授权）。
- **Proxies → Tailscale Peers**：显示 `🟢 <本机名> (<ip>) [self]` 及各设备的 `🟢`/`🔴` MagicDNS 卡片；测速 `[self]` 检查本地状态，测速在线 `🟢` 节点查看 disco/TSMP RTT。
- **REST API**：通过 External Controller 或 Service Mode Unix Socket 请求 `GET /tailscale/peers`（例如 `curl -s --unix-socket <socket> -H "Authorization: Bearer <secret>" http://localhost/tailscale/peers`）。

### 原生 Mirage CLI + `mirage-tailnet`

在 `client.toml` 中取消注释 `[tailscale]` 段（参考 [examples/client.toml](examples/client.toml)）：

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# 省略 auth_key 可通过 `mirage tailscale login` 进行浏览器登录
# auth_key = "tskey-auth-REPLACE_ME"
# control_url = "https://headscale.example.com"  # 可选：Headscale
accept_routes = true
magic_dns = true
```

```bash
mirage tailscale login  -c client.toml            # 打印浏览器 AuthURL 直至 Running
mirage tailscale status -c client.toml            # 查看状态、本机 IP、MagicDNS 后缀与子网
mirage tailscale peers  -c client.toml            # 查看节点在线/离线状态与 [exit:available]
mirage export -c client.toml --format mihomo      # 也支持 sing-box 与 xray
```

### Tailscale 常见报错排查

| 报错现象 | 原因 | 解决方法 |
| :--- | :--- | :--- |
| `parse proxy provider tailscale-peers error: unsupport vehicle type: tailscale` | 应用包内 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` 或 Service Mode 内核低于 `v2.2.2` | 将**两处**都替换为 `mihomo-mirage-v2.2.2-*`，并重新执行 `clash-verge-service-install --install-core ... --sha256 ...`。 |
| `proxy group[0]: Tailscale Peers: 'use' or 'proxies' missing` | 先保存了 **Edit Groups** 而尚未在 **Extend Config** 中保存 `proxy-providers.tailscale-peers`，或 `use:` 缩进错误/被可视化编辑器清空 | 切换到原始 YAML 视图，按 `1. Edit Proxies → 2. Extend Config → 3. Edit Groups → 4. Edit Rules` 顺序保存。 |
| `🔑 Login Required` / `TryLogin: invalid key: API key ... not valid` | 密钥已失效、复制有误、单次密钥已用过，或带了未匹配的 tag | 重新生成勾选 **Reusable** 的密钥（或删除 `auth-key` 改用浏览器登录）。离线 `🔴` 节点在上线前测速必定失败。 |
