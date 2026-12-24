# Mirage v1 → v2 性能分析报告

**日期：** 2026-12-23

**测试环境**
- **本地：** Apple M2 Max（`darwin/arm64`，支持 ARMv8 `aes` + `pmull`），`rustc 1.99.1`，`go 1.26.5`
- **远端 VPS：** `ai-google-cloud`（`136.109.7.169`，GCP `e2-micro` 1 GB 内存，Intel Xeon @ 2.20 GHz，支持 `aes`、`pclmulqdq`、`avx2`，`MemoryMax=64M`）
- **基线版本：** Mirage v1（提交 `6746d1c`）

---

## 1. 核心帧封装与加解密吞吐（64 MiB 双工 TLS 基准）

使用 [`tests/integration.rs`](../tests/integration.rs) 中的 `bench_framing_throughput` 测量（`64 MiB` 数据经 `MirageWriter` → `tokio::io::duplex(256 KiB)` → `MirageReader`，TLS 伪装模式，`jitter=0`，`chaff=0`，`--release` 构建）：

| 阶段 / 加密套件 | 64 MiB 耗时 (ms) | 双工吞吐 | 相对 v1 基线 | 说明 |
|---|---:|---:|---:|---|
| **v1 基线 (`6746d1c`)**（`ChaCha20Poly1305`） | `233.29 ms` | **`274.3 MiB/s`** | `1.00×` | 每帧分配 `Vec`、每帧 2 次 AEAD、约 1.95 万次 `getrandom` 系统调用 |
| **v1.1 中间态**（`ChaCha20Poly1305`） | `221.25 ms` | **`289.3 MiB/s`** | `+5.5%` | 零分配 `AeadInOut` + 缓存加密器；仍为 2 次 AEAD + 每帧 `getrandom` |
| **v2 回退套件**（`ChaCha20Poly1305`，3 次中位数） | `187.77 ms` *(187.31–188.13)* | **`340.8 MiB/s`** | **`+24.2%`** | TLS 单次 AEAD + `BLAKE3-XOF` 会话 PRNG + 零填充 + 64 KiB 批量写 |
| **v2 默认套件**（`AES-256-GCM`，3 次中位数） | **`45.61 ms`** *(45.23–47.93)* | **`1,403.3 MiB/s`**（约 11.8 Gbps） | **`5.12×`** *(+411.6%)* | 硬件 ARMv8 `aes`+`pmull`（VPS 端为 x86_64 `aes`+`pclmulqdq`） |

*（注：编译后首次冷跑结果为 `66.06 ms` / `968.9 MiB/s`；连续热跑稳定在 `1,335.4–1,415.0 MiB/s`，3 次分别为 `47.93 ms`、`45.61 ms`、`45.23 ms`。`ChaCha20Poly1305` 3 次分别为 `187.31 ms` / `341.7 MiB/s`、`188.13 ms` / `340.2 MiB/s`、`187.77 ms` / `340.8 MiB/s`。）*

---

## 2. 性能提升归因

| 瓶颈项 | 升级前 (v1) | 升级后 (v2) | 收益 |
|---|---|---|---|
| **TCP 批量加密算法**（[`src/crypto.rs`](../src/crypto.rs)） | RustCrypto 双遍 `ChaCha20Poly1305`（ARM64 下 Poly1305 为标量实现） | 自动协商硬件加速 `AES-256-GCM`（`AES-NI`/`PCLMULQDQ` 与 ARMv8 `AES`/`PMULL`），无硬件支持时回退 `ChaCha20Poly1305` | 从 `340.8` 提升至 `1,403.3 MiB/s`（约 **4.1×**） |
| **每个 TLS 帧的 AEAD 调用次数**（[`src/protocol.rs`](../src/protocol.rs)、[`sdk/go/mirage/protocol.go`](../sdk/go/mirage/protocol.go)） | **2** 次 AEAD/帧（5 B 长度头 + 消息体） | **1** 次 AEAD/帧（5 B TLS 记录头作为 RFC 8446 风格 AAD 绑定） | AEAD 初始化与认证标签减半；每帧线缆开销减少 **16 B**（`42 B` → `26 B`）；批量 TLS 记录上限 `16,453 B <= 16,640 B` |
| **64 MiB TCP 传输中的 `getrandom` 系统调用**（[`src/obfs.rs`](../src/obfs.rs)、[`sdk/go/mirage/obfs.go`](../sdk/go/mirage/obfs.go)） | **约 19,500 次**（每帧 `chunk_len` + `pad_len` + 随机填充字节；Go 端还伴随 `big.NewInt` 堆分配） | **每会话 1 次**（Rust 使用 `BLAKE3-XOF` `SessionRng`，Go 使用 `math/rand/v2` `ChaCha8`），加密填充直接零填充 | 消除逐帧内核态切换与 Go `big.Int` GC 抖动 |
| **每帧堆分配**（[`src/protocol.rs`](../src/protocol.rs)） | 约 4–6 次 `Vec` 分配/帧 | 稳态 **0** 次分配（`AeadInOut` + 懒加载复用 `scratch` + `read_frame_into`） | 消除分配器压力；空闲池化连接持有 `0 B` scratch 内存 |
| **批量阶段 Socket 写入**（[`src/protocol.rs`](../src/protocol.rs)、[`sdk/go/mirage/protocol.go`](../sdk/go/mirage/protocol.go)） | 每个 4–16 KiB 帧执行 1 次 `write_all` | `!is_early()` 批量阶段攒批至 **64 KiB** 执行 1 次 `write_all` | 批量写系统调用减少约 4–6×，同时完整保留早期飞行阶段（early flight）时序混淆 |
| **原生 UDP 数据报**（[`src/crypto.rs`](../src/crypto.rs)、[`src/protocol.rs`](../src/protocol.rs)、[`src/client/udp.rs`](../src/client/udp.rs)） | 每包执行 BLAKE3 + `XChaCha20Poly1305` 初始化、**3** 次 `getrandom`、未连接 `send_to` | 2 槽位按小时缓存 `XAES-256-GCM`、**1** 次 `getrandom`（26 B）+ 零填充、connected UDP socket | 消除每包密钥派生、路由查表以及 2/3 的随机数系统调用 |
| **建连延迟与 TUN 带宽延迟积 (BDP)**（[`src/client/tcp.rs`](../src/client/tcp.rs)、[`src/client/netstack.rs`](../src/client/netstack.rs)、[`src/client/tun_dev.rs`](../src/client/tun_dev.rs)） | 每次流建立均需 1-RTT 握手；`smoltcp` 默认 64 KiB TCP 窗口（180 ms RTT 下约 2.8 Mbps 上限） | 可选 0-RTT 预热 1 对 1 `FLAG_POOLED_TCP` 会话池；默认 `1 MiB` TCP 窗口（180 ms RTT 下单流约 45+ Mbps）+ 可选 Linux `tun.offload` | 池化连接省去 1 个 RTT，高延迟 TUN 单流理论上限提升约 16× |

---

## 3. 生产服务端与二进制体积对比（`ai-google-cloud`）

| 指标 | v1 (`/opt/mirage/mirage.v1.bak`) | v2 (`/opt/mirage/mirage`) | 变化 |
|---|---:|---:|---:|
| 静态 Linux musl 二进制体积 | `4,549,912 B`（`4.34 MiB`） | `4,889,880 B`（`4.66 MiB`） | `+332 KiB`（`+7.5%`，引入纯 Rust `aes-gcm` + `xaes-256-gcm` + 池化） |
| E2E + Go 冒烟后服务端 RSS | `~3 MiB` | **`3.4 MiB`**（`3,480 KiB`；cgroup `MemoryCurrent = 684 KiB`） | 远低于 `MemoryMax=64M` 上限 |
| 实网 E2E + 冒烟期间累计 CPU | — | **`39.2 ms`**（`39,182,000 ns`） | 对共享 `e2-micro` vCPU 几乎无开销 |
| Rust 实网 E2E（`real_server_e2e`，3 项） | 通过（v1） | **3/3 通过，耗时 `2.44 s`** | TCP+TLS 出口 IP、原生 `XAES-256-GCM` UDP DNS、UoT DNS |
| Go 实网冒烟（直连 + 池化 TCP + 原生 UDP） | — | **通过，耗时 `2.99 s`** | 直连与预热池化流均成功协商 `AES-256-GCM`（`0x01`） |

---

## 4. 实网升级验证中发现并修复的关键问题

- **`golang.org/x/sys/cpu v0.31.0` 在 Darwin/iOS `arm64` 下的检测缺陷**：该版本在 macOS Apple Silicon 与 iOS 上回退到空的 `cpu_other_arm64.go`，导致 `cpu.ARM64.HasAES` 与 `cpu.ARM64.HasPMULL` 恒为 `false`，`CipherAuto` 静默退回 `ChaCha20Poly1305`（`0x02`）。
- **修复**：参考 Go 标准库 `internal/cpu/cpu_arm64_darwin.go`，在 [`sdk/go/mirage/crypto.go`](../sdk/go/mirage/crypto.go) 的 `hasHardwareAES()` 中对 `(darwin || ios) && arm64` 直接返回 `true`，并在 [`sdk/go/mirage/interop_test.go`](../sdk/go/mirage/interop_test.go) 中增加平台断言。复测确认直连与池化流均正确与 `ai-google-cloud` 协商 `AES-256-GCM`（`0x01`）。

---

## 5. 实际收益总结

- **CPU 与续航：** `5.12×` 的帧封装与加解密吞吐提升意味着在现代 x86_64（`e2-micro`）与 Apple Silicon/ARMv8 客户端上，即便实际公网速率受限于运营商带宽，加密 CPU 占用也会下降约 75–80%。
- **延迟与广域网吞吐：** 启用 `pool.min_idle = 2..4` 可在高延迟链路上为新建 TCP 流省去 1 个完整 RTT；默认 `1 MiB` `tun.tcp_window_bytes` 解除了原 `smoltcp` 64 KiB 窗口的 BDP 瓶颈。
- **兼容性与回退：** 无硬件 AES 指令的设备会自动协商 `ChaCha20Poly1305`，仍可借助 TLS 单次 AEAD、零系统调用流量整形与批量写获得相对 v1 **+24.2%** 的提升。

---

## 6. 测量范围与限制说明

- **未测量项：** 独立 Go 吞吐微基准、UDP PPS 微基准、远端 `e2-micro` x86_64 主机本机 CPU 压测、以及公网大流量测速（受运营商带宽与路由影响）。
- **解读提示：** `5.12×` 数值代表本地 Apple M2 Max 在内存 `tokio::io::duplex` I/O 上的加解密与帧封装上限；实际公网吞吐仍受物理带宽、RTT 以及 `jitter_max_ms > 0` 时早期飞行阶段整形策略的约束。
