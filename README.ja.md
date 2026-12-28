<div align="center">

# Mirage

**高ランダム性・アンチ DPI TCP/UDP プロキシプロトコル**  
Rust Edition 2024（MSRV 1.91）· 純 Go SDK（`Mihomo`、`sing-box`、`Xray-core`）· C-ABI ライブラリ（`libmirage`）

[English](README.md) | [简体中文](README.zh-CN.md) | **日本語** | [Español](README.es.md) | [العربية](README.ar.md)

[![Release](https://img.shields.io/badge/release-v2.1.1-38bdf8?style=flat-square)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)
[![Protocol](https://img.shields.io/badge/wire-Mirage%20v2.1-818cf8?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/rust-1.91%2B%20%28Edition%202024%29-f97316?style=flat-square)](#ソースからビルド)
[![Go SDK](https://img.shields.io/badge/go%20sdk-1.24%2B-06b6d4?style=flat-square)](sdk/go)
[![Tests](https://img.shields.io/badge/tests-68%20Rust%20%2B%2036%20Go%20--race-4ade80?style=flat-square)](#テストと検証)

[ビルド済みパッケージ](#ビルド済みダウンロードv211) · [サーバー構築](#サーバーのインストールと設定) · [クライアント設定](#クライアント設定と-cli-ワークフロー) · [アプリ連携](#クライアントアプリケーション連携) · [性能](#性能ハイライトv211) · [トラブルシューティング](#トラブルシューティングと-faq)

</div>

---

## 目次

- [主な機能とアーキテクチャ](#主な機能とアーキテクチャ)
- [ビルド済みダウンロード（`v2.1.1`）](#ビルド済みダウンロードv211)
- [サーバーのインストールと設定](#サーバーのインストールと設定)
  - [ステップ 1: バイナリの配置とチェックサム検証](#ステップ-1-バイナリの配置とチェックサム検証)
  - [ステップ 2: 鍵生成と `server.toml` の作成](#ステップ-2-鍵生成と-servertoml-の作成)
  - [ステップ 3: `systemd` での常駐運用](#ステップ-3-systemd-での常駐運用)
  - [ステップ 4: ファイアウォールと任意のマルチポートローテーション](#ステップ-4-ファイアウォールと任意のマルチポートローテーション)
  - [ステップ 5: Linux カーネルと TCP BBR チューニング](#ステップ-5-linux-カーネルと-tcp-bbr-チューニング)
  - [ステップ 6: アクティブプローブ対策とヘルスチェック](#ステップ-6-アクティブプローブ対策とヘルスチェック)
- [クライアント設定と CLI ワークフロー](#クライアント設定と-cli-ワークフロー)
  - [ネイティブ Rust システム TUN クライアント](#ネイティブ-rust-システム-tun-クライアント)
  - [`mirage://` 共有 URI とエクスポート／インポート](#mirage-共有-uri-とエクスポートインポート)
  - [シェーピングプリセット、プール、多重化](#シェーピングプリセットプール多重化)
- [クライアントアプリケーション連携](#クライアントアプリケーション連携)
  - [互換性マトリクス](#互換性マトリクス)
  - [Clash Verge Rev（Mihomo コア）](#clash-verge-revmihomo-コア)
  - [v2rayN（`sing-box` と `Xray-core`）](#v2raynsing-box-と-xray-core)
  - [v2rayNG（Android）](#v2rayngandroid)
  - [Hiddify・FlClash・ネイティブ SDK（`libmirage`）](#hiddifyflclashネイティブ-sdklibmirage)
- [性能ハイライト（`v2.1.1`）](#性能ハイライトv211)
- [リポジトリ構成](#リポジトリ構成)
- [テストと検証](#テストと検証)
- [トラブルシューティングと FAQ](#トラブルシューティングと-faq)
- [Tailscale / Headscale 同時利用](#tailscale--headscale-同時利用)

---

## 主な機能とアーキテクチャ

Mirage v2.1 は従来型プロキシのラッパーを一切含まない独立設計のアンチ DPI プロキシプロトコルです。すべてのバイナリ、Go SDK アダプタ、C-ABI ライブラリが **Mirage v2** ワイヤプロトコルを直接喋ります。

<p align="center">
  <img src="docs/screenshots/protocol-architecture.png" alt="Mirage v2.1 ワイヤ・プロキシアーキテクチャ図" width="100%" />
</p>

- **ワイヤ偽装モード**:
  - `tls`（デフォルト）: `ClientInit` を正規の TLS 1.3 `ClientHello`（SNI を AEAD AAD にバインド）で、`ServerInit` を `ServerHello` + `ChangeCipherSpec` + `ApplicationData` で、データフレームを RFC 8446 形式の `ApplicationData` レコードでカプセル化します。
  - `printable`: 先頭に 24 バイトの CSPRNG 印字可能 ASCII（`0x21..=0x7E`）を付与して AAD 認証します（高エントロピー検知の印字可能例外 Ex2/Ex4 に対応）。
  - `none`: 暗号化フレーム長付きの生 AEAD 暗号文（エントロピー約 7.99 bits/byte）。
- **暗号方式と前方秘匿性**:
  - **TCP / UDP-over-TCP**: 一時 `X25519` ECDH による 1-RTT 前方秘匿性（公開鍵はワイヤ上で暗号化、contributory チェック強制）、ハンドシェイクトランスクリプト結合の `BLAKE3` v2 鍵導出、ハードウェア **`AES-256-GCM`** 自動ネゴシエーション（非対応環境では **`ChaCha20Poly1305`** にフォールバック）、TLS 単一 AEAD フレーミング、64 KiB 遅延先読み＋バルク書き込みバッチ、`2^20` フレームごとの自動鍵ラチェット。ハーフクローズは中間装置の RST 回避のため帯域内暗号化 `Close` フレームで通知します。
  - **ネイティブ UDP**: 0-RTT データグラム単位の C2SP `XAES-256-GCM`（24 バイトノンス）、1 時間ごとのエポック鍵（`±1` 境界許容）、NAT リバインド、2048 ビットスライディングリプレイウィンドウ、32 パケットバースト排出し、`udp_mode = "auto"` 時は `UDP-over-TCP` へ自動フェイルオーバーします。UDP にも前方秘匿性が必要な場合は `udp_mode = "over_tcp"` を指定してください。
- **多重化・プール・マルチポートローテーション**:
  - **`FLAG_MUX`（`0x04`）**: ストリームあたり 4 MiB 受信ウィンドウを持つローテーション型マルチストリーム多重化。`MuxOpen` + 初回 `MuxData` 合体送信（サーバー先行プロトコル向けに 2 ms タイマーフォールバック）、明示的 `Warmup()`、ローテーション 15 秒前の重複ダイヤル、障害時の `FLAG_POOLED_TCP` / 直接 TCP 自動フォールバックに対応します。
  - **任意の TCP+UDP マルチポートローテーション**: 新規 TCP 接続とネイティブ UDP ソケットの宛先ポートを指定範囲（例: `30000-35000`）内でランダムに切り替えられます（サーバー側の `REDIRECT` ルールと併用、`multi_port = true | false` で切替可）。
- **確率的トラフィックモーフィング**: セッション単位の `SessionMorphProfile`（Rust は `BLAKE3-XOF`、Go は `ChaCha8` によるゼロシステムコール PRNG）で初期フライトを不規則分割・パディング・任意ジッター・チャフで撹乱し、バルク転送時は低オーバーヘッド（`<2%`）へ遷移します。プリセット: `balanced`（デフォルト）、`fast`、`stealth`。
- **アクティブプローブ・DNS・SSRF 防御**: `±60s` タイムスタンプウィンドウ、2 世代フェイルクローズ `ReplayCache`（AEAD 成功後にのみ記録）、不正 TCP プローブの `fallback_addr` デコイへのそのままスプライス（未指定時はセマフォ上限付き静默ドレイン tarpit）、不正 UDP パケットの静默破棄、サーバー側 TTL 付き `DnsCache`（`30s`、最大 1024 件）＋ IPv4 優先 Happy Eyeballs（`150 ms` 間隔）、およびループバック / RFC1918 / CGNAT / リンクローカル / マルチキャスト / ULA / 非公開 NAT64 を遮断する SSRF ガード（`allow_private_targets = false`）。

---

## ビルド済みダウンロード（`v2.1.1`）

[GitHub Releases (`v2.1.1`)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)（または [`releases/latest`](https://github.com/qjx12388/mirage/releases/latest)）から取得できます。全アーカイブに以下のチェックサムファイルが付属します。

- `SHA256SUMS.txt` — `.tar.gz` / `.zip` / `.aar` アーカイブの SHA-256 ダイジェスト。
- `BINARY_SHA256SUMS.txt` — **展開後の実行ファイル**の SHA-256 ダイジェスト（Clash Verge Rev の Service Mode `--sha256` 指定にそのまま利用可能）。

| パッケージ群 | 対応プラットフォーム・アーキテクチャ | 用途 |
| :--- | :--- | :--- |
| **`mirage-v2.1.1-*`** | `linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64` (`.tar.gz`), `windows-amd64` (`.zip`) | VPS サーバー、ネイティブ Rust TUN クライアント、CLI（`keygen` / `export` / `import`） |
| **`mihomo-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | Clash Verge Rev（`verge-mihomo-alpha`）および単体 Mihomo（`Meta`） |
| **`sing-box-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN（`bin/sing_box/`）および単体 `sing-box` |
| **`xray-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN（`bin/xray/`）および単体 `Xray-core` |
| **`v2rayNG-libv2ray-mirage-v2.1.1-android.aar`** | Android（API 24+） | v2rayNG / `AndroidLibXrayLite` カスタムビルド |
| **`libmirage-v2.1.1-ios-xcframework.zip`** | iOS / macOS（`XCFramework`） | Swift `NEPacketTunnelProvider` および Apple ネイティブ統合 |
| **`libmirage-v2.1.1-android-jni.tar.gz`** | Android（`arm64-v8a`, `armeabi-v7a`, `x86_64`） | Android JNI / C / C++ ネイティブ統合 |

---

## サーバーのインストールと設定

<p align="center">
  <img src="docs/screenshots/server-deploy-workflow.png" alt="Linux VPS サーバーのインストールおよびデプロイ手順" width="100%" />
</p>

> **前提条件:** Linux VPS（Debian/Ubuntu 推奨）、`sudo` / root 権限、NTP による時刻同期、空きメモリ 64 MiB 以上（実測常駐 RSS は約 `1.6–3.4 MiB`）。

### ステップ 1: バイナリの配置とチェックサム検証

サーバーの CPU アーキテクチャ（`amd64` または `arm64`）に合わせて静的バイナリを取得し、SHA-256 を検証します。

```bash
VER=v2.1.1
ARCH=amd64   # ARM サーバーの場合は arm64
BASE="https://github.com/qjx12388/mirage/releases/download/${VER}"

curl -fsSLO "${BASE}/mirage-${VER}-linux-${ARCH}.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "mirage-${VER}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/mirage /etc/mirage
sudo tar -xzf "mirage-${VER}-linux-${ARCH}.tar.gz" -C /opt/mirage
sudo chmod 755 /opt/mirage/mirage
/opt/mirage/mirage --version
```

<details id="ソースからビルド">
<summary><b>代替手順: ソースからビルド（Rust 1.91+ / musl 静的ビルド）</b></summary>

```bash
cargo build --release
./target/release/mirage --version

# Linux musl 静的ビルド（クロスコンパイル時は pure-blake3 で C/asm ツールチェーン不要）
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --features pure-blake3
```

</details>

### ステップ 2: 鍵生成と `server.toml` の作成

256 ビット base64url 事前共有鍵（PSK）を生成し、`/etc/mirage/server.toml` を作成します。

```bash
/opt/mirage/mirage keygen
```

[examples/server.toml](examples/server.toml) をベースにしても構いません。生成した鍵を `psk` に貼り付けます。

```toml
# /etc/mirage/server.toml
tcp_listen = "0.0.0.0:30443"
udp_listen = "0.0.0.0:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# ワイヤ偽装: "tls"（推奨）、"printable"、"none"
camouflage = "tls"
tls_sni = "www.example.com"

# 任意のアクティブプローブ回落先デコイ（初期バイトをそのまま転送）。
# コメントアウトすると内蔵のセマフォ制限付きサイレントドレイン tarpit を使用。
fallback_addr = "127.0.0.1:8443"

# データプレーン暗号: "auto"（AES-256-GCM 優先）、"aes256gcm"、"chacha20poly1305"
cipher = "auto"
# トラフィックシェーピングプリセット: "balanced"（デフォルト）、"fast"、"stealth"
shaping_profile = "balanced"

# 本番環境では SSRF 防止のため必ず false を維持
allow_private_targets = false
max_clock_skew_secs = 60
max_probe_tasks = 256
max_idle_pool_sessions = 128
pool_idle_timeout_secs = 60
max_mux_sessions = 64
```

<details>
<summary><b><code>ServerConfig</code> 全項目リファレンス（<code>src/config.rs</code> 準拠）</b></summary>

| 項目 | デフォルト | 範囲・値 | 説明 |
| :--- | :--- | :--- | :--- |
| `tcp_listen` | *（必須）* | `SocketAddr` | TCP 待受アドレス（例: `"0.0.0.0:30443"`, `"[::]:30443"`） |
| `udp_listen` | `tcp_listen` | `SocketAddr` | ネイティブ UDP 用の個別待受アドレス |
| `psk` | *（必須）* | 43 文字 base64url | `mirage keygen` で生成した 256 ビット鍵 |
| `camouflage` | `"tls"` | `tls` / `printable` / `none` | 外層偽装モード（クライアントと一致必須） |
| `tls_sni` | `"www.example.com"` | ASCII ドメイン（`<= 253 B`） | TLS `ClientHello` AEAD AAD に結合する SNI（一致必須） |
| `fallback_addr` | `None` | `host:port` | 不正 TCP プローブをそのまま転送するデコイ宛先 |
| `cipher` | `"auto"` | `auto` / `aes256gcm` / `chacha20poly1305` | TCP データプレーン AEAD 優先設定 |
| `shaping_profile` | `None`（`[shaping]` = `balanced`） | `balanced` / `fast` / `stealth` | サーバー送信側のシェーピングプリセット |
| `allow_private_targets` | `false` | `bool` | **本番環境では `false` 固定**（SSRF 保護） |
| `max_clock_skew_secs` | `60` | `1..=600` | 許容するハンドシェイク時刻差（`±N` 秒） |
| `max_probe_tasks` | `256` | `>= 1` | 同時デコイ／tarpit タスクのセマフォ上限 |
| `max_idle_pool_sessions` | `128` | `>= 1` | アイドル `FLAG_POOLED_TCP` セッション上限 |
| `pool_idle_timeout_secs` | `60` | `5..=600` | 未使用プール TCP セッションの回収タイムアウト |
| `max_mux_sessions` | `64` | `>= 1` | サーバー側の同時 `FLAG_MUX` セッション上限 |
| `[shaping]` | `balanced` 相当 | [PROTOCOL.md](docs/PROTOCOL.md#11-shaping-presets-shaping_profile) 参照 | `shaping_profile` 未指定時の個別シェーピング設定 |

</details>

### ステップ 3: `systemd` での常駐運用

非特権ユーザー `mirage` を作成し、権限を絞った上でハードニング済みユニットを配置します。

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

### ステップ 4: ファイアウォールと任意のマルチポートローテーション

ホストのファイアウォールとクラウドのセキュリティグループの両方で基本ポート（TCP + UDP）を開放します。

```bash
sudo ufw allow 30443/tcp
sudo ufw allow 30443/udp
```

*（任意）* クライアント側の TCP + UDP ポートホッピング（例: `30000-35000`）を使う場合は、カーネルでリダイレクトを設定します。**`server.toml` の変更や再起動は不要です。**

```bash
# eth0 をパブリックインターフェース名に置き換えてください（`ip route get 1.1.1.1` で確認）
IFACE=eth0

# iptables
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p tcp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo ufw allow 30000:35000/tcp
sudo ufw allow 30000:35000/udp

# 再起動後も永続化（Debian/Ubuntu）
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

<details>
<summary><b>代替手順: <code>nftables</code> リダイレクトルール</b></summary>

```bash
sudo nft add table ip mirage_nat
sudo nft 'add chain ip mirage_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
sudo nft add rule ip mirage_nat prerouting iifname "eth0" tcp dport 30000-35000 redirect to :30443
sudo nft add rule ip mirage_nat prerouting iifname "eth0" udp dport 30000-35000 redirect to :30443
```

</details>

### ステップ 5: Linux カーネルと TCP BBR チューニング

高 BDP の長距離回線および多重化ストリーム向けの推奨 `sysctl` 設定です。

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

### ステップ 6: アクティブプローブ対策とヘルスチェック

- **デコイ（`fallback_addr`）**: `tls_sni` に一致する証明書を配信するローカル Nginx / Caddy（例: `127.0.0.1:8443`）を指定すると、不正またはリプレイされた TCP 接続がそのまま転送され、プローブ側に正規の TLS ハンドシェイクを返します。未設定または到達不能時はセマフォ上限付きのランダム静默ドレイン tarpit に入ります。不正 UDP パケットは常に静默破棄（`0` バイト応答）です。
- **NTP 時刻同期**: ハンドシェイクは `±max_clock_skew_secs`（デフォルト `60s`）を検証します。`timedatectl status` で同期状態を確認してください。
- **ログ・メモリ確認**: `sudo journalctl -u mirage -n 50 --no-pager` および `systemctl show mirage -p ActiveState,NRestarts,MemoryCurrent` で `NRestarts=0` とメモリ消費を確認します。

---

## クライアント設定と CLI ワークフロー

<p align="center">
  <img src="docs/screenshots/client-config-workflow.png" alt="ネイティブ Rust クライアント設定・TUN 起動・マルチコア出力パイプライン" width="100%" />
</p>

### ネイティブ Rust システム TUN クライアント

[examples/client.toml](examples/client.toml)（または `mirage import`）から開始し、`203.0.113.10` と `<BASE64URL_32BYTE_PSK>` を自分のサーバー情報に置き換えてください。

```toml
# client.toml
server_tcp = "203.0.113.10:30443"
server_udp = "203.0.113.10:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# 任意の TCP + UDP 宛先ポート範囲ローテーション（サーバー側 REDIRECT -> 30443 と併用）
# multi_port = true
# ports = "30000-35000"
# hop_interval_secs = 30

# サーバーの偽装モード・SNI と一致必須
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
auto_route = false           # デフォルト false。sudo --auto-route で自動設定
# dns_override = "1.1.1.1:53"
bypass_cidrs = []
tcp_window_bytes = 1048576   # 1 MiB（180 ms RTT で約 45+ Mbps/flow）
offload = false              # 任意の Linux IFF_VNET_HDR GSO/GRO（macOS では無効）

[pool]
min_idle = 2                 # 0-RTT FLAG_POOLED_TCP フォールバックプール（0 で無効）
idle_ttl_secs = 35

[mux]
max_conns = 4                # FLAG_MUX ローテーション接続数（0 で無効、最大 8）
max_streams = 32             # 接続あたりの最大同時ストリーム数
max_lifetime_secs = 600      # v2.1.1 デフォルト（15 秒前に重複ダイヤル）
idle_timeout_secs = 180      # v2.1.1 デフォルト
```

`--auto-route` 付きで起動すると、終了時または `Ctrl-C` 時に RAII ガードがルーティングを自動復元します。

```bash
sudo ./mirage client -c client.toml --auto-route
```

手動スプリットルート用スクリプトも [scripts/route-macos.sh](scripts/route-macos.sh) および [scripts/route-linux.sh](scripts/route-linux.sh) に用意されています。

### `mirage://` 共有 URI とエクスポート／インポート

単一の `client.toml` から、対応するすべてのネイティブ形式へ直接変換できます。

```bash
mirage export -c client.toml --format uri
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# 共有 URI から client.toml を生成（Unix では権限 0600 で保存）
mirage import "mirage://<BASE64URL_32BYTE_PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#Mirage-v2" -o client.toml
```

<p align="center">
  <img src="docs/screenshots/cli-export-import.png" alt="Mirage v2.1.1 CLI ヘルプ・keygen・ネイティブ出力結果" width="100%" />
</p>

| URI パラメータ | 例 | 説明 |
| :--- | :--- | :--- |
| `<psk>` | 43 文字 base64url | 256 ビット事前共有鍵（標準 Base64 も受理・正規化） |
| `camo` | `tls` / `printable` / `none` | 外層ワイヤ偽装モード |
| `sni` | `www.example.com` | TLS SNI（必要に応じてパーセントエンコード） |
| `udp` | `auto` / `native` / `over_tcp` | UDP 転送・フェイルオーバーモード |
| `udp_port` | `30443` | 任意の別 UDP ポート（TCP と同じ場合は省略） |
| `multi_port` | `1` / `0` / `true` / `false` | TCP+UDP マルチポートローテーション切替 |
| `ports` | `30000-35000` | カンマ区切りのポート／範囲（`multi_port=1` 時は必須） |
| `hop_interval` | `30` | UDP ホップ間隔（秒、`5..=3600`、デフォルト `30`） |
| `#<tag>` | `#Mirage-v2` | 任意のノード表示ラベル |

### シェーピングプリセット、プール、多重化

| プリセット | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_pad_max` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`**（デフォルト） | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `96` |
| **`fast`** | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `32` |
| **`stealth`** | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `128` |

各コア間のフィールド対応表（詳細は [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) を参照）：

| パラメータ | Rust TOML | Mihomo YAML | `sing-box` JSON | `Xray-core` JSON | 範囲・デフォルト |
| :--- | :--- | :--- | :--- | :--- | :--- |
| シェーピング | `shaping_profile` | `shaping` | `shaping` | `shaping` | `balanced`（既定）、`fast`、`stealth` |
| プール最小待機 | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` | `0..=8`（既定 `0`） |
| プール TTL（秒） | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` | `5..=300`（既定 `35`） |
| 多重化接続数 | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` | `0..=8`（`0` で無効） |
| 最大同時ストリーム | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` | `1..=128`（既定 `32`） |
| 最大生存時間（秒） | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` | `30..=3600`（既定 `600`） |
| アイドルタイムアウト（秒） | `[mux] idle_timeout_secs` | *（SDK 既定）* | *（SDK 既定）* | *（SDK 既定）* | `15..=600`（既定 `180`） |

> **重要:** Mirage アウトバウンドでは、コア組み込みの多重化ラッパー（Mihomo の `smux`、`sing-box` の `multiplex`、Xray の `mux`）を**無効のまま**にしてください。`mux-conns` / `mux_conns` / `muxConns` が Mirage v2.1 ネイティブ `FLAG_MUX` を直接駆動します。

---

## クライアントアプリケーション連携

### 互換性マトリクス

| クライアント | コア・バインディング | 連携方法 | ガイド |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo`（`Meta`） | `verge-mihomo-alpha` 差し替え＋YAML（アプリ再ビルド不要） | [mihomo.md](docs/integrations/mihomo.md) |
| **v2rayN** | `sing-box` **または** `Xray-core` | コア差し替え＋カスタム JSON（C# 変更不要） | [singbox.md](docs/integrations/singbox.md) · [xray.md](docs/integrations/xray.md) |
| **v2rayNG**（Android） | `AndroidLibXrayLite`（`libv2ray.aar`） | ビルド済み `.aar` ＋ **`CUSTOM` フル JSON** | [xray.md](docs/integrations/xray.md) |
| **Hiddify** | `hiddify-core`（`hiddify-sing-box`） | `hiddify-sing-box` サブモジュールへパッチ移植 | [singbox.md](docs/integrations/singbox.md) |
| **FlClash** | Rust **Concord**（HEAD） | HEAD では Go `mihomo` 非対応。`concord/` に Rust Mirage を統合 | [mihomo.md](docs/integrations/mihomo.md) |
| **iOS / Android / C / C++** | `libmirage` ＋ [include/mirage.h](include/mirage.h) | ビルド済み `XCFramework` / Android JNI `.so` | [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) |

### Clash Verge Rev（Mihomo コア）

<p align="center">
  <img src="docs/screenshots/clash-verge-workflow.png" alt="Clash Verge Rev 連携手順（Mihomo Alpha 差し替え・Service Mode 登録・UI プレビュー）" width="100%" />
</p>

1. **パッチ済み Mihomo バイナリを配置**（`verge-mihomo-alpha` スロット。OS／CPU に合わせて `darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, `windows-amd64`, `windows-arm64` を選択）：
   - **macOS:** `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`
     *（`xattr -dr com.apple.quarantine <パス> && chmod +x <パス>` で検疫属性を解除してください。）*
   - **Linux:** `~/.local/share/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`（`chmod +x`）
   - **Windows:** `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-cores\verge-mihomo-alpha.exe`
2. **設定でコアを選択**: **Settings → Clash Core** から **Mihomo Alpha** を選択します。**コアの更新（Update）ボタンは絶対に押さないでください**（標準 Mihomo で上書きされます）。
3. **Service Mode / TUN 用に登録（Clash Verge Rev 2.6+）**: `BINARY_SHA256SUMS.txt` でハッシュを確認したうえで特権ヘルパーに登録します。未実行の場合、古いコアが起動して `proxy 0: unsupport proxy type: mirage` が発生します。
   ```bash
   # macOS
   CORE="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha"
   SHA="$(shasum -a 256 "$CORE" | awk '{print $1}')"
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" --install-core "$CORE" --sha256 "$SHA"
   ```
   *（Windows では管理者権限で `clash-verge-service-install.exe --install-core "<パス>\verge-mihomo-alpha.exe" --sha256 "<sha256>"` を実行。サイドカー同梱ビルドについては [docs/integrations/mihomo.md](docs/integrations/mihomo.md) を参照してください。）*
4. **YAML プロファイルを作成／拡張**（`proxies:` セクションは `mirage export -c client.toml --format mihomo` で生成可能）：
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
       # 任意のマルチポートローテーション:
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
   > **既存プロファイルにルールを重ねる場合の保存順序:** **Edit Groups → Edit Rules → Extend Config** の順で保存してください（プロファイルカードを右クリック → **Extend Config**。Merge YAML では `tun.enable` を省略して UI の TUN トグルと競合しないようにします）。macOS 版 Clash Verge Rev 2.6+ では設定検証（`-t`）に `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` を、Service Mode 実行に `clash-verge-service-install --install-core` 登録版を使用するため、**両方とも `v2.2.2+` に更新**してください（`cp` で `Operation not permitted` が出る場合は「App 管理」権限を付与するか、Finder の **パッケージの内容を表示** から差し替えます）。ローカル検証: `verge-mihomo-alpha -t -f config.yaml`。

### v2rayN（`sing-box` と `Xray-core`）、v2rayNG、モバイル SDK

<p align="center">
  <img src="docs/screenshots/multi-app-integrations.png" alt="v2rayN・v2rayNG・libmirage・Hiddify・FlClash 連携エコシステム" width="100%" />
</p>

#### v2rayN（`sing-box` と `Xray-core`）

C# コードの変更は不要です。v2rayN の `bin/` 配下にあるコアを置き換えてカスタム JSON をインポートします。

- **`sing-box` パス**: `<v2rayN>/bin/sing_box/sing-box`（Windows は `.exe`）を `sing-box-mirage-v2.1.1-*` に置換。`mirage export -c client.toml --format sing-box > mirage-sb.json` を `sing-box check -c mirage-sb.json` で検証し、**Custom Outbound** または **Full Custom JSON**（`Core: sing_box`）として登録してください。`multiplex` は未設定のままにします。詳細: [docs/integrations/singbox.md](docs/integrations/singbox.md)。
- **`Xray-core` パス**: `<v2rayN>/bin/xray/xray`（Windows は `.exe`）を `xray-mirage-v2.1.1-*` に置換。**Servers → Add custom configuration server**（`Core: Xray`）から `inbounds`＋`outbounds`（`mirage export --format xray`）＋`routing` を含むフル JSON を登録し、`xray run -test -c mirage-xray-full.json` で検証します。Xray 内蔵の `"mux"` は無効のままにしてください。詳細: [docs/integrations/xray.md](docs/integrations/xray.md)。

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

1. ビルド済み `v2rayNG-libv2ray-mirage-v2.1.1-android.aar` を `libv2ray.aar` として v2rayNG の Android libs ディレクトリに配置します（`gomobile` での再ビルド手順は [docs/integrations/xray.md](docs/integrations/xray.md)）。
2. 上記フル JSON を **`CUSTOM`（フルカスタム JSON）** からインポートします。**`CUSTOM_OUTBOUND` は使用しないでください**（上流 `OutSettingsBean` が `psk`・`udpPort`・`camouflage`・`sni`・`muxConns` 等を破棄します）。
3. `CoreVpnService` が `addDisallowedApplication(selfPackageName)` を適用するため、アウトバウンド通信は自動的に VPN ループをバイパスします。

#### Hiddify・FlClash・ネイティブ SDK（`libmirage`）

- **Hiddify（`hiddify-core`）**: `./hiddify-sing-box` サブモジュールに Mirage アウトバウンドを移植すると JSON インポートが即時動作します。**セキュリティ注意:** `v2/config/sanitize.go` は現在 `psk` をマスクしないため、診断バンドルを共有する前に `sensitiveConfigKey` へ `"psk"` を追加してください。詳細: [docs/integrations/singbox.md](docs/integrations/singbox.md)。
- **FlClash**: 現在の HEAD は Go `mihomo` ではなく Rust **Concord** を内蔵しているため、`integrations/mihomo/` は旧世代フォーク専用です。最新 HEAD では `concord/` への Rust Mirage 統合とスキーマ再生成が必要です。詳細: [docs/integrations/mihomo.md](docs/integrations/mihomo.md)。
- **iOS / macOS / Android ネイティブ（`libmirage`）**: `libmirage-v2.1.1-ios-xcframework.zip`（`NEPacketTunnelProvider`）または `libmirage-v2.1.1-android-jni.tar.gz` を [include/mirage.h](include/mirage.h)（`mirage_client_new_from_uri`, `mirage_tcp_connect`/`read`/`write`/`close_write`, `mirage_udp_open`/`send`/`recv`）とリンクします。
- **クローズドソースアプリ（例: Shadowrocket）**: 未改変の App Store バイナリは新規プロトコルをネイティブ復号できません。対応には上流による [docs/PROTOCOL.md](docs/PROTOCOL.md) の実装または `libmirage` のリンクが必要です。

---

## 性能ハイライト（`v2.1.1`）

ローカルのインメモリマイクロベンチマーク（Apple M2 Max、`darwin/arm64`、リリースビルド）および本番 VPS 計測（1 GB RAM `e2-micro` 相当 x86_64）：

| ベンチマーク・指標 | 実測値 | 備考 |
| :--- | ---: | :--- |
| Rust 64 MiB 全二重 TLS（`AES-256-GCM`） | **`1,383.9–1,417.0 MiB/s`** | ハードウェア AES ＋ 単一 AEAD TLS ＋ 64 KiB 先読み・バッチ（v1 `274.3 MiB/s` 比 **約 5.1×**） |
| Rust 64 MiB 全二重 TLS（`ChaCha20Poly1305`） | **`340.8 MiB/s`** | ハードウェア AES 非搭載端末向けフォールバック（v1 比 `+24.2%`） |
| Go `BenchmarkMuxThroughput`（`FLAG_MUX`） | **`1,074.86 MB/s`** | 専用 `writeLoop` ＋ 64 KiB バルクバッチ ＋ プール済みチャンク FIFO |
| Go `BenchmarkUDPDatagram`（`XAES-256-GCM`） | **`1,118 ns/op`** | 14 allocs/op、`ChaCha8` ノンス生成器、エポック鍵の時間単位キャッシュ |
| Linux VPS 常駐 RSS（`mirage.service`） | **`1.6–3.4 MiB`** | `MemoryMax=128M` に対し十分な余裕 |

v1 → v2 の詳細な分析レポート：**[English](docs/PERFORMANCE_REPORT.md)** · **[简体中文](docs/PERFORMANCE_REPORT.zh-CN.md)**。*（実効 WAN スループットは ISP 帯域、RTT、および `jitter_max_ms > 0` 時の初期フライト整形に依存します。）*

---

## リポジトリ構成

| パス | 内容 |
| :--- | :--- |
| `src/` | Rust コア：暗号、偽装・モーフィング、フレーミング、リプレイキャッシュ、DNS キャッシュ／Happy Eyeballs、サーバー、TUN クライアント、CLI、URI／エクスポート、C-ABI FFI |
| `include/mirage.h` | `libmirage` 用 C-ABI ヘッダ |
| `sdk/go/mirage` | 純 Go Mirage v2 クライアント SDK（`DialContext` フック、`Warmup()`、`FLAG_MUX`、プール、`Close()`） |
| `sdk/go/adapters/` | ネイティブ `Mihomo`、`sing-box`、`Xray-core` アウトバウンドアダプタ |
| `integrations/` | [mihomo](integrations/mihomo/)、[sing-box](integrations/singbox/)、[Xray-core](integrations/xray/) 用最小パッチ・スクリプト |
| `examples/` | サンプル [server.toml](examples/server.toml) および [client.toml](examples/client.toml) |
| `scripts/` | 手動スプリットルート補助スクリプト（[route-linux.sh](scripts/route-linux.sh)、[route-macos.sh](scripts/route-macos.sh)） |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md)、[THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)、[PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md)（[zh-CN](docs/PERFORMANCE_REPORT.zh-CN.md)）、[integrations/](docs/integrations/mihomo.md)（[sing-box](docs/integrations/singbox.md)、[xray](docs/integrations/xray.md)）、`screenshots/` |
| `tests/` | アンチ検知、C-ABI FFI、統合、rootless 仮想 TUN、任意実行の実サーバー E2E テスト |

---

## テストと検証

```bash
# Rust lint とテスト（ローカル 68 件パス、4 件 ignored：ベンチマーク＋実サーバー E2E）
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# Go SDK とアダプタ（実 Rust サーバー相手に -race 下でトップレベル 36 件パス）
cd sdk/go && go test -v -race ./... && go vet ./...

# 任意の実サーバー E2E テスト（デフォルトでは ignored）
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="v2.1.1 での cargo clippy および cargo test 結果" width="100%" /><br />
      <sub><b>Rust Lint・テストスイート</b> — Clippy 警告ゼロ ＋ 単体・アンチ検知・FFI・統合・仮想 TUN の計 68 件パス</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="v2.1.1 での Go SDK -race 相互運用テストと libmirage.dylib の install_name" width="100%" /><br />
      <sub><b>Go 相互運用・C-ABI</b> — 36 件の Go SDK／アダプタテストが <code>-race</code> パス ＋ ポータブルな <code>@rpath/libmirage.dylib</code></sub>
    </td>
  </tr>
</table>

---

## トラブルシューティングと FAQ

| 症状 | 原因 | 対処方法 |
| :--- | :--- | :--- |
| Clash Verge Rev: `proxy 0: unsupport proxy type: mirage` | Service Mode が古い承認済みコアを実行中、または **Core Update** で上書きされた | `verge-mihomo-alpha` を再配置し、`BINARY_SHA256SUMS.txt` で検証後、`clash-verge-service-install --install-core ... --sha256 ...` を再実行。Core Update は押さない。 |
| macOS が `mirage` / `mihomo` をブロックする | ダウンロードアーカイブの Gatekeeper 検疫属性 | `xattr -dr com.apple.quarantine <バイナリ> && chmod +x <バイナリ>` を実行。 |
| 接続が失敗しデコイ側へ落ちる | 時刻差 `> 60s`、または `psk` / `camouflage` / `tls_sni` の不一致 | NTP 同期（`timedatectl status`）を確認し、クライアント・サーバー間の `psk`、`camouflage`、`tls_sni` を完全一致させる。 |
| マルチポートローテーション（`30000-35000`）がタイムアウト | `iptables` / `nftables` `REDIRECT` 未設定、またはファイアウォール未開放 | `sudo iptables -t nat -L PREROUTING -n -v` のカウンタ増加と、`ufw`・クラウドセキュリティグループでの `30000:35000` TCP+UDP 開放を確認。 |
| 一部 Wi-Fi / 回線で UDP が通らない | ネットワークがアウトバウンド UDP を遮断／制限 | `udp_mode = "auto"`（`UDP-over-TCP` へ自動切替）または `udp_mode = "over_tcp"` を指定。 |
| v2rayNG インポートで Mirage 項目が消える | `CUSTOM` ではなく `CUSTOM_OUTBOUND` を使用した | `inbounds`＋`outbounds`＋`routing` を含むフル Xray JSON を **`CUSTOM`** でインポート。 |

---

## Tailscale / Headscale 同時利用

Mirage は Shadowrocket 風の組み込み **Tailscale / Headscale** 互換機能を備え、OS の VPN/TUN 競合なしで Mirage プロキシと同時に利用できます。ネイティブ Rust（`mirage-tailnet` + `mirage tailscale login|status|peers`）、Mihomo、sing-box（`with_tailscale`）、Xray/v2rayNG、モバイル C-ABI（`libmirage_tailnet` + `include/mirage_tailscale.h`）に対応し、インバウンドメッシュはデフォルト拒否、`allow_private_targets = false` ではループバック・メタデータ・未承認の RFC1918 アドレスを引き続き遮断します。詳細は [docs/tailscale.md](docs/tailscale.md) を参照してください。

### Clash Verge Rev（Mihomo コア）手順別セットアップ

**事前準備（コア `v2.2.2+`）:** 環境に合う `mihomo-mirage-v2.2.2-*`（Apple Silicon は `darwin-arm64`、Intel Mac は `darwin-amd64`、Linux、Windows）を `verge-mihomo-alpha` に配置し、`BINARY_SHA256SUMS.txt` のハッシュで `clash-verge-service-install --install-core ... --sha256 ...` を実行します。**macOS** では設定検証（`-t`）にアプリバンドル側を使うため、`/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` も**必ず同じバイナリへ更新**してください（`Operation not permitted` が出る場合はターミナルに「App 管理」を許可するか、Finder → **パッケージの内容を表示 → `Contents/MacOS/`** から置き換え）。

**Profiles** でアクティブなプロファイルカードを**右クリック**し、**次の順序どおりに 4 つの上書きを保存**してください（Clash Verge は保存のたびに即座に検証を行います）：

1. **保存 1 — Edit Proxies** *（Tailscale 自身のアンダーレイを `DIRECT` に保つため `dialer-proxy` は指定しない）*：
   ```yaml
   prepend: []
   append:
     - name: tailscale-node
       type: tailscale
       hostname: mac-clash-verge
       # https://login.tailscale.com/admin/settings/keys で Reusable を有効にして発行
       # （auth-key 行を削除・コメントアウトすると Logs にブラウザログイン URL を表示）
       auth-key: "tskey-auth-REPLACE_ME"
       # control-url: "https://headscale.example.com"  # 任意：セルフホスト Headscale
       accept-routes: true
       udp: true
   delete: []
   ```
2. **保存 2 — Extend Config** *（プロファイルカードを右クリック → **Extend Config**。`tailscale-node` を持たない別プロファイルを使う場合は **Global Extend Config → Merge** を避けてください）*：
   - `tun.route-exclude-address` から **`- 100.64.0.0/10` を削除**し、TUN 経由の Tailscale 通信を `tailscale-node` に渡します。
   - `dns.nameserver-policy` で `+.ts.net` を `tailscale://tailscale-node` に向け、`+.tailscale.com` / `+.tailscale.io` は直連 DNS に固定します（制御面・DERP の名前解決を `PROXY` へ流さないため）。
   - トップレベルに `proxy-providers:` を追加します：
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
     *（既存の `dns:` / `tun:` / `proxy-providers:` にマージして重複キーを作らず、`tun.enable` は省略してください。）*
3. **保存 3 — Edit Groups** *（GUI エディタで `use:` が消える場合は生 YAML ビューで編集）*：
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
   *（`exit-node` 未設定時に公開テスト URL がタイムアウトするのを防ぐため、`Tailscale Peers` に生の `proxies: [tailscale-node]` は入れないでください。）*
4. **保存 4 — Edit Rules**：
   ```yaml
   prepend:
     # DST-PORT,53 のプロキシルールより前に MagicDNS を配置
     - IP-CIDR,100.100.100.100/32,tailscale-node,no-resolve
     # Tailscale 制御面・DERP・STUN・WireGuard は常に DIRECT（プロキシ IP 非経由）
     - DOMAIN-SUFFIX,tailscale.io,DIRECT
     - DOMAIN-SUFFIX,tailscale.com,DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,41641)),DIRECT
     # tailnet ピアと MagicDNS ドメインを内蔵 tailscale-node へルーティング
     - DOMAIN-SUFFIX,ts.net,tailscale-node
     - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve
     - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve
     # ... 既存ルールと MATCH,PROXY ...
   append: []
   delete: []
   ```

**確認方法：**
- **Logs タブ**：`[Tailscale](tailscale-node) connected (100.x.y.z): N/M peers online` を確認（`auth-key` 省略時は表示される `https://login.tailscale.com/a/...` をブラウザで開く）。
- **Proxies → Tailscale Peers**：`🟢 <self> (<ip>) [self]` と各ピアの `🟢`/`🔴` MagicDNS カードを表示。`[self]` の遅延テストでバックエンド状態、オンライン `🟢` ピアの遅延テストで disco/TSMP RTT を確認できます。
- **REST API**：External Controller または Service Mode Unix ソケットで `GET /tailscale/peers` を照会できます（例：`curl -s --unix-socket <socket> -H "Authorization: Bearer <secret>" http://localhost/tailscale/peers`）。

### ネイティブ Mirage CLI + `mirage-tailnet`

`client.toml` の `[tailscale]` を有効化します（[examples/client.toml](examples/client.toml) 参照）：

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# auth_key を省略すると `mirage tailscale login` でブラウザ認証
# auth_key = "tskey-auth-REPLACE_ME"
# control_url = "https://headscale.example.com"  # 任意：Headscale
accept_routes = true
magic_dns = true
```

```bash
mirage tailscale login  -c client.toml            # Running になるまでブラウザ AuthURL を表示
mirage tailscale status -c client.toml            # 状態・自己 IP・MagicDNS サフィックス・サブネット
mirage tailscale peers  -c client.toml            # オンライン／オフラインと [exit:available]
mirage export -c client.toml --format mihomo      # sing-box / xray 形式にも対応
```

### Tailscale トラブルシューティング

| 症状 | 原因 | 対処方法 |
| :--- | :--- | :--- |
| `parse proxy provider tailscale-peers error: unsupport vehicle type: tailscale` | アプリバンドル内 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` または Service Mode コアが `v2.2.2` 未満 | **両方**を `mihomo-mirage-v2.2.2-*` に更新し、`clash-verge-service-install --install-core ... --sha256 ...` を再実行。 |
| `proxy group[0]: Tailscale Peers: 'use' or 'proxies' missing` | **Extend Config**（`proxy-providers.tailscale-peers`）保存前に **Edit Groups** を保存したか、GUI エディタで `use:` が欠落・インデント崩れ | 生 YAML ビューで `1. Edit Proxies → 2. Extend Config → 3. Edit Groups → 4. Edit Rules` の順に保存。 |
| `🔑 Login Required` / `TryLogin: invalid key: API key ... not valid` | キーの失効・入力ミス・使い切り、または未一致タグ | **Reusable** キーを再発行（または `auth-key` を削除してブラウザ認証）。なおオフライン `🔴` ピアは起動するまで遅延テストに失敗します。 |
