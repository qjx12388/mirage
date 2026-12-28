<div dir="rtl">

<div align="center">

# Mirage

**بروتوكول وكيل TCP/UDP عالي العشوائية ومقاوم لفحص الحزم العميق (DPI)**  
Rust Edition 2024 ‏(MSRV 1.91) · حزمة Go SDK خالصة (`Mihomo` و`sing-box` و`Xray-core`) · مكتبة C-ABI ‏(`libmirage`)

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [Español](README.es.md) | **العربية**

[![Release](https://img.shields.io/badge/release-v2.1.1-38bdf8?style=flat-square)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)
[![Protocol](https://img.shields.io/badge/wire-Mirage%20v2.1-818cf8?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/rust-1.91%2B%20%28Edition%202024%29-f97316?style=flat-square)](#البناء-من-المصدر)
[![Go SDK](https://img.shields.io/badge/go%20sdk-1.24%2B-06b6d4?style=flat-square)](sdk/go)
[![Tests](https://img.shields.io/badge/tests-68%20Rust%20%2B%2036%20Go%20--race-4ade80?style=flat-square)](#الاختبار-والتحقق)

[التنزيلات الجاهزة](#التنزيلات-الجاهزة-v211) · [نشر الخادم](#تثبيت-الخادم-وإعداده) · [إعداد العميل](#إعداد-العميل-وسير-عمل-cli) · [تكامل التطبيقات](#التكامل-مع-تطبيقات-العميل) · [الأداء](#أبرز-نتائج-الأداء-v211) · [استكشاف الأخطاء](#استكشاف-الأخطاء-والأسئلة-الشائعة)

</div>

---

## جدول المحتويات

- [الميزات الأساسية والمعمارية](#الميزات-الأساسية-والمعمارية)
- [التنزيلات الجاهزة (`v2.1.1`)](#التنزيلات-الجاهزة-v211)
- [تثبيت الخادم وإعداده](#تثبيت-الخادم-وإعداده)
  - [الخطوة 1: تثبيت الملف التنفيذي والتحقق من SHA-256](#الخطوة-1-تثبيت-الملف-التنفيذي-والتحقق-من-sha-256)
  - [الخطوة 2: توليد المفتاح وإعداد `server.toml`](#الخطوة-2-توليد-المفتاح-وإعداد-servertoml)
  - [الخطوة 3: التشغيل الدائم عبر `systemd`](#الخطوة-3-التشغيل-الدائم-عبر-systemd)
  - [الخطوة 4: جدار الحماية وتدوير المنافذ المتعددة الاختياري](#الخطوة-4-جدار-الحماية-وتدوير-المنافذ-المتعددة-الاختياري)
  - [الخطوة 5: ضبط نواة Linux وخوارزمية TCP BBR](#الخطوة-5-ضبط-نواة-linux-وخوارزمية-tcp-bbr)
  - [الخطوة 6: الطُعم المضاد للفحص النشط وفحص السلامة](#الخطوة-6-الطُعم-المضاد-للفحص-النشط-وفحص-السلامة)
- [إعداد العميل وسير عمل CLI](#إعداد-العميل-وسير-عمل-cli)
  - [عميل TUN الأصلي المكتوب بـ Rust](#عميل-tun-الأصلي-المكتوب-بـ-rust)
  - [رابط المشاركة `mirage://` والتصدير والاستيراد](#رابط-المشاركة-mirage-والتصدير-والاستيراد)
  - [أنماط التشكيل ومجمّع الاتصالات وتعدد الإرسال](#أنماط-التشكيل-ومجمّع-الاتصالات-وتعدد-الإرسال)
- [التكامل مع تطبيقات العميل](#التكامل-مع-تطبيقات-العميل)
  - [مصفوفة التوافق](#مصفوفة-التوافق)
  - [Clash Verge Rev (نواة Mihomo)](#clash-verge-rev-نواة-mihomo)
  - [v2rayN ‏(`sing-box` و`Xray-core`)](#v2rayn-sing-box-وxray-core)
  - [v2rayNG ‏(Android)](#v2rayng-android)
  - [Hiddify وFlClash وحزمة الهاتف الأصلية (`libmirage`)](#hiddify-وflclash-وحزمة-الهاتف-الأصلية-libmirage)
- [أبرز نتائج الأداء (`v2.1.1`)](#أبرز-نتائج-الأداء-v211)
- [بنية المستودع](#بنية-المستودع)
- [الاختبار والتحقق](#الاختبار-والتحقق)
- [استكشاف الأخطاء والأسئلة الشائعة](#استكشاف-الأخطاء-والأسئلة-الشائعة)
- [التعايش مع Tailscale و Headscale](#التعايش-مع-tailscale-و-headscale)

---

## الميزات الأساسية والمعمارية

يُعد Mirage v2.1 بروتوكول وكيل مقاومًا للفحص العميق (DPI) ومصممًا من الصفر دون أي أغلفة لبروتوكولات تقليدية؛ إذ تتخاطب جميع الملفات التنفيذية ومحولات Go SDK ومكتبة C-ABI عبر بروتوكول **Mirage v2** مباشرةً على الشبكة.

<p align="center">
  <img src="docs/screenshots/protocol-architecture.png" alt="مخطط معمارية بروتوكول ووكيل Mirage v2.1" width="100%" />
</p>

- **أوضاع التمويه السلكي**:
  - `tls` *(الافتراضي)*: يغلّف `ClientInit` في رسالة TLS 1.3 `ClientHello` صالحة مع ربط `SNI` ضمن `AEAD AAD`، ويغلّف `ServerInit` في `ServerHello` + `ChangeCipherSpec` + `ApplicationData`، وينقل البيانات في سجلات `ApplicationData` بأسلوب RFC 8446.
  - `printable`: يضيف بادئة من 24 بايت ASCII قابلة للطباعة (`0x21..=0x7E`) مولّدة عبر CSPRNG وموثّقة كـ AAD (تستوفي استثناءات المحارف القابلة للطباعة Ex2/Ex4).
  - `none`: نص مشفّر خام بخوارزمية AEAD مع أطوال إطارات مشفّرة (إنتروبيا تقارب 7.99 بت/بايت).
- **التشفير والسرية الأمامية**:
  - **TCP وUDP-over-TCP**: سرية أمامية خلال رحلة واحدة (1-RTT) عبر `X25519` مؤقت (المفاتيح العامة مشفّرة على السلك مع فحص contributory إلزامي)، واشتقاق مفاتيح `BLAKE3` v2 مرتبط بسجل المصافحة، وتفاوض تلقائي لخوارزمية **`AES-256-GCM`** المسرّعة عتاديًا مع **`ChaCha20Poly1305`** كبديل احتياطي، وتأطير TLS بعملية AEAD واحدة، وقراءة مسبقة كسولة بحجم 64 KiB مع كتابة مجمّعة، وتدوير تلقائي للمفاتيح كل `2^20` إطار. يُرسل الإغلاق النصفي كإطار `Close` مشفّر داخل القناة لتفادي RST من الوسائط الشبكية.
  - **UDP الأصلي**: تشفير C2SP `XAES-256-GCM` بزمن 0-RTT لكل رزمة (nonce بطول 24 بايت)، ومفاتيح حقبة ساعية (بهامش `±1`)، وإعادة ربط NAT، ونافذة منزلقة لمنع إعادة الإرسال بحجم 2048 بت، وتفريغ دفعات من 32 رزمة، وتحويل تلقائي إلى `UDP-over-TCP` عند ضبط `udp_mode = "auto"`. اضبط `udp_mode = "over_tcp"` إذا كان UDP يتطلب أيضًا سرية أمامية.
- **تعدد الإرسال ومجمّع الاتصالات وتدوير المنافذ**:
  - **`FLAG_MUX` (`0x04`)**: تعدد إرسال متناوب لعدة تدفقات بنافذة استقبال 4 MiB لكل تدفق، ودمج `MuxOpen` مع أول `MuxData` (مع مؤقّت احتياطي 2 ms للبروتوكولات التي يبدأ فيها الخادم بالإرسال)، وواجهة `Warmup()` صريحة، واتصال متداخل استباقي قبل التدوير بـ 15 ثانية، وارتداد تلقائي إلى `FLAG_POOLED_TCP` أو TCP المباشر.
  - **تدوير اختياري لمنافذ TCP+UDP**: توزيع اتصالات TCP الجديدة ومقابس UDP الأصلية عشوائيًا ضمن نطاق منافذ (مثل `30000-35000`) مقترنًا بقواعد `REDIRECT` على الخادم، مع مفتاح تحكم `multi_port = true | false`.
- **تشكيل عشوائي لحركة المرور**: يختار `SessionMorphProfile` لكل جلسة مولّد أرقام شبه عشوائية خاليًا من استدعاءات النظام (`BLAKE3-XOF` في Rust و`ChaCha8` في Go) لتقسيم الإطارات الأولى بأطوال وحشو غير منتظمين مع ارتعاش اختياري وإطارات تمويه، ثم ينحدر إلى إطارات كبيرة منخفضة الحمل (`<2%`). الأنماط المدمجة: `balanced` *(الافتراضي)* و`fast` و`stealth`.
- **الحماية من الفحص النشط وDNS وSSRF**: نافذة زمنية محدودة (`±60s`)، وذاكرة `ReplayCache` من جيلين (fail-closed لا تسجّل إلا بعد نجاح AEAD)، وتمرير حرفي لفحوص TCP غير الصالحة نحو الطُعم `fallback_addr` (أو مصيدة استنزاف صامت محدودة بسيمافور)، وإسقاط صامت لرزم UDP غير الصالحة، وذاكرة `DnsCache` مؤقتة (`30s`، حد أقصى 1024 إدخالًا) مع Happy Eyeballs بأولوية IPv4 (`150 ms`)، وحارس SSRF يحظر العناوين المحلية وRFC1918 وCGNAT وlink-local وmulticast وULA وNAT64 غير العامة (`allow_private_targets = false`).

---

## التنزيلات الجاهزة (`v2.1.1`)

نزّل الحزم الجاهزة من [GitHub Releases (`v2.1.1`)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1) (أو [`releases/latest`](https://github.com/qjx12388/mirage/releases/latest)). يتضمن الإصدار ملفَي تحقق:

- `SHA256SUMS.txt` — بصمات SHA-256 لأرشيفات `.tar.gz` و`.zip` و`.aar`.
- `BINARY_SHA256SUMS.txt` — بصمات SHA-256 لـ **الملفات التنفيذية بعد الاستخراج** (مناسبة مباشرةً لخيار `--sha256` في وضع Service Mode داخل Clash Verge Rev).

| عائلة الحزمة | المنصات والمعماريات | الاستخدام |
| :--- | :--- | :--- |
| **`mirage-v2.1.1-*`** | `linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64` (`.tar.gz`), `windows-amd64` (`.zip`) | خادم VPS، عميل TUN الأصلي، وأداة CLI ‏(`keygen`, `export`, `import`) |
| **`mihomo-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | Clash Verge Rev ‏(`verge-mihomo-alpha`) ونواة Mihomo المستقلة (`Meta`) |
| **`sing-box-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN ‏(`bin/sing_box/`) ونواة `sing-box` المستقلة |
| **`xray-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN ‏(`bin/xray/`) ونواة `Xray-core` المستقلة |
| **`v2rayNG-libv2ray-mirage-v2.1.1-android.aar`** | Android ‏(API 24+) | بناء مخصص لـ v2rayNG / `AndroidLibXrayLite` |
| **`libmirage-v2.1.1-ios-xcframework.zip`** | iOS / macOS ‏(`XCFramework`) | تطبيقات Swift ‏`NEPacketTunnelProvider` والتكامل الأصلي لـ Apple |
| **`libmirage-v2.1.1-android-jni.tar.gz`** | Android ‏(`arm64-v8a`, `armeabi-v7a`, `x86_64`) | التكامل الأصلي Android JNI / C / C++ |

---

## تثبيت الخادم وإعداده

<p align="center">
  <img src="docs/screenshots/server-deploy-workflow.png" alt="سير عمل تثبيت ونشر خادم Linux VPS" width="100%" />
</p>

> **المتطلبات:** خادم Linux VPS (يُفضّل Debian/Ubuntu) بصلاحيات `sudo`/root وساعة نظام متزامنة عبر NTP وذاكرة متاحة لا تقل عن 64 MiB (استهلاك RSS الفعلي عادةً `1.6–3.4 MiB`).

### الخطوة 1: تثبيت الملف التنفيذي والتحقق من SHA-256

نزّل الأرشيف الثابت المطابق لمعمارية المعالج (`amd64` أو `arm64`) وتحقق من البصمة:

```bash
VER=v2.1.1
ARCH=amd64   # غيّرها إلى arm64 على خوادم ARM
BASE="https://github.com/qjx12388/mirage/releases/download/${VER}"

curl -fsSLO "${BASE}/mirage-${VER}-linux-${ARCH}.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "mirage-${VER}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/mirage /etc/mirage
sudo tar -xzf "mirage-${VER}-linux-${ARCH}.tar.gz" -C /opt/mirage
sudo chmod 755 /opt/mirage/mirage
/opt/mirage/mirage --version
```

<details id="البناء-من-المصدر">
<summary><b>بديل: البناء من المصدر (Rust 1.91+ / بناء musl ثابت)</b></summary>

```bash
cargo build --release
./target/release/mirage --version

# بناء Linux musl ثابت (ميزة pure-blake3 تستغني عن أدوات C/asm عند البناء المتقاطع)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --features pure-blake3
```

</details>

### الخطوة 2: توليد المفتاح وإعداد `server.toml`

ولّد مفتاحًا مشتركًا مسبقًا (PSK) بطول 256 بت بصيغة base64url وأنشئ `/etc/mirage/server.toml`:

```bash
/opt/mirage/mirage keygen
```

يمكنك البدء من [examples/server.toml](examples/server.toml) ولصق المفتاح الناتج في `psk`:

```toml
# /etc/mirage/server.toml
tcp_listen = "0.0.0.0:30443"
udp_listen = "0.0.0.0:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# وضع التمويه: "tls" (مستحسن)، "printable"، أو "none"
camouflage = "tls"
tls_sni = "www.example.com"

# طُعم اختياري للفحص النشط (يستقبل البايتات الأولى كما هي).
# علّق السطر لاستخدام مصيدة الاستنزاف الصامت المدمجة.
fallback_addr = "127.0.0.1:8443"

# تشفير البيانات: "auto" (يفضّل AES-256-GCM عند دعم العتاد)، "aes256gcm"، أو "chacha20poly1305"
cipher = "auto"
# نمط التشكيل: "balanced" (افتراضي)، "fast"، أو "stealth"
shaping_profile = "balanced"

# أبقِ القيمة false في الإنتاج لمنع SSRF نحو الشبكات المحلية/RFC1918/ULA/NAT64
allow_private_targets = false
max_clock_skew_secs = 60
max_probe_tasks = 256
max_idle_pool_sessions = 128
pool_idle_timeout_secs = 60
max_mux_sessions = 64
```

<details>
<summary><b>مرجع جميع حقول <code>ServerConfig</code> (وفق <code>src/config.rs</code>)</b></summary>

| الحقل | الافتراضي | الحدود / القيم | الوصف |
| :--- | :--- | :--- | :--- |
| `tcp_listen` | *(إلزامي)* | `SocketAddr` | عنوان استماع TCP (مثل `"0.0.0.0:30443"` أو `"[::]:30443"`) |
| `udp_listen` | `tcp_listen` | `SocketAddr` | عنوان استماع منفصل اختياري لـ UDP الأصلي |
| `psk` | *(إلزامي)* | 43 حرف base64url | مفتاح 256 بت من `mirage keygen` |
| `camouflage` | `"tls"` | `tls` / `printable` / `none` | وضع التمويه الخارجي (يجب أن يطابق العملاء) |
| `tls_sni` | `"www.example.com"` | نطاق ASCII (`<= 253 B`) | اسم SNI المرتبط بـ AAD في TLS `ClientHello` (يجب التطابق) |
| `fallback_addr` | `None` | `host:port` | وجهة الطُعم التي تستقبل فحوص TCP غير الصالحة حرفيًا |
| `cipher` | `"auto"` | `auto` / `aes256gcm` / `chacha20poly1305` | تفضيل AEAD لمستوى بيانات TCP |
| `shaping_profile` | `None` (`[shaping]` = `balanced`) | `balanced` / `fast` / `stealth` | نمط تشكيل حركة المرور الصادرة من الخادم |
| `allow_private_targets` | `false` | `bool` | **أبقِه `false` في الإنتاج** (حماية SSRF) |
| `max_clock_skew_secs` | `60` | `1..=600` | أقصى انحراف زمني مقبول في المصافحة (`±N` ثانية) |
| `max_probe_tasks` | `256` | `>= 1` | الحد الأقصى المتزامن لمهام الطُعم/المصيدة |
| `max_idle_pool_sessions` | `128` | `>= 1` | الحد الأقصى لجلسات `FLAG_POOLED_TCP` الخاملة |
| `pool_idle_timeout_secs` | `60` | `5..=600` | مهلة إغلاق الجلسات المجمّعة غير المستخدمة |
| `max_mux_sessions` | `64` | `>= 1` | الحد الأقصى لجلسات `FLAG_MUX` الواردة |
| `[shaping]` | قيم `balanced` | راجع [PROTOCOL.md](docs/PROTOCOL.md#11-shaping-presets-shaping_profile) | إعدادات تشكيل دقيقة عند حذف `shaping_profile` |

</details>

### الخطوة 3: التشغيل الدائم عبر `systemd`

أنشئ مستخدمًا غير مميّز `mirage` وشدّد صلاحيات الإعداد ثم ثبّت وحدة `systemd` محصّنة:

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

### الخطوة 4: جدار الحماية وتدوير المنافذ المتعددة الاختياري

افتح المنفذ الأساسي TCP + UDP في جدار حماية النظام ومجموعة أمان مزوّد السحابة:

```bash
sudo ufw allow 30443/tcp
sudo ufw allow 30443/udp
```

*(اختياري)* لتفعيل تدوير منافذ TCP + UDP في العميل (مثل `30000-35000`)، أعد توجيه النطاق نحو `30443` على مستوى النواة؛ **لا يلزم أي تعديل أو إعادة تشغيل لـ `server.toml`**:

```bash
# استبدل eth0 بواجهة الشبكة العامة (`ip route get 1.1.1.1`)
IFACE=eth0

# iptables
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p tcp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo ufw allow 30000:35000/tcp
sudo ufw allow 30000:35000/udp

# تثبيت القواعد بعد إعادة التشغيل (Debian/Ubuntu)
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

<details>
<summary><b>بديل: قواعد إعادة التوجيه عبر <code>nftables</code></b></summary>

```bash
sudo nft add table ip mirage_nat
sudo nft 'add chain ip mirage_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
sudo nft add rule ip mirage_nat prerouting iifname "eth0" tcp dport 30000-35000 redirect to :30443
sudo nft add rule ip mirage_nat prerouting iifname "eth0" udp dport 30000-35000 redirect to :30443
```

</details>

### الخطوة 5: ضبط نواة Linux وخوارزمية TCP BBR

إعدادات `sysctl` الموصى بها لوصلات WAN ذات BDP المرتفع والتدفقات المتعددة:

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

### الخطوة 6: الطُعم المضاد للفحص النشط وفحص السلامة

- **الطُعم (`fallback_addr`)**: عند توجيهه إلى خادم HTTPS محلي (مثل Nginx/Caddy على `127.0.0.1:8443` بشهادة تطابق `tls_sni`)، تُحوَّل مصافحات TCP غير الصالحة حرفيًا لإتمام مصافحة TLS حقيقية. عند تركه فارغًا تدخل مصيدة استنزاف صامت محدودة بسيمافور. أما رزم UDP غير الصالحة فتُسقط بصمت دائمًا (`0` بايت).
- **مزامنة NTP**: تتحقق المصافحة من `±max_clock_skew_secs` (`60s`). تحقق عبر `timedatectl status`.
- **السجلات والذاكرة**: راجع `sudo journalctl -u mirage -n 50 --no-pager` وتحقق من `NRestarts=0` و`MemoryCurrent` باستخدام `systemctl show mirage -p ActiveState,NRestarts,MemoryCurrent`.

---

## إعداد العميل وسير عمل CLI

<p align="center">
  <img src="docs/screenshots/client-config-workflow.png" alt="إعداد عميل Rust الأصلي وتشغيل TUN وتصدير التكوينات" width="100%" />
</p>

### عميل TUN الأصلي المكتوب بـ Rust

ابدأ من [examples/client.toml](examples/client.toml) (أو `mirage import`)، واستبدل `203.0.113.10` و`<BASE64URL_32BYTE_PSK>` ببيانات خادمك:

```toml
# client.toml
server_tcp = "203.0.113.10:30443"
server_udp = "203.0.113.10:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# تدوير اختياري لمنافذ TCP + UDP (يتطلب REDIRECT -> 30443 على الخادم)
# multi_port = true
# ports = "30000-35000"
# hop_interval_secs = 30

# يجب أن يطابق إعدادات الخادم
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
auto_route = false           # الافتراضي false؛ مرّر --auto-route مع sudo
# dns_override = "1.1.1.1:53"
bypass_cidrs = []
tcp_window_bytes = 1048576   # 1 MiB (~45+ Mbps/تدفق عند 180 ms RTT)
offload = false              # خيار Linux IFF_VNET_HDR GSO/GRO (دون أثر على macOS)

[pool]
min_idle = 2                 # مجمّع احتياطي 0-RTT FLAG_POOLED_TCP (0 للتعطيل)
idle_ttl_secs = 35

[mux]
max_conns = 4                # اتصالات FLAG_MUX الدوّارة (0 للتعطيل، أقصى 8)
max_streams = 32             # أقصى تدفقات متزامنة لكل اتصال mux
max_lifetime_secs = 600      # افتراضي v2.1.1 (تداخل استباقي 15 ثانية)
idle_timeout_secs = 180      # افتراضي v2.1.1
```

شغّل العميل مع `--auto-route` (يستعيد RAII جدول التوجيه تلقائيًا عند الخروج أو `Ctrl-C`):

```bash
sudo ./mirage client -c client.toml --auto-route
```

تتوفر أيضًا سكربتات التوجيه اليدوي في [scripts/route-macos.sh](scripts/route-macos.sh) و[scripts/route-linux.sh](scripts/route-linux.sh).

### رابط المشاركة `mirage://` والتصدير والاستيراد

يمكن تصدير ملف `client.toml` واحد إلى جميع الصيغ المدعومة مباشرةً:

```bash
mirage export -c client.toml --format uri
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# استيراد رابط مشاركة إلى client.toml (بصلاحيات 0600 على Unix)
mirage import "mirage://<BASE64URL_32BYTE_PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#Mirage-v2" -o client.toml
```

<p align="center">
  <img src="docs/screenshots/cli-export-import.png" alt="مخرجات CLI Mirage v2.1.1 للمساعدة وتوليد المفاتيح والتصدير الأصلي" width="100%" />
</p>

| معامل URI | مثال | الوصف |
| :--- | :--- | :--- |
| `<psk>` | 43 حرف base64url | مفتاح 256 بت (يقبل صيغة Base64 القياسية ويحوّلها تلقائيًا) |
| `camo` | `tls` / `printable` / `none` | وضع التمويه السلكي الخارجي |
| `sni` | `www.example.com` | قيمة TLS SNI |
| `udp` | `auto` / `native` / `over_tcp` | وضع نقل UDP والتحويل الاحتياطي |
| `udp_port` | `30443` | منفذ UDP منفصل اختياري (يُحذف إذا طابق TCP) |
| `multi_port` | `1` / `0` / `true` / `false` | تفعيل/تعطيل تدوير منافذ TCP+UDP |
| `ports` | `30000-35000` | منافذ أو نطاقات مفصولة بفواصل (إلزامي مع `multi_port=1`) |
| `hop_interval` | `30` | الفاصل الزمني لتنقل UDP بالثواني (`5..=3600`، افتراضي `30`) |
| `#<tag>` | `#Mirage-v2` | اسم اختياري للعقدة |

### أنماط التشكيل ومجمّع الاتصالات وتعدد الإرسال

| النمط | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_pad_max` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`** *(الافتراضي)* | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `96` |
| **`fast`** | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `32` |
| **`stealth`** | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `128` |

تطابق الحقول عبر النوى (راجع [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)):

| المعامل | Rust TOML | Mihomo YAML | `sing-box` JSON | `Xray-core` JSON | الحدود والافتراضي |
| :--- | :--- | :--- | :--- | :--- | :--- |
| نمط التشكيل | `shaping_profile` | `shaping` | `shaping` | `shaping` | `balanced`، `fast`، `stealth` |
| أدنى اتصالات خامـلة | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` | `0..=8` (افتراضي `0`) |
| عمر المجمّع (ث) | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` | `5..=300` (افتراضي `35`) |
| اتصالات mux | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` | `0..=8` (`0` = معطّل) |
| أقصى تدفقات/اتصال | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` | `1..=128` (افتراضي `32`) |
| أقصى عمر لـ mux (ث) | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` | `30..=3600` (افتراضي `600`) |
| مهلة خمول mux (ث) | `[mux] idle_timeout_secs` | *(افتراضي SDK)* | *(افتراضي SDK)* | *(افتراضي SDK)* | `15..=600` (افتراضي `180`) |

> **ملاحظة مهمة:** اترك أغلفة تعدد الإرسال المدمجة في النوى (`smux` في Mihomo و`multiplex` في `sing-box` و`mux` في Xray) **معطّلة** في مخرجات Mirage، إذ يقود `mux-conns` / `mux_conns` / `muxConns` آلية `FLAG_MUX` الأصلية مباشرةً.

---

## التكامل مع تطبيقات العميل

### مصفوفة التوافق

| العميل | النواة / الربط | مسار التكامل | الدليل |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo` (`Meta`) | استبدال `verge-mihomo-alpha` + YAML (دون إعادة بناء التطبيق) | [mihomo.md](docs/integrations/mihomo.md) |
| **v2rayN** | `sing-box` **أو** `Xray-core` | استبدال ملف النواة + JSON مخصص (دون تعديل C#) | [singbox.md](docs/integrations/singbox.md) · [xray.md](docs/integrations/xray.md) |
| **v2rayNG** (Android) | `AndroidLibXrayLite` (`libv2ray.aar`) | ملف `.aar` جاهز + **JSON كامل `CUSTOM`** | [xray.md](docs/integrations/xray.md) |
| **Hiddify** | `hiddify-core` (`hiddify-sing-box`) | نقل الرقعة إلى الوحدة الفرعية `hiddify-sing-box` | [singbox.md](docs/integrations/singbox.md) |
| **FlClash** | Rust **Concord** (HEAD) | HEAD لم يعد يستخدم Go `mihomo`؛ يتطلب دمج Mirage بـ Rust داخل `concord/` | [mihomo.md](docs/integrations/mihomo.md) |
| **iOS / Android / C / C++** | `libmirage` + [include/mirage.h](include/mirage.h) | حزم `XCFramework` وAndroid JNI `.so` جاهزة | [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) |

### Clash Verge Rev (نواة Mihomo)

<p align="center">
  <img src="docs/screenshots/clash-verge-workflow.png" alt="سير عمل تكامل Clash Verge Rev مع Mihomo Alpha ووضع Service Mode" width="100%" />
</p>

1. **ضع ملف Mihomo المعدّل** في مسار `verge-mihomo-alpha` المناسب لنظامك (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, `windows-amd64`, `windows-arm64`):
   - **macOS:** `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`
     *(نفّذ `xattr -dr com.apple.quarantine <المسار> && chmod +x <المسار>` لإزالة سمة العزل.)*
   - **Linux:** `~/.local/share/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha` (`chmod +x`)
   - **Windows:** `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-cores\verge-mihomo-alpha.exe`
2. **اختر النواة من الإعدادات**: افتح **Settings → Clash Core** واختر **Mihomo Alpha**، و**لا تضغط زر تحديث النواة** حتى لا تُستبدل نسخة Mirage بالنواة الرسمية.
3. **سجّل النواة في Service Mode / TUN ‏(Clash Verge Rev 2.6+)**: طابق بصمة الملف مع `BINARY_SHA256SUMS.txt` ثم نفّذ التسجيل، وإلا فستستمر الخدمة بتشغيل النواة القديمة مع الخطأ `proxy 0: unsupport proxy type: mirage`:
   ```bash
   # macOS
   CORE="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha"
   SHA="$(shasum -a 256 "$CORE" | awk '{print $1}')"
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" --install-core "$CORE" --sha256 "$SHA"
   ```
   *(على Windows استخدم `clash-verge-service-install.exe --install-core "<path>\verge-mihomo-alpha.exe" --sha256 "<sha256>"` بصلاحية مسؤول. راجع [docs/integrations/mihomo.md](docs/integrations/mihomo.md).)*
4. **أضف أو وسّع ملف YAML** (يمكن توليد قسم `proxies:` عبر `mirage export -c client.toml --format mihomo`):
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
       # تدوير منافذ اختياري:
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
   > **ترتيب الحفظ عند دمج قواعد مع اشتراك قائم:** **Edit Groups → Edit Rules → Extend Config** *(انقر بزر الفأرة الأيمن على البطاقة → **Extend Config**؛ واترك `tun.enable` خارج YAML للحفاظ على مفتاح TUN في الواجهة)*. على macOS مع Clash Verge Rev 2.6+، يستخدم التحقق (`-t`) النسخة `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` بينما يشغّل Service Mode النسخة المسجلة عبر `clash-verge-service-install --install-core`، لذا حدّث **كلتا النسختين** إلى `v2.2.2+` (وإذا ظهر `Operation not permitted` استخدم صلاحية إدارة التطبيقات أو Finder → **عرض محتويات الحزمة**). تحقق محليًا عبر `verge-mihomo-alpha -t -f config.yaml`.

### v2rayN ‏(`sing-box` و`Xray-core`) وv2rayNG وحزم الهواتف

<p align="center">
  <img src="docs/screenshots/multi-app-integrations.png" alt="سير عمل التكامل مع v2rayN وv2rayNG وlibmirage وHiddify وFlClash" width="100%" />
</p>

#### v2rayN ‏(`sing-box` و`Xray-core`)

لا يلزم تعديل أي كود C#؛ استبدل الملف التنفيذي داخل `bin/` واستورد JSON مخصصًا:

- **مسار `sing-box`**: استبدل `<v2rayN>/bin/sing_box/sing-box` (`.exe` على Windows) بـ `sing-box-mirage-v2.1.1-*`، وشغّل `mirage export -c client.toml --format sing-box > mirage-sb.json` ثم `sing-box check -c mirage-sb.json` واستورده كـ **Custom Outbound** أو **Full Custom JSON** (`Core: sing_box`) دون `multiplex`. راجع [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **مسار `Xray-core`**: استبدل `<v2rayN>/bin/xray/xray` (`.exe` على Windows) بـ `xray-mirage-v2.1.1-*`، واستورد ملف JSON الكامل (`inbounds` + `outbounds` من `mirage export --format xray` + `routing`) عبر **Servers → Add custom configuration server** (`Core: Xray`) بعد التحقق بـ `xray run -test -c mirage-xray-full.json` مع إبقاء `"mux"` معطّلًا. راجع [docs/integrations/xray.md](docs/integrations/xray.md).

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

#### v2rayNG ‏(Android)

1. انسخ الملف الجاهز `v2rayNG-libv2ray-mirage-v2.1.1-android.aar` باسم `libv2ray.aar` إلى مجلد مكتبات Android داخل v2rayNG (راجع [docs/integrations/xray.md](docs/integrations/xray.md) لإعادة البناء عبر `gomobile`).
2. استورد ملف JSON الكامل أعلاه عبر **`CUSTOM`**. **تجنّب `CUSTOM_OUTBOUND`** لأن `OutSettingsBean` يحذف حقول Mirage (`psk` و`udpPort` و`camouflage` و`sni` و`muxConns`).
3. يطبّق `CoreVpnService` استثناء `addDisallowedApplication(selfPackageName)` تلقائيًا لتفادي حلقات VPN على Android.

#### Hiddify وFlClash وحزمة الهاتف الأصلية (`libmirage`)

- **Hiddify (`hiddify-core`)**: انقل مخرج Mirage من `sing-box` إلى الوحدة الفرعية `./hiddify-sing-box` ليعمل استيراد JSON فورًا. **تنبيه أمني:** الملف `v2/config/sanitize.go` لا يحجب `psk` حاليًا في ملفات التشخيص؛ أضف `"psk"` إلى `sensitiveConfigKey`. راجع [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **FlClash**: يدمج HEAD الحالي نواة Rust المسماة **Concord** (وليس Go `mihomo`)، لذا تنطبق `integrations/mihomo/` على التفريعات القديمة فقط، بينما يتطلب HEAD دمج Mirage بلغة Rust داخل `concord/`. راجع [docs/integrations/mihomo.md](docs/integrations/mihomo.md).
- **iOS / macOS / Android الأصلي (`libmirage`)**: اربط `libmirage-v2.1.1-ios-xcframework.zip` (`NEPacketTunnelProvider`) أو `libmirage-v2.1.1-android-jni.tar.gz` مع [include/mirage.h](include/mirage.h) (`mirage_client_new_from_uri` و`mirage_tcp_connect`/`read`/`write`/`close_write` و`mirage_udp_open`/`send`/`recv`).
- **التطبيقات مغلقة المصدر (مثل Shadowrocket)**: لا تستطيع نسخة App Store غير المعدّلة فك بروتوكول جديد محليًا؛ يتطلب الدعم تبنّي [docs/PROTOCOL.md](docs/PROTOCOL.md) أو ربط `libmirage`.

---

## أبرز نتائج الأداء (`v2.1.1`)

قياسات محلية في الذاكرة (Apple M2 Max، `darwin/arm64`، إصدار release) وقياسات خادم إنتاجي (VPS فئة `e2-micro` بذاكرة 1 GB):

| المعيار / المؤشر | النتيجة | ملاحظات |
| :--- | ---: | :--- |
| Rust 64 MiB ثنائي الاتجاه TLS (`AES-256-GCM`) | **`1,383.9–1,417.0 MiB/s`** | AES عتادي + تأطير AEAD واحد + قراءة/كتابة 64 KiB (**~5.1×** مقارنة بـ v1 `274.3 MiB/s`) |
| Rust 64 MiB ثنائي الاتجاه TLS (`ChaCha20Poly1305`) | **`340.8 MiB/s`** | بديل للأجهزة دون AES عتادي (`+24.2%` مقابل v1) |
| Go `BenchmarkMuxThroughput` (`FLAG_MUX`) | **`1,074.86 MB/s`** | حلقة `writeLoop` مخصصة + تجميع 64 KiB + طابور FIFO مجمّع |
| Go `BenchmarkUDPDatagram` (`XAES-256-GCM`) | **`1,118 ns/op`** | 14 allocs/op ومولّد `ChaCha8` ومفاتيح حقبة مخزّنة مؤقتًا |
| ذاكرة RSS على خادم Linux (`mirage.service`) | **`1.6–3.4 MiB`** | أقل بكثير من الحد `MemoryMax=128M` |

التقرير الكامل للمقارنة v1 → v2: **[English](docs/PERFORMANCE_REPORT.md)** · **[简体中文](docs/PERFORMANCE_REPORT.zh-CN.md)**. *(يبقى الأداء الفعلي عبر الإنترنت محكومًا بعرض النطاق وزمن RTT وتشكيل الإطارات الأولى عند `jitter_max_ms > 0`.)*

---

## بنية المستودع

| المسار | الوصف |
| :--- | :--- |
| `src/` | نواة Rust: التشفير، التمويه/التشكيل، التأطير، منع إعادة الإرسال، ذاكرة DNS/Happy Eyeballs، الخادم، عميل TUN، CLI، URI/التصدير، وواجهة C-ABI FFI |
| `include/mirage.h` | ترويسة C-ABI لمكتبة `libmirage` |
| `sdk/go/mirage` | حزمة Go SDK خالصة (`DialContext`، `Warmup()`، `FLAG_MUX`، المجمّع، `Close()`) |
| `sdk/go/adapters/` | محولات أصلية لـ `Mihomo` و`sing-box` و`Xray-core` |
| `integrations/` | رقع وسكربتات دمج مبسطة لـ [mihomo](integrations/mihomo/) و[sing-box](integrations/singbox/) و[Xray-core](integrations/xray/) |
| `examples/` | قوالب [server.toml](examples/server.toml) و[client.toml](examples/client.toml) |
| `scripts/` | مساعدات التوجيه اليدوي ([route-linux.sh](scripts/route-linux.sh) و[route-macos.sh](scripts/route-macos.sh)) |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md)، [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)، [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) ([zh-CN](docs/PERFORMANCE_REPORT.zh-CN.md))، [integrations/](docs/integrations/mihomo.md) ([sing-box](docs/integrations/singbox.md)، [xray](docs/integrations/xray.md))، و`screenshots/` |
| `tests/` | اختبارات مقاومة الكشف وC-ABI FFI والتكامل وTUN الافتراضي واختبارات E2E الاختيارية |

---

## الاختبار والتحقق

```bash
# فحص واختبارات Rust (68 اختبارًا محليًا ناجحًا؛ 4 متجاهَلة: القياس + E2E)
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# حزمة Go SDK والمحولات (36 اختبارًا رئيسيًا ناجحًا مع -race أمام خادم Rust حقيقي)
cd sdk/go && go test -v -race ./... && go vet ./...

# اختبار E2E اختياري ضد خادم بعيد (متجاهَل افتراضيًا)
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="نتائج cargo clippy وcargo test على الإصدار v2.1.1" width="100%" /><br />
      <sub><b>مجموعة اختبارات Rust</b> — Clippy نظيف + 68 اختبارًا محليًا ناجحًا (وحدة، مقاومة كشف، FFI، تكامل، وTUN افتراضي)</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="اختبارات التوافق في Go SDK مع -race ومخرجات libmirage.dylib على v2.1.1" width="100%" /><br />
      <sub><b>توافق Go وC-ABI</b> — 36 اختبارًا ناجحًا مع <code>-race</code> ومكتبة <code>@rpath/libmirage.dylib</code> المحمولة</sub>
    </td>
  </tr>
</table>

---

## استكشاف الأخطاء والأسئلة الشائعة

| العَرَض | السبب | الحل |
| :--- | :--- | :--- |
| Clash Verge Rev: `proxy 0: unsupport proxy type: mirage` | وضع Service Mode يشغّل نسخة قديمة أو استبدل **Core Update** ملف `verge-mihomo-alpha` | استبدل الملف، وتحقق من `BINARY_SHA256SUMS.txt`، وأعد تشغيل `clash-verge-service-install --install-core ... --sha256 ...`. تجنّب تحديث النواة. |
| نظام macOS يحظر `mirage` أو `mihomo` | سمة العزل Gatekeeper على الأرشيف | نفّذ `xattr -dr com.apple.quarantine <المسار> && chmod +x <المسار>`. |
| فشل المصافحة أو التحويل الدائم للطُعم | انحراف الساعة `> 60s` أو عدم تطابق `psk` أو `camouflage` أو `tls_sni` | زامن الوقت عبر NTP (`timedatectl status`) وطابق القيم الثلاث بدقة بين الطرفين. |
| انتهاء مهلة تدوير المنافذ (`30000-35000`) | غياب قاعدة `REDIRECT` أو إغلاق النطاق في جدار الحماية | راقب عدادات `sudo iptables -t nat -L PREROUTING -n -v` وافتح `30000:35000` TCP+UDP في `ufw` ومزود السحابة. |
| فشل UDP في بعض الشبكات المقيدة | الشبكة تحجب أو تحدّ UDP الصادر | استخدم `udp_mode = "auto"` (تحويل تلقائي إلى `UDP-over-TCP`) أو ثبّت `udp_mode = "over_tcp"`. |
| فقدان حقول Mirage في v2rayNG | استخدام `CUSTOM_OUTBOUND` بدلًا من `CUSTOM` | استورد ملف JSON الكامل (`inbounds` + `outbounds` + `routing`) عبر **`CUSTOM`**. |

---

## التعايش مع Tailscale و Headscale

يوفر Mirage دعمًا مدمجًا لـ **Tailscale و Headscale** بأسلوب Shadowrocket يعمل بالتوازي مع وكيل Mirage دون تعارضات VPN/TUN، عبر نسخة Rust الأصلية (`mirage-tailnet` + `mirage tailscale login|status|peers`) و Mihomo و sing-box (`with_tailscale`) و Xray/v2rayNG ومكتبة C-ABI للهواتف (`libmirage_tailnet` + `include/mirage_tailscale.h`). يكون الوصول الوارد مرفوضًا افتراضيًا، ويبقى خيار `allow_private_targets = false` مانعًا لعناوين الاسترجاع والبيانات الوصفية وشبكات RFC1918 غير المقبولة. راجع [docs/tailscale.md](docs/tailscale.md).

### Clash Verge Rev (نواة Mihomo) — خطوات الإعداد

**متطلب مسبق (نواة `v2.2.2+`):** حمّل `mihomo-mirage-v2.2.2-*` المناسب لجهازك (`darwin-arm64` أو `darwin-amd64` أو Linux أو Windows)، وضعه في مسار `verge-mihomo-alpha`، ثم سجّل بصمة SHA-256 من `BINARY_SHA256SUMS.txt` عبر `clash-verge-service-install --install-core ... --sha256 ...`. على **macOS** انسخ الملف نفسه أيضًا إلى `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` (عند ظهور `Operation not permitted` امنح الطرفية صلاحية إدارة التطبيقات أو استبدله عبر Finder → **عرض محتويات الحزمة → `Contents/MacOS/`**)، لأن Clash Verge Rev 2.6 يتحقق من الملفات بنسخة التطبيق ويشغّل Service Mode بالنسخة المسجّلة.

في صفحة **Profiles**، انقر **بزر الفأرة الأيمن** على بطاقة الملف النشط و**احفظ التعديلات الأربعة بهذا الترتيب الدقيق** (إذ يتحقق Clash Verge مباشرةً عند كل حفظ):

1. **الحفظ 1 — Edit Proxies** *(اترك `dialer-proxy` غير محدّد حتى يمر اتصال Tailscale الأساسي عبر `DIRECT`)*:
   ```yaml
   prepend: []
   append:
     - name: tailscale-node
       type: tailscale
       hostname: mac-clash-verge
       # أنشئ مفتاحًا بخيار Reusable من https://login.tailscale.com/admin/settings/keys
       # (أو احذف سطر auth-key لتسجيل الدخول عبر المتصفح من Logs)
       auth-key: "tskey-auth-REPLACE_ME"
       # control-url: "https://headscale.example.com"  # اختياري: خادم Headscale خاص
       accept-routes: true
       udp: true
   delete: []
   ```
2. **الحفظ 2 — Extend Config** *(انقر بزر الفأرة الأيمن على البطاقة → **Extend Config**؛ وتجنّب **Global Extend Config → Merge** إذا كنت تبدّل إلى ملفات لا تحتوي على `tailscale-node`)*:
   - احذف `- 100.64.0.0/10` من `tun.route-exclude-address` ليمرّر TUN حركة Tailscale إلى `tailscale-node`.
   - ضمن `dns.nameserver-policy` وجّه `+.ts.net` إلى `tailscale://tailscale-node`، وثبّت `+.tailscale.com` و`+.tailscale.io` على خوادم DNS مباشرة (حتى لا تمر استعلامات التحكم وDERP عبر `PROXY`).
   - أضف `proxy-providers:` في المستوى الأعلى:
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
     *(ادمجها ضمن أقسام `dns:` و`tun:` و`proxy-providers:` الحالية دون تكرار المفاتيح، واترك `tun.enable` غير محدّد.)*
3. **الحفظ 3 — Edit Groups** *(استخدم عرض YAML الخام إذا كان المحرر المرئي يزيل `use:`)*:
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
   *(لا تضف `proxies: [tailscale-node]` داخل `Tailscale Peers`، وإلا فستنتهي مهلة فحص التأخير للمجموعة على الروابط العامة ما لم يُضبط `exit-node`.)*
4. **الحفظ 4 — Edit Rules**:
   ```yaml
   prepend:
     # قاعدة MagicDNS قبل أي قاعدة وكيل لـ DST-PORT,53
     - IP-CIDR,100.100.100.100/32,tailscale-node,no-resolve
     # إبقاء لوحة التحكم وDERP وSTUN وWireGuard الخاصة بـ Tailscale عبر DIRECT دومًا
     - DOMAIN-SUFFIX,tailscale.io,DIRECT
     - DOMAIN-SUFFIX,tailscale.com,DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,41641)),DIRECT
     # توجيه أجهزة tailnet ونطاقات MagicDNS إلى tailscale-node المدمج
     - DOMAIN-SUFFIX,ts.net,tailscale-node
     - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve
     - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve
     # ... قواعدك الحالية و MATCH,PROXY ...
   append: []
   delete: []
   ```

**التحقق:**
- **Logs**: تحقق من ظهور `[Tailscale](tailscale-node) connected (100.x.y.z): N/M peers online` (أو افتح رابط `https://login.tailscale.com/a/...` إن حذفت `auth-key`).
- **Proxies → Tailscale Peers**: يعرض `🟢 <self> (<ip>) [self]` وبطاقات `🟢`/`🔴` بأسماء MagicDNS؛ فحص `[self]` يؤكد حالة العقدة، وفحص الأجهزة المتصلة `🟢` يقيس زمن disco/TSMP RTT.
- **REST API**: استعلم عن `GET /tailscale/peers` عبر External Controller أو مقبس Unix لخدمة Service Mode (مثل: `curl -s --unix-socket <socket> -H "Authorization: Bearer <secret>" http://localhost/tailscale/peers`).

### واجهة Mirage CLI الأصلية + `mirage-tailnet`

أزل التعليق عن `[tailscale]` في `client.toml` (راجع [examples/client.toml](examples/client.toml)):

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# احذف auth_key لاستخدام تسجيل الدخول عبر المتصفح بأمر `mirage tailscale login`
# auth_key = "tskey-auth-REPLACE_ME"
# control_url = "https://headscale.example.com"  # اختياري: Headscale
accept_routes = true
magic_dns = true
```

```bash
mirage tailscale login  -c client.toml            # عرض رابط AuthURL حتى الوصول لحالة Running
mirage tailscale status -c client.toml            # الحالة وعناوين IP ولاحقة MagicDNS والشبكات الفرعية
mirage tailscale peers  -c client.toml            # حالة الأجهزة المتصلة/غير المتصلة و[exit:available]
mirage export -c client.toml --format mihomo      # يدعم أيضًا sing-box و xray
```

### استكشاف أخطاء Tailscale

| العَرَض | السبب | الحل |
| :--- | :--- | :--- |
| `parse proxy provider tailscale-peers error: unsupport vehicle type: tailscale` | نسخة التطبيق `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` أو نسخة Service Mode أقدم من `v2.2.2` | حدّث **كلتا النسختين** إلى `mihomo-mirage-v2.2.2-*` وأعد تشغيل `clash-verge-service-install --install-core ... --sha256 ...`. |
| `proxy group[0]: Tailscale Peers: 'use' or 'proxies' missing` | حُفظ **Edit Groups** قبل **Extend Config** (`proxy-providers.tailscale-peers`) أو أُزيل/اختلّ تنسيق `use:` في المحرر المرئي | احفظ بالترتيب `1. Edit Proxies → 2. Extend Config → 3. Edit Groups → 4. Edit Rules` باستخدام عرض YAML الخام. |
| `🔑 Login Required` / `TryLogin: invalid key: API key ... not valid` | المفتاح مُلغى أو منسوخ بشكل ناقص أو أُحادي الاستخدام واستُهلك أو يحتوي وسومًا غير مطابقة | أنشئ مفتاحًا جديدًا بخيار **Reusable** (أو احذف `auth-key` لتسجيل الدخول بالمتصفح). ملاحظة: تفشل اختبارات التأخير للأجهزة غير المتصلة `🔴` حتى تتصل. |

</div>
