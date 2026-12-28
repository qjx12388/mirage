<div align="center">

# Mirage

**Protocolo proxy TCP/UDP anti-DPI de alta aleatoriedad**  
Rust Edition 2024 (MSRV 1.91) · SDK puro en Go (`Mihomo`, `sing-box`, `Xray-core`) · Biblioteca C-ABI (`libmirage`)

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | **Español** | [العربية](README.ar.md)

[![Release](https://img.shields.io/badge/release-v2.1.1-38bdf8?style=flat-square)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1)
[![Protocol](https://img.shields.io/badge/wire-Mirage%20v2.1-818cf8?style=flat-square)](docs/PROTOCOL.md)
[![Rust](https://img.shields.io/badge/rust-1.91%2B%20%28Edition%202024%29-f97316?style=flat-square)](#compilar-desde-el-código-fuente)
[![Go SDK](https://img.shields.io/badge/go%20sdk-1.24%2B-06b6d4?style=flat-square)](sdk/go)
[![Tests](https://img.shields.io/badge/tests-68%20Rust%20%2B%2036%20Go%20--race-4ade80?style=flat-square)](#pruebas-y-verificación)

[Descargas precompiladas](#descargas-precompiladas-v211) · [Despliegue del servidor](#instalación-y-configuración-del-servidor) · [Configuración del cliente](#configuración-del-cliente-y-flujo-cli) · [Integraciones](#integración-con-aplicaciones-cliente) · [Rendimiento](#rendimiento-destacado-v211) · [Resolución de problemas](#resolución-de-problemas-y-preguntas-frecuentes)

</div>

---

## Tabla de contenidos

- [Características clave y arquitectura](#características-clave-y-arquitectura)
- [Descargas precompiladas (`v2.1.1`)](#descargas-precompiladas-v211)
- [Instalación y configuración del servidor](#instalación-y-configuración-del-servidor)
  - [Paso 1: Instalar el binario y verificar suma SHA-256](#paso-1-instalar-el-binario-y-verificar-suma-sha-256)
  - [Paso 2: Generar la clave y configurar `server.toml`](#paso-2-generar-la-clave-y-configurar-servertoml)
  - [Paso 3: Desplegar con `systemd`](#paso-3-desplegar-con-systemd)
  - [Paso 4: Cortafuegos y rotación opcional de múltiples puertos](#paso-4-cortafuegos-y-rotación-opcional-de-múltiples-puertos)
  - [Paso 5: Ajuste del kernel Linux y TCP BBR](#paso-5-ajuste-del-kernel-linux-y-tcp-bbr)
  - [Paso 6: Señuelo contra sondeo activo y verificación](#paso-6-señuelo-contra-sondeo-activo-y-verificación)
- [Configuración del cliente y flujo CLI](#configuración-del-cliente-y-flujo-cli)
  - [Cliente TUN nativo en Rust](#cliente-tun-nativo-en-rust)
  - [URI `mirage://` y exportación/importación](#uri-mirage-y-exportaciónimportación)
  - [Perfiles de shaping, pool y multiplexación](#perfiles-de-shaping-pool-y-multiplexación)
- [Integración con aplicaciones cliente](#integración-con-aplicaciones-cliente)
  - [Matriz de compatibilidad](#matriz-de-compatibilidad)
  - [Clash Verge Rev (núcleo Mihomo)](#clash-verge-rev-núcleo-mihomo)
  - [v2rayN (`sing-box` y `Xray-core`)](#v2rayn-sing-box-y-xray-core)
  - [v2rayNG (Android)](#v2rayng-android)
  - [Hiddify, FlClash y SDK móvil nativo (`libmirage`)](#hiddify-flclash-y-sdk-móvil-nativo-libmirage)
- [Rendimiento destacado (`v2.1.1`)](#rendimiento-destacado-v211)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Pruebas y verificación](#pruebas-y-verificación)
- [Resolución de problemas y preguntas frecuentes](#resolución-de-problemas-y-preguntas-frecuentes)
- [Coexistencia con Tailscale y Headscale](#coexistencia-con-tailscale-y-headscale)

---

## Características clave y arquitectura

Mirage v2.1 es un protocolo proxy anti-DPI diseñado desde cero, sin envoltorios heredados: cada binario, adaptador del SDK en Go y biblioteca C-ABI habla directamente el protocolo **Mirage v2**.

<p align="center">
  <img src="docs/screenshots/protocol-architecture.png" alt="Diagrama de arquitectura del protocolo y proxy Mirage v2.1" width="100%" />
</p>

- **Modos de camuflaje de red**:
  - `tls` *(predeterminado)*: Envuelve `ClientInit` en un `ClientHello` válido de TLS 1.3 con el SNI vinculado al AAD de AEAD, `ServerInit` en `ServerHello` + `ChangeCipherSpec` + `ApplicationData` y los datos en registros `ApplicationData` estilo RFC 8446.
  - `printable`: Antepone 24 bytes ASCII imprimibles (`0x21..=0x7E`) de CSPRNG autenticados como AAD (cumple las exenciones imprimibles Ex2/Ex4).
  - `none`: Texto cifrado AEAD puro con longitudes cifradas (~7,99 bits/byte de entropía).
- **Criptografía y secreto hacia adelante**:
  - **TCP y UDP-over-TCP**: Secreto hacia adelante en 1 RTT mediante `X25519` efímero (claves públicas cifradas en la red, comprobación contributory obligatoria), derivación `BLAKE3` v2 ligada al transcript, negociación automática de **`AES-256-GCM`** por hardware con respaldo **`ChaCha20Poly1305`**, tramado TLS de un solo AEAD, lectura anticipada perezosa de 64 KiB + escritura por lotes y rotación automática de claves cada `2^20` tramas. El cierre medio envía una trama cifrada `Close` en banda para evitar RST de middleboxes.
  - **UDP nativo**: C2SP `XAES-256-GCM` en 0 RTT por datagrama (nonce de 24 bytes), claves horarias por época (ventana `±1`), revinculación NAT, ventana deslizante anti-repetición de 2048 bits, vaciado en ráfagas de 32 paquetes y conmutación automática a `UDP-over-TCP` con `udp_mode = "auto"`. Use `udp_mode = "over_tcp"` si también requiere secreto hacia adelante en UDP.
- **Multiplexación, pool y rotación de puertos**:
  - **`FLAG_MUX` (`0x04`)**: Multiplexación rotativa multiflujo con ventana de recepción de 4 MiB por flujo, coalescencia de `MuxOpen` + primer `MuxData` (respaldo con temporizador de 2 ms para protocolos donde habla primero el servidor), `Warmup()` explícito, marcación solapada proactiva 15 s antes de rotar y respaldo automático a `FLAG_POOLED_TCP` / TCP directo.
  - **Rotación opcional de puertos TCP+UDP**: Distribuye nuevas conexiones TCP y sockets UDP nativos aleatoriamente en un rango (p. ej., `30000-35000`) combinado con reglas `REDIRECT` en el servidor, activable mediante `multi_port = true | false`.
- **Moldeado estocástico del tráfico**: `SessionMorphProfile` por sesión mediante PRNG sin llamadas al sistema (`BLAKE3-XOF` en Rust, `ChaCha8` en Go) divide las primeras tramas de forma irregular con relleno aleatorio, jitter opcional y chaff de cobertura, convergiendo luego a tramas grandes (`<2%` de sobrecarga). Perfiles integrados: `balanced` *(predeterminado)*, `fast` y `stealth`.
- **Defensas contra sondeo activo, DNS y SSRF**: Ventana temporal acotada (`±60s`), `ReplayCache` de dos generaciones fail-closed (se registra solo tras validar AEAD), empalme literal al señuelo `fallback_addr` para sondeos TCP inválidos (o tarpit de drenaje silencioso limitado por semáforo), descarte silencioso para UDP inválido, `DnsCache` acotada (`30s`, máx. 1024 entradas) + Happy Eyeballs con prioridad IPv4 (`150 ms`) y guardia SSRF que bloquea loopback, RFC1918, CGNAT, link-local, multicast, ULA y NAT64 no público (`allow_private_targets = false`).

---

## Descargas precompiladas (`v2.1.1`)

Descargue los paquetes desde [GitHub Releases (`v2.1.1`)](https://github.com/qjx12388/mirage/releases/tag/v2.1.1) (o [`releases/latest`](https://github.com/qjx12388/mirage/releases/latest)). Se incluyen dos manifiestos:

- `SHA256SUMS.txt` — Sumas SHA-256 de los archivos `.tar.gz` / `.zip` / `.aar`.
- `BINARY_SHA256SUMS.txt` — Sumas SHA-256 de los **ejecutables extraídos** (utilizable directamente con `--sha256` en Service Mode de Clash Verge Rev).

| Familia de paquetes | Plataformas y arquitecturas | Uso |
| :--- | :--- | :--- |
| **`mirage-v2.1.1-*`** | `linux-amd64`, `linux-arm64`, `darwin-arm64`, `darwin-amd64` (`.tar.gz`), `windows-amd64` (`.zip`) | Servidor VPS, cliente TUN nativo en Rust, CLI (`keygen`, `export`, `import`) |
| **`mihomo-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | Clash Verge Rev (`verge-mihomo-alpha`) y Mihomo independiente (`Meta`) |
| **`sing-box-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN (`bin/sing_box/`) y `sing-box` independiente |
| **`xray-mirage-v2.1.1-*`** | `linux-{amd64,arm64}`, `darwin-{arm64,amd64}`, `windows-{amd64,arm64}`, `android-arm64` | v2rayN (`bin/xray/`) y `Xray-core` independiente |
| **`v2rayNG-libv2ray-mirage-v2.1.1-android.aar`** | Android (API 24+) | Compilación personalizada de v2rayNG / `AndroidLibXrayLite` |
| **`libmirage-v2.1.1-ios-xcframework.zip`** | iOS / macOS (`XCFramework`) | Apps Swift `NEPacketTunnelProvider` e integración nativa Apple |
| **`libmirage-v2.1.1-android-jni.tar.gz`** | Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`) | Integración nativa Android JNI / C / C++ |

---

## Instalación y configuración del servidor

<p align="center">
  <img src="docs/screenshots/server-deploy-workflow.png" alt="Flujo de instalación y despliegue del servidor en un VPS Linux" width="100%" />
</p>

> **Requisitos previos:** VPS Linux (se recomienda Debian/Ubuntu) con acceso `sudo`/root, reloj sincronizado con NTP y al menos ~64 MiB de RAM libre (RSS en ejecución típico: `1,6–3,4 MiB`).

### Paso 1: Instalar el binario y verificar suma SHA-256

Descargue el archivo estático según su arquitectura (`amd64` o `arm64`) y verifique su digest SHA-256:

```bash
VER=v2.1.1
ARCH=amd64   # cambie a arm64 en servidores ARM
BASE="https://github.com/qjx12388/mirage/releases/download/${VER}"

curl -fsSLO "${BASE}/mirage-${VER}-linux-${ARCH}.tar.gz"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
grep "mirage-${VER}-linux-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/mirage /etc/mirage
sudo tar -xzf "mirage-${VER}-linux-${ARCH}.tar.gz" -C /opt/mirage
sudo chmod 755 /opt/mirage/mirage
/opt/mirage/mirage --version
```

<details id="compilar-desde-el-código-fuente">
<summary><b>Alternativa: Compilar desde el código fuente (Rust 1.91+ / musl estático)</b></summary>

```bash
cargo build --release
./target/release/mirage --version

# Compilación estática Linux musl (pure-blake3 evita depender de toolchains C/asm)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl --features pure-blake3
```

</details>

### Paso 2: Generar la clave y configurar `server.toml`

Genere una clave precompartida (PSK) base64url de 256 bits y cree `/etc/mirage/server.toml`:

```bash
/opt/mirage/mirage keygen
```

También puede partir de [examples/server.toml](examples/server.toml) y pegar la clave generada en `psk`:

```toml
# /etc/mirage/server.toml
tcp_listen = "0.0.0.0:30443"
udp_listen = "0.0.0.0:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# Camuflaje: "tls" (recomendado), "printable" o "none"
camouflage = "tls"
tls_sni = "www.example.com"

# Señuelo opcional para sondeo activo (recibe los bytes iniciales literales).
# Si se comenta, se usa el tarpit silencioso limitado por semáforo.
fallback_addr = "127.0.0.1:8443"

# Cifrado de datos: "auto" (prefiere AES-256-GCM con AES por hardware), "aes256gcm" o "chacha20poly1305"
cipher = "auto"
# Perfil de shaping: "balanced" (predeterminado), "fast" o "stealth"
shaping_profile = "balanced"

# Mantener en false en producción para bloquear SSRF hacia redes loopback/RFC1918/ULA/NAT64
allow_private_targets = false
max_clock_skew_secs = 60
max_probe_tasks = 256
max_idle_pool_sessions = 128
pool_idle_timeout_secs = 60
max_mux_sessions = 64
```

<details>
<summary><b>Referencia completa de <code>ServerConfig</code> (según <code>src/config.rs</code>)</b></summary>

| Campo | Predeterminado | Rango / valores | Descripción |
| :--- | :--- | :--- | :--- |
| `tcp_listen` | *(obligatorio)* | `SocketAddr` | Dirección de escucha TCP (p. ej., `"0.0.0.0:30443"` o `"[::]:30443"`) |
| `udp_listen` | `tcp_listen` | `SocketAddr` | Dirección de escucha UDP separada opcional |
| `psk` | *(obligatorio)* | 43 caracteres base64url | Clave de 256 bits generada por `mirage keygen` |
| `camouflage` | `"tls"` | `tls` / `printable` / `none` | Modo de camuflaje exterior (debe coincidir con el cliente) |
| `tls_sni` | `"www.example.com"` | Dominio ASCII (`<= 253 B`) | SNI ligado al AAD de TLS `ClientHello` (debe coincidir) |
| `fallback_addr` | `None` | `host:port` | Señuelo que recibe los bytes literales de sondeos TCP inválidos |
| `cipher` | `"auto"` | `auto` / `aes256gcm` / `chacha20poly1305` | Preferencia AEAD para el plano de datos TCP |
| `shaping_profile` | `None` (`[shaping]` = `balanced`) | `balanced` / `fast` / `stealth` | Perfil de shaping del servidor |
| `allow_private_targets` | `false` | `bool` | **Mantener `false` en producción** (protección SSRF) |
| `max_clock_skew_secs` | `60` | `1..=600` | Margen máximo de desfase horario (`±N` segundos) |
| `max_probe_tasks` | `256` | `>= 1` | Límite concurrente de tareas de señuelo/tarpit |
| `max_idle_pool_sessions` | `128` | `>= 1` | Máximo de sesiones inactivas `FLAG_POOLED_TCP` |
| `pool_idle_timeout_secs` | `60` | `5..=600` | Tiempo de inactividad antes de cerrar sesiones del pool |
| `max_mux_sessions` | `64` | `>= 1` | Máximo de sesiones entrantes `FLAG_MUX` |
| `[shaping]` | Valores `balanced` | Ver [PROTOCOL.md](docs/PROTOCOL.md#11-shaping-presets-shaping_profile) | Ajustes detallados si se omite `shaping_profile` |

</details>

### Paso 3: Desplegar con `systemd`

Cree un usuario sin privilegios `mirage`, restrinja los permisos del archivo de configuración e instale la unidad reforzada:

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

### Paso 4: Cortafuegos y rotación opcional de múltiples puertos

Abra el puerto base TCP + UDP tanto en el cortafuegos del sistema como en el grupo de seguridad de su proveedor cloud:

```bash
sudo ufw allow 30443/tcp
sudo ufw allow 30443/udp
```

*(Opcional)* Para habilitar la rotación de puertos TCP + UDP en el cliente (p. ej., `30000-35000`), redirija ese rango a `30443` en el kernel; **no requiere cambios ni reinicios en `server.toml`**:

```bash
# Sustituya eth0 por su interfaz pública (`ip route get 1.1.1.1`)
IFACE=eth0

# iptables
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p tcp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport 30000:35000 -j REDIRECT --to-ports 30443
sudo ufw allow 30000:35000/tcp
sudo ufw allow 30000:35000/udp

# Hacer persistente tras reinicios (Debian/Ubuntu)
sudo apt-get install -y iptables-persistent && sudo netfilter-persistent save
```

<details>
<summary><b>Alternativa: Regla de redirección con <code>nftables</code></b></summary>

```bash
sudo nft add table ip mirage_nat
sudo nft 'add chain ip mirage_nat prerouting { type nat hook prerouting priority dstnat; policy accept; }'
sudo nft add rule ip mirage_nat prerouting iifname "eth0" tcp dport 30000-35000 redirect to :30443
sudo nft add rule ip mirage_nat prerouting iifname "eth0" udp dport 30000-35000 redirect to :30443
```

</details>

### Paso 5: Ajuste del kernel Linux y TCP BBR

Configuración recomendada de `sysctl` para enlaces WAN de alto BDP y flujos multiplexados:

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

### Paso 6: Señuelo contra sondeo activo y verificación

- **Señuelo (`fallback_addr`)**: Al apuntar a un servidor HTTPS local (p. ej., Nginx/Caddy en `127.0.0.1:8443` con certificado para `tls_sni`), las conexiones inválidas o repetidas se empalman literalmente para completar un TLS real. Si se omite o no responde, entran en un tarpit silencioso limitado por semáforo. Los paquetes UDP inválidos siempre se descartan en silencio (`0` bytes).
- **Reloj NTP**: Los handshakes exigen `±max_clock_skew_secs` (`60s`). Verifique con `timedatectl status`.
- **Registros y memoria**: Revise `sudo journalctl -u mirage -n 50 --no-pager` y compruebe `NRestarts=0` / `MemoryCurrent` con `systemctl show mirage -p ActiveState,NRestarts,MemoryCurrent`.

---

## Configuración del cliente y flujo CLI

<p align="center">
  <img src="docs/screenshots/client-config-workflow.png" alt="Configuración del cliente Rust nativo, inicio TUN y exportación multinúcleo" width="100%" />
</p>

### Cliente TUN nativo en Rust

Parta de [examples/client.toml](examples/client.toml) (o use `mirage import`). Sustituya `203.0.113.10` y `<BASE64URL_32BYTE_PSK>` por los datos de su servidor:

```toml
# client.toml
server_tcp = "203.0.113.10:30443"
server_udp = "203.0.113.10:30443"
psk = "<BASE64URL_32BYTE_PSK>"

# Rotación opcional de puertos TCP + UDP (requiere REDIRECT -> 30443 en el servidor)
# multi_port = true
# ports = "30000-35000"
# hop_interval_secs = 30

# Debe coincidir con camouflage y tls_sni del servidor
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
auto_route = false           # false por defecto; use --auto-route con sudo
# dns_override = "1.1.1.1:53"
bypass_cidrs = []
tcp_window_bytes = 1048576   # 1 MiB (~45+ Mbps/flujo a 180 ms RTT)
offload = false              # opcional Linux IFF_VNET_HDR GSO/GRO (sin efecto en macOS)

[pool]
min_idle = 2                 # pool de respaldo 0-RTT FLAG_POOLED_TCP (0 desactiva)
idle_ttl_secs = 35

[mux]
max_conns = 4                # conexiones rotativas FLAG_MUX (0 desactiva, máx. 8)
max_streams = 32             # flujos concurrentes por conexión mux
max_lifetime_secs = 600      # valor predeterminado v2.1.1 (solapamiento de 15 s)
idle_timeout_secs = 180      # valor predeterminado v2.1.1
```

Ejecute con `--auto-route` (RAII restaura automáticamente las rutas al salir o pulsar `Ctrl-C`):

```bash
sudo ./mirage client -c client.toml --auto-route
```

También dispone de scripts manuales en [scripts/route-macos.sh](scripts/route-macos.sh) y [scripts/route-linux.sh](scripts/route-linux.sh).

### URI `mirage://` y exportación/importación

Un mismo `client.toml` se exporta de forma nativa a todos los formatos compatibles:

```bash
mirage export -c client.toml --format uri
mirage export -c client.toml --format mihomo
mirage export -c client.toml --format sing-box
mirage export -c client.toml --format xray
mirage export -c client.toml --format all

# Importar una URI a client.toml (guardado con permisos 0600 en Unix)
mirage import "mirage://<BASE64URL_32BYTE_PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#Mirage-v2" -o client.toml
```

<p align="center">
  <img src="docs/screenshots/cli-export-import.png" alt="Salida de ayuda, keygen y exportación nativa del CLI Mirage v2.1.1" width="100%" />
</p>

| Parámetro URI | Ejemplo | Descripción |
| :--- | :--- | :--- |
| `<psk>` | 43 caracteres base64url | Clave de 256 bits (acepta y normaliza Base64 estándar) |
| `camo` | `tls` / `printable` / `none` | Modo de camuflaje exterior |
| `sni` | `www.example.com` | SNI TLS (codificado en porcentaje si es necesario) |
| `udp` | `auto` / `native` / `over_tcp` | Modo de transporte y conmutación UDP |
| `udp_port` | `30443` | Puerto UDP separado opcional (se omite si coincide con TCP) |
| `multi_port` | `1` / `0` / `true` / `false` | Interruptor de rotación de puertos TCP+UDP |
| `ports` | `30000-35000` | Puertos o rangos separados por comas (obligatorio si `multi_port=1`) |
| `hop_interval` | `30` | Intervalo de salto UDP en segundos (`5..=3600`, predeterminado `30`) |
| `#<tag>` | `#Mirage-v2` | Etiqueta opcional del nodo |

### Perfiles de shaping, pool y multiplexación

| Perfil | `early_frames` | `early_chunk` | `bulk_chunk` | `early_pad` | `bulk_pad_max` | `jitter_max_ms` | `chaff_prob` | `udp_pad_max` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`** *(predeterminado)* | `4..10` | `128..1400` | `4096..16384` | `48..512` | `48` | `12` | `0.15` | `96` |
| **`fast`** | `2..4` | `256..1400` | `8192..16384` | `16..160` | `16` | `0` | `0.0` | `32` |
| **`stealth`** | `6..14` | `128..1200` | `4096..16384` | `64..512` | `96` | `20` | `0.25` | `128` |

Correspondencia de campos entre núcleos (ver [docs/THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md)):

| Parámetro | Rust TOML | Mihomo YAML | `sing-box` JSON | `Xray-core` JSON | Rango y defecto |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Perfil shaping | `shaping_profile` | `shaping` | `shaping` | `shaping` | `balanced` (def.), `fast`, `stealth` |
| Pool mín. inactivo | `[pool] min_idle` | `pool-min-idle` | `pool_min_idle` | `poolMinIdle` | `0..=8` (def. `0`) |
| TTL del pool (s) | `[pool] idle_ttl_secs` | `pool-idle-ttl` | `pool_idle_ttl` | `poolIdleTtl` | `5..=300` (def. `35`) |
| Conexiones mux | `[mux] max_conns` | `mux-conns` | `mux_conns` | `muxConns` | `0..=8` (`0` = apagado) |
| Flujos máx./conexión | `[mux] max_streams` | `mux-max-streams` | `mux_max_streams` | `muxMaxStreams` | `1..=128` (def. `32`) |
| Vida máxima mux (s) | `[mux] max_lifetime_secs` | `mux-max-lifetime` | `mux_max_lifetime` | `muxMaxLifetime` | `30..=3600` (def. `600`) |
| Inactividad mux (s) | `[mux] idle_timeout_secs` | *(def. SDK)* | *(def. SDK)* | *(def. SDK)* | `15..=600` (def. `180`) |

> **Importante:** Mantenga **desactivada** la multiplexación nativa de cada núcleo (`smux` en Mihomo, `multiplex` en `sing-box`, `mux` en Xray) en las salidas Mirage. `mux-conns` / `mux_conns` / `muxConns` controla directamente el `FLAG_MUX` nativo de Mirage v2.1.

---

## Integración con aplicaciones cliente

### Matriz de compatibilidad

| Cliente | Núcleo / enlace | Ruta de integración | Guía |
| :--- | :--- | :--- | :--- |
| **Clash Verge Rev** | `MetaCubeX/mihomo` (`Meta`) | Reemplazo directo de `verge-mihomo-alpha` + YAML | [mihomo.md](docs/integrations/mihomo.md) |
| **v2rayN** | `sing-box` **o** `Xray-core` | Reemplazo de binario + JSON personalizado (sin tocar C#) | [singbox.md](docs/integrations/singbox.md) · [xray.md](docs/integrations/xray.md) |
| **v2rayNG** (Android) | `AndroidLibXrayLite` (`libv2ray.aar`) | `.aar` precompilado + **JSON completo `CUSTOM`** | [xray.md](docs/integrations/xray.md) |
| **Hiddify** | `hiddify-core` (`hiddify-sing-box`) | Portar parche al submódulo `hiddify-sing-box` | [singbox.md](docs/integrations/singbox.md) |
| **FlClash** | Rust **Concord** (HEAD) | HEAD no usa Go `mihomo`; integrar Mirage en Rust en `concord/` | [mihomo.md](docs/integrations/mihomo.md) |
| **iOS / Android / C / C++** | `libmirage` + [include/mirage.h](include/mirage.h) | `XCFramework` / Android JNI `.so` precompilados | [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md) |

### Clash Verge Rev (núcleo Mihomo)

<p align="center">
  <img src="docs/screenshots/clash-verge-workflow.png" alt="Flujo de integración en Clash Verge Rev con Mihomo Alpha, Service Mode y vista previa YAML" width="100%" />
</p>

1. **Coloque el binario Mihomo parcheado** en la ranura `verge-mihomo-alpha` según su sistema (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`, `windows-amd64`, `windows-arm64`):
   - **macOS:** `~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha`
     *(Ejecute `xattr -dr com.apple.quarantine <ruta> && chmod +x <ruta>` para quitar la cuarentena de Gatekeeper.)*
   - **Linux:** `~/.local/share/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha` (`chmod +x`)
   - **Windows:** `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-cores\verge-mihomo-alpha.exe`
2. **Seleccione el núcleo en Settings**: En **Settings → Clash Core**, elija **Mihomo Alpha** y **NO pulse el botón de actualizar núcleo** (sobrescribiría la compilación de Mirage).
3. **Registre el núcleo en Service Mode / modo TUN (Clash Verge Rev 2.6+)**: Compruebe la suma con `BINARY_SHA256SUMS.txt` y regístrelo en el asistente privilegiado. Si omite este paso, Service Mode seguirá usando el binario antiguo y devolverá `proxy 0: unsupport proxy type: mirage`.
   ```bash
   # macOS
   CORE="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev-cores/verge-mihomo-alpha"
   SHA="$(shasum -a 256 "$CORE" | awk '{print $1}')"
   sudo "/Applications/Clash Verge.app/Contents/Resources/resources/clash-verge-service-install" --install-core "$CORE" --sha256 "$SHA"
   ```
   *(En Windows ejecute `clash-verge-service-install.exe --install-core "<ruta>\verge-mihomo-alpha.exe" --sha256 "<sha256>"` con privilegios de administrador. Ver [docs/integrations/mihomo.md](docs/integrations/mihomo.md) para compilaciones con sidecar integrado.)*
4. **Cree o amplíe el perfil YAML** (`mirage export -c client.toml --format mihomo` genera el bloque `proxies:`):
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
       # Rotación opcional de puertos:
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
   > **Orden de guardado al combinar reglas en un perfil existente:** **Edit Groups → Edit Rules → Extend Config** *(clic derecho en el perfil → **Extend Config**; omita `tun.enable` en el YAML para respetar el interruptor TUN de la interfaz)*. En macOS con Clash Verge Rev 2.6+, la validación (`-t`) usa `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` mientras Service Mode ejecuta la copia registrada con `clash-verge-service-install --install-core`, así que actualice **ambas** copias a `v2.2.2+` (si `cp` devuelve `Operation not permitted`, otorgue permiso de Gestión de apps o reemplácelo desde Finder → **Mostrar contenido del paquete**). Valide localmente con `verge-mihomo-alpha -t -f config.yaml`.

### v2rayN (`sing-box` y `Xray-core`), v2rayNG y SDK móviles

<p align="center">
  <img src="docs/screenshots/multi-app-integrations.png" alt="Flujos de integración en v2rayN, v2rayNG, libmirage, Hiddify y FlClash" width="100%" />
</p>

#### v2rayN (`sing-box` y `Xray-core`)

No requiere cambios en C#. Reemplace el ejecutable en `bin/` e importe el JSON personalizado:

- **Ruta `sing-box`**: Sustituya `<v2rayN>/bin/sing_box/sing-box` (`.exe` en Windows) por `sing-box-mirage-v2.1.1-*`. Genere `mirage export -c client.toml --format sing-box > mirage-sb.json`, valide con `sing-box check -c mirage-sb.json` e impórtelo como **Custom Outbound** o **Full Custom JSON** (`Core: sing_box`) sin `multiplex`. Ver [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **Ruta `Xray-core`**: Sustituya `<v2rayN>/bin/xray/xray` (`.exe` en Windows) por `xray-mirage-v2.1.1-*`. En **Servers → Add custom configuration server** (`Core: Xray`), cargue el JSON completo (`inbounds` + `outbounds` de `mirage export --format xray` + `routing`) y valide con `xray run -test -c mirage-xray-full.json`. Deje desactivado `"mux"`. Ver [docs/integrations/xray.md](docs/integrations/xray.md).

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

1. Copie el archivo precompilado `v2rayNG-libv2ray-mirage-v2.1.1-android.aar` como `libv2ray.aar` en el directorio `libs` de v2rayNG (ver [docs/integrations/xray.md](docs/integrations/xray.md) para recompilar con `gomobile`).
2. Importe el JSON completo anterior mediante **`CUSTOM`**. **NO use `CUSTOM_OUTBOUND`**: el modelo `OutSettingsBean` descarta campos de Mirage (`psk`, `udpPort`, `camouflage`, `sni`, `muxConns`, etc.).
3. `CoreVpnService` aplica automáticamente `addDisallowedApplication(selfPackageName)` para evitar bucles en la VPN de Android.

#### Hiddify, FlClash y SDK móvil nativo (`libmirage`)

- **Hiddify (`hiddify-core`)**: Porte la salida Mirage de `sing-box` al submódulo `./hiddify-sing-box` para habilitar la importación JSON. **Aviso de seguridad:** `v2/config/sanitize.go` actualmente no redacta `psk`; añada `"psk"` a `sensitiveConfigKey` antes de compartir diagnósticos. Ver [docs/integrations/singbox.md](docs/integrations/singbox.md).
- **FlClash**: HEAD actual incrusta el núcleo Rust **Concord** (no Go `mihomo`), por lo que `integrations/mihomo/` solo sirve para forks antiguos. En HEAD hay que integrar Mirage en Rust dentro de `concord/` y regenerar esquemas. Ver [docs/integrations/mihomo.md](docs/integrations/mihomo.md).
- **iOS / macOS / Android nativo (`libmirage`)**: Enlace `libmirage-v2.1.1-ios-xcframework.zip` (`NEPacketTunnelProvider`) o `libmirage-v2.1.1-android-jni.tar.gz` con [include/mirage.h](include/mirage.h) (`mirage_client_new_from_uri`, `mirage_tcp_connect`/`read`/`write`/`close_write`, `mirage_udp_open`/`send`/`recv`).
- **Apps de código cerrado (p. ej., Shadowrocket)**: Un binario sin modificar del App Store no puede decodificar un protocolo nuevo; requiere soporte oficial de [docs/PROTOCOL.md](docs/PROTOCOL.md) o enlazar `libmirage`.

---

## Rendimiento destacado (`v2.1.1`)

Microbenchmarks locales en memoria (Apple M2 Max, `darwin/arm64`, modo release) y mediciones en VPS de producción (x86_64 clase `e2-micro` de 1 GB RAM):

| Benchmark / métrica | Resultado | Notas |
| :--- | ---: | :--- |
| Rust 64 MiB dúplex TLS (`AES-256-GCM`) | **`1.383,9–1.417,0 MiB/s`** | AES por hardware + TLS de un AEAD + lectura/escritura de 64 KiB (**~5,1×** frente a v1 `274,3 MiB/s`) |
| Rust 64 MiB dúplex TLS (`ChaCha20Poly1305`) | **`340,8 MiB/s`** | Respaldo sin AES por hardware (`+24,2%` frente a v1) |
| Go `BenchmarkMuxThroughput` (`FLAG_MUX`) | **`1.074,86 MB/s`** | `writeLoop` dedicado + lotes de 64 KiB + cola FIFO en pool |
| Go `BenchmarkUDPDatagram` (`XAES-256-GCM`) | **`1.118 ns/op`** | 14 allocs/op, generador de nonces `ChaCha8`, claves horarias en caché |
| RSS en vivo del VPS Linux (`mirage.service`) | **`1,6–3,4 MiB`** | Muy por debajo de `MemoryMax=128M` |

Informe completo v1 → v2: **[English](docs/PERFORMANCE_REPORT.md)** · **[简体中文](docs/PERFORMANCE_REPORT.zh-CN.md)**. *(El rendimiento real en WAN depende del ancho de banda del ISP, RTT y el shaping inicial cuando `jitter_max_ms > 0`.)*

---

## Estructura del repositorio

| Ruta | Descripción |
| :--- | :--- |
| `src/` | Núcleo Rust: criptografía, camuflaje/morphing, tramado, caché anti-repetición, DNS/Happy Eyeballs, servidor, cliente TUN, CLI, URI/exportación, FFI C-ABI |
| `include/mirage.h` | Cabecera C-ABI para `libmirage` |
| `sdk/go/mirage` | SDK cliente puro en Go (`DialContext`, `Warmup()`, `FLAG_MUX`, pool, `Close()`) |
| `sdk/go/adapters/` | Adaptadores nativos para `Mihomo`, `sing-box` y `Xray-core` |
| `integrations/` | Parches y scripts mínimos para [mihomo](integrations/mihomo/), [sing-box](integrations/singbox/) y [Xray-core](integrations/xray/) |
| `examples/` | Plantillas [server.toml](examples/server.toml) y [client.toml](examples/client.toml) |
| `scripts/` | Ayudantes manuales de rutas ([route-linux.sh](scripts/route-linux.sh), [route-macos.sh](scripts/route-macos.sh)) |
| `docs/` | [PROTOCOL.md](docs/PROTOCOL.md), [THIRD_PARTY_INTEGRATION.md](docs/THIRD_PARTY_INTEGRATION.md), [PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) ([zh-CN](docs/PERFORMANCE_REPORT.zh-CN.md)), [integrations/](docs/integrations/mihomo.md) ([sing-box](docs/integrations/singbox.md), [xray](docs/integrations/xray.md)) y `screenshots/` |
| `tests/` | Pruebas anti-detección, FFI C-ABI, integración, TUN virtual sin root y E2E opcional contra servidor real |

---

## Pruebas y verificación

```bash
# Lint y pruebas Rust (68 pruebas locales aprobadas; 4 ignoradas: benchmark + E2E real)
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo test --features pure-blake3 --all-targets

# SDK y adaptadores Go (36 pruebas principales bajo -race frente al servidor Rust real)
cd sdk/go && go test -v -race ./... && go vet ./...

# Prueba E2E opcional contra servidor remoto (ignorada por defecto)
MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<server-ip> \
  cargo test --test real_server_e2e -- --ignored --nocapture
```

<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/rust-test-suite.png" alt="Resultados de cargo clippy y cargo test en v2.1.1" width="100%" /><br />
      <sub><b>Suite de Rust y Clippy</b> — Sin advertencias + 68 pruebas locales (unitarias, anti-detección, FFI, integración y TUN virtual)</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="docs/screenshots/go-interop-and-cabi.png" alt="Pruebas de interoperabilidad Go con -race y libmirage.dylib en v2.1.1" width="100%" /><br />
      <sub><b>Interoperabilidad Go y C-ABI</b> — 36 pruebas del SDK/adaptadores pasando con <code>-race</code> + <code>@rpath/libmirage.dylib</code> portable</sub>
    </td>
  </tr>
</table>

---

## Resolución de problemas y preguntas frecuentes

| Síntoma | Causa | Solución |
| :--- | :--- | :--- |
| Clash Verge Rev: `proxy 0: unsupport proxy type: mirage` | Service Mode ejecuta una copia antigua o **Core Update** sobrescribió `verge-mihomo-alpha` | Reemplace `verge-mihomo-alpha`, verifique con `BINARY_SHA256SUMS.txt` y vuelva a ejecutar `clash-verge-service-install --install-core ... --sha256 ...`. No actualice el núcleo desde la UI. |
| macOS bloquea `mirage` o `mihomo` | Atributo de cuarentena Gatekeeper | Ejecute `xattr -dr com.apple.quarantine <binario> && chmod +x <binario>`. |
| El handshake falla o cae siempre al señuelo | Desfase de reloj `> 60s` o diferencia en `psk`, `camouflage` o `tls_sni` | Sincronice con NTP (`timedatectl status`) y verifique que `psk`, `camouflage` y `tls_sni` coincidan exactamente. |
| La rotación de puertos (`30000-35000`) agota el tiempo | Falta `REDIRECT` de `iptables`/`nftables` o rango cerrado en el cortafuegos | Compruebe contadores con `sudo iptables -t nat -L PREROUTING -n -v` y abra `30000:35000` TCP+UDP en `ufw` y en su proveedor cloud. |
| UDP falla en redes Wi-Fi / ISP restrictivas | La red bloquea o limita UDP saliente | Configure `udp_mode = "auto"` (conmutación a `UDP-over-TCP`) o fije `udp_mode = "over_tcp"`. |
| v2rayNG pierde los campos de Mirage al importar | Se usó `CUSTOM_OUTBOUND` en lugar de `CUSTOM` | Importe el JSON completo (`inbounds` + `outbounds` + `routing`) con **`CUSTOM`**. |

---

## Coexistencia con Tailscale y Headscale

Mirage incluye soporte integrado de **Tailscale y Headscale** al estilo Shadowrocket que opera simultáneamente con el proxy Mirage sin conflictos VPN/TUN del sistema operativo: cliente/servidor Rust nativo (`mirage-tailnet` + `mirage tailscale login|status|peers`), Mihomo, sing-box (`with_tailscale`), Xray/v2rayNG y C-ABI móvil (`libmirage_tailnet` + `include/mirage_tailscale.h`). La malla entrante rechaza por defecto y `allow_private_targets = false` mantiene bloqueados loopback, metadatos y redes RFC1918 no aceptadas. Consulte [docs/tailscale.md](docs/tailscale.md).

### Clash Verge Rev (núcleo Mihomo) — Configuración paso a paso

**Prerrequisito (núcleo `v2.2.2+`):** Descargue `mihomo-mirage-v2.2.2-*` (`darwin-arm64` Apple Silicon, `darwin-amd64` Intel Mac, Linux o Windows), colóquelo en `verge-mihomo-alpha` y registre su SHA-256 de `BINARY_SHA256SUMS.txt` con `clash-verge-service-install --install-core ... --sha256 ...`. En **macOS**, copie también el mismo binario a `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` (si `cp` muestra `Operation not permitted`, conceda permiso de Gestión de apps o sustitúyalo con Finder → **Mostrar contenido del paquete → `Contents/MacOS/`**), ya que Clash Verge Rev 2.6 valida con la copia del paquete y ejecuta Service Mode con la copia registrada.

En **Profiles**, haga **clic derecho** sobre la tarjeta del perfil activo y **guarde los 4 ajustes en este orden exacto** (Clash Verge valida en cada guardado):

1. **Guardado 1 — Edit Proxies** *(sin `dialer-proxy`, para que el tráfico base de Tailscale salga `DIRECT`)*:
   ```yaml
   prepend: []
   append:
     - name: tailscale-node
       type: tailscale
       hostname: mac-clash-verge
       # Genere una clave Reusable en https://login.tailscale.com/admin/settings/keys
       # (o elimine/comente `auth-key` para iniciar sesión en navegador desde Logs)
       auth-key: "tskey-auth-REPLACE_ME"
       # control-url: "https://headscale.example.com"  # Opcional: Headscale propio
       accept-routes: true
       udp: true
   delete: []
   ```
2. **Guardado 2 — Extend Config** *(clic derecho en el perfil → **Extend Config**; evite **Global Extend Config → Merge** si también usa perfiles sin `tailscale-node`)*:
   - Quite `- 100.64.0.0/10` de `tun.route-exclude-address` para que TUN envíe el tráfico de Tailscale a `tailscale-node`.
   - En `dns.nameserver-policy`, apunte `+.ts.net` a `tailscale://tailscale-node` y fije `+.tailscale.com` / `+.tailscale.io` a DNS directos (para que el plano de control y DERP no pasen por `PROXY`).
   - Añada `proxy-providers:` en el nivel raíz:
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
     *(Combine con sus bloques `dns:` / `tun:` / `proxy-providers:` existentes sin duplicar claves y omita `tun.enable`.)*
3. **Guardado 3 — Edit Groups** *(use la vista YAML en bruto si el editor visual elimina `use:`)*:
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
   *(No añada `proxies: [tailscale-node]` dentro de `Tailscale Peers`, o las pruebas de latencia de grupo agotarán el tiempo de espera en URLs públicas salvo que configure un `exit-node`.)*
4. **Guardado 4 — Edit Rules**:
   ```yaml
   prepend:
     # MagicDNS antes de cualquier regla proxy DST-PORT,53
     - IP-CIDR,100.100.100.100/32,tailscale-node,no-resolve
     # Plano de control, DERP, STUN y WireGuard de Tailscale siempre DIRECT (sin IP proxy)
     - DOMAIN-SUFFIX,tailscale.io,DIRECT
     - DOMAIN-SUFFIX,tailscale.com,DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT
     - AND,((NETWORK,UDP),(DST-PORT,41641)),DIRECT
     # Pares de tailnet y dominios MagicDNS hacia tailscale-node
     - DOMAIN-SUFFIX,ts.net,tailscale-node
     - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve
     - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve
     # ... sus reglas existentes y MATCH,PROXY ...
   append: []
   delete: []
   ```

**Verificación:**
- **Logs**: busque `[Tailscale](tailscale-node) connected (100.x.y.z): N/M peers online` (o abra la URL `https://login.tailscale.com/a/...` si omitió `auth-key`).
- **Proxies → Tailscale Peers**: muestra `🟢 <self> (<ip>) [self]` y tarjetas MagicDNS `🟢`/`🔴`; probar `[self]` comprueba el estado del nodo y probar pares `🟢` mide RTT disco/TSMP.
- **API REST**: consulte `GET /tailscale/peers` mediante el External Controller o el socket Unix de Service Mode (p. ej., `curl -s --unix-socket <socket> -H "Authorization: Bearer <secret>" http://localhost/tailscale/peers`).

### CLI nativa de Mirage + `mirage-tailnet`

Descomente `[tailscale]` en `client.toml` (ver [examples/client.toml](examples/client.toml)):

```toml
[tailscale]
enabled = true
hostname = "my-laptop"
# Omita auth_key para iniciar sesión desde el navegador con `mirage tailscale login`
# auth_key = "tskey-auth-REPLACE_ME"
# control_url = "https://headscale.example.com"  # Opcional: Headscale
accept_routes = true
magic_dns = true
```

```bash
mirage tailscale login  -c client.toml            # Muestra AuthURL hasta quedar Running
mirage tailscale status -c client.toml            # Estado, IPs propias, sufijo MagicDNS y subredes
mirage tailscale peers  -c client.toml            # Pares en línea/desconectados y [exit:available]
mirage export -c client.toml --format mihomo      # También admite sing-box y xray
```

### Resolución de problemas de Tailscale

| Síntoma | Causa | Solución |
| :--- | :--- | :--- |
| `parse proxy provider tailscale-peers error: unsupport vehicle type: tailscale` | La copia `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha` o la de Service Mode es anterior a `v2.2.2` | Actualice **ambas** copias a `mihomo-mirage-v2.2.2-*` y vuelva a ejecutar `clash-verge-service-install --install-core ... --sha256 ...`. |
| `proxy group[0]: Tailscale Peers: 'use' or 'proxies' missing` | **Edit Groups** se guardó antes de **Extend Config** (`proxy-providers.tailscale-peers`), o el editor visual borró/desalineó `use:` | Guarde en orden `1. Edit Proxies → 2. Extend Config → 3. Edit Groups → 4. Edit Rules` usando la vista YAML en bruto. |
| `🔑 Login Required` / `TryLogin: invalid key: API key ... not valid` | Clave revocada, mal copiada, de un solo uso ya gastada o con etiquetas no coincidentes | Genere una nueva clave **Reusable** (o elimine `auth-key` para usar navegador). Los pares `🔴` desconectados fallarán el ping hasta conectarse. |
