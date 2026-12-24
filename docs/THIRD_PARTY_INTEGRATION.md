# Native Third-Party Integration (Pure Mirage v2)

Mirage v2 contains **no legacy proxy wrappers** — every client, SDK, and adapter speaks the **Mirage v2** wire protocol directly over the network.

---

## 1. Official `mirage://` Share URI Scheme

Export a URI or native outbound config from `client.toml`:
```bash
mirage export -c examples/client.toml --format uri
mirage export -c examples/client.toml --format sing-box
mirage export -c examples/client.toml --format mihomo
mirage export -c examples/client.toml --format all
```

Import a `mirage://` URI back into a runnable `client.toml`:
```bash
mirage import "mirage://<PSK>@203.0.113.10:30443?camo=tls&sni=www.example.com&udp=auto#MyNode" -o client.toml
```

---

## 2. Native Go SDK (`sdk/go/mirage`) — `sing-box` & `Mihomo`

The pure-Go client SDK implements the exact Mirage v2 wire protocol (auto-negotiated `AES-256-GCM` / `ChaCha20Poly1305`, C2SP `XAES-256-GCM` native UDP, `X25519`, `BLAKE3`, TLS 1.3 single-AEAD / Printable / None camouflage, stochastic morphing, auto-rekeying, and native UDP / UDP-over-TCP auto failover).

Ready-to-wire native adapters live in:
- **`sing-box`**: [sdk/go/adapters/singbox](../sdk/go/adapters/singbox) (`type: "mirage"`, see its README).
- **`Mihomo` (`Clash.Meta`)**: [sdk/go/adapters/mihomo](../sdk/go/adapters/mihomo) (`type: mirage`, see its README).

Run cross-language interop tests (Go client ↔ live Rust `mirage server`):
```bash
cargo build
cd sdk/go && go test -v ./...
```

---

## 3. C-ABI Library (`libmirage` + `include/mirage.h`) — iOS / macOS / C / C++

`cargo build --release` produces:
- `target/release/libmirage.dylib` (shared library)
- `target/release/libmirage.a` (static library)
- Header: [include/mirage.h](../include/mirage.h)

Any iOS Swift (`NEPacketTunnelProvider`), macOS, Android JNI, or C/C++ app can embed Mirage v2 directly via `mirage_client_new_from_uri`, `mirage_tcp_connect`/`read`/`write`/`close_write`, and `mirage_udp_open`/`send`/`recv`.

---

## 4. Status on Closed-Source Clients (e.g. Shadowrocket)

Because App Store **Shadowrocket** is closed-source and compiles only protocols chosen by its author, an unmodified Shadowrocket binary cannot decode a newly invented wire protocol natively. To support Mirage v2 natively in Shadowrocket, its developer would need to adopt the specification in [PROTOCOL.md](./PROTOCOL.md) (and the `mirage://` URI format) or link `libmirage` ([include/mirage.h](../include/mirage.h)).
