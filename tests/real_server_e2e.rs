// Temporary real-network end-to-end test against a deployed server.
// Run: MIRAGE_E2E_CONFIG=client.toml MIRAGE_E2E_EXPECT_IP=<ip> cargo test --test real_server_e2e -- --ignored --nocapture
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mirage::client::tcp::MirageTcpClient;
use mirage::client::udp::MirageUdpClient;
use mirage::config::{ClientConfig, UdpMode};
use mirage::config::decode_psk;
use mirage::protocol::{FLAG_TCP_STREAM, FrameType, TargetAddr};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn config_path() -> String {
    std::env::var("MIRAGE_E2E_CONFIG").unwrap_or_else(|_| "client.toml".to_string())
}

fn expected_exit_ip(cfg: &ClientConfig) -> String {
    if let Ok(ip) = std::env::var("MIRAGE_E2E_EXPECT_IP")
        && !ip.trim().is_empty()
    {
        return ip.trim().to_string();
    }
    if let Ok(addr) = cfg.server_tcp.parse::<SocketAddr>() {
        return addr.ip().to_string();
    }
    mirage::uri::split_endpoint(&cfg.server_tcp)
        .map(|(host, _)| host)
        .expect("invalid server_tcp endpoint")
}

fn load_cfg() -> Option<ClientConfig> {
    let path = config_path();
    if !std::path::Path::new(&path).exists() {
        return None;
    }
    ClientConfig::load(&path).ok()
}

fn tcp_client(cfg: &ClientConfig) -> MirageTcpClient {
    let server_tcp: SocketAddr = cfg.server_tcp.parse().unwrap();
    MirageTcpClient::new(
        server_tcp,
        Arc::new(decode_psk(&cfg.psk).unwrap()),
        cfg.camouflage,
        cfg.tls_sni.clone(),
        cfg.shaping.clone(),
        None,
    )
}

async fn http_get_via(
    client: &MirageTcpClient,
    host: &str,
    path: &str,
) -> Result<String, String> {
    let (mut reader, mut writer) = client
        .open_stream(FLAG_TCP_STREAM, TargetAddr::Domain(host.into(), 80))
        .await
        .map_err(|e| format!("open_stream to {host}: {e}"))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mirage-e2e\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    writer
        .write_data_shaped(req.as_bytes())
        .await
        .map_err(|e| format!("write to {host}: {e}"))?;
    writer
        .write_close()
        .await
        .map_err(|e| format!("close_write to {host}: {e}"))?;

    let mut body = Vec::new();
    while let Some((ftype, data)) = reader
        .read_frame()
        .await
        .map_err(|e| format!("read from {host}: {e}"))?
    {
        if ftype != FrameType::Data {
            return Err(format!("unexpected frame {ftype:?} from {host}"));
        }
        body.extend_from_slice(&data);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
#[ignore = "requires live remote server (set MIRAGE_E2E_CONFIG)"]
async fn real_server_tcp_exit_ip_and_parallel_sessions() {
    let Some(cfg) = load_cfg() else {
        eprintln!(
            "{} not available, skipping real-server test",
            config_path()
        );
        return;
    };
    let expect_exit_ip = expected_exit_ip(&cfg);
    let client = tcp_client(&cfg);

    // Try several plain-HTTP IP echo endpoints; first 200 OK wins.
    let mut verified = false;
    for (host, path) in [
        ("ifconfig.me", "/"),
        ("ipinfo.io", "/ip"),
        ("icanhazip.com", "/"),
    ] {
        let resp = match tokio::time::timeout(Duration::from_secs(30), http_get_via(&client, host, path)).await {
            Ok(Ok(r)) if r.contains("200 OK") => r,
            Ok(Ok(r)) => {
                eprintln!("[warn] non-200 from {host}: {}", &r[..r.len().min(120)]);
                continue;
            }
            Ok(Err(e)) => {
                eprintln!("[warn] request to {host} failed: {e}");
                continue;
            }
            Err(_) => {
                eprintln!("[warn] timeout fetching {host}");
                continue;
            }
        };
        assert!(
            resp.contains(&expect_exit_ip),
            "exit IP mismatch via {host}: expected {expect_exit_ip} in body"
        );
        verified = true;
        eprintln!("[ok] tcp via {host}: exit IP == {expect_exit_ip}");
        break;
    }
    assert!(verified, "no IP echo endpoint responded");

    // Two concurrent streams on separate connections.
    let c2 = tcp_client(&cfg);
    let (a, b) = tokio::join!(
        http_get_via(&client, "ipinfo.io", "/ip"),
        http_get_via(&c2, "ipinfo.io", "/ip")
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert!(a.contains(&expect_exit_ip) && b.contains(&expect_exit_ip));
    eprintln!("[ok] two concurrent tcp sessions both returned correct exit IP");
}

fn dns_query_example_com() -> Vec<u8> {
    let mut q = Vec::with_capacity(33);
    q.extend_from_slice(&[0x12, 0x34]); // id
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    q
}

async fn udp_dns_roundtrip(udp_mode: UdpMode) {
    let Some(cfg) = load_cfg() else {
        eprintln!(
            "{} not available, skipping real-server test",
            config_path()
        );
        return;
    };
    let server_udp: SocketAddr = cfg.effective_server_udp().parse().unwrap();
    let psk = Arc::new(decode_psk(&cfg.psk).unwrap());
    let t = tcp_client(&cfg);
    let shutdown = CancellationToken::new();
    let udp = MirageUdpClient::new(
        server_udp,
        Arc::clone(&psk),
        udp_mode,
        cfg.max_clock_skew_secs,
        cfg.shaping.clone(),
        None,
        Arc::new(t),
        None,
        None,
        shutdown.clone(),
    )
    .unwrap();

    let (tx, mut rx) = mpsc::channel(8);
    let scope = udp.alloc_scope_id();
    udp.send_datagram(
        scope,
        "127.0.0.1:0".parse().unwrap(),
        TargetAddr::V4([8, 8, 8, 8].into(), 53),
        &dns_query_example_com(),
        &tx,
    )
    .await
    .unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("udp dns reply timeout")
        .expect("udp reply channel closed");
    assert!(reply.payload.len() > 12, "short dns reply");
    assert_eq!(&reply.payload[..2], &[0x12, 0x34], "dns id mismatch");
    assert_eq!(reply.payload[3] & 0x0f, 0, "expected DNS NOERROR");
    eprintln!(
        "[ok] udp ({udp_mode:?}) dns reply: {} bytes, rcode={}",
        reply.payload.len(),
        reply.payload[3] & 0x0f
    );
    shutdown.cancel();
}

#[tokio::test]
#[ignore = "requires live remote server (set MIRAGE_E2E_CONFIG)"]
async fn real_server_native_udp_dns() {
    udp_dns_roundtrip(UdpMode::Auto).await;
}

#[tokio::test]
#[ignore = "requires live remote server (set MIRAGE_E2E_CONFIG)"]
async fn real_server_udp_over_tcp_dns() {
    udp_dns_roundtrip(UdpMode::OverTcp).await;
}
