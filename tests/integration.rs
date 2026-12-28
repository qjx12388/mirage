use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use mirage::client::tcp::MirageTcpClient;
use mirage::client::udp::{ActiveUdpTransport, MirageUdpClient, UdpReply};
use mirage::config::{
    CamouflageMode, CipherPreference, ClientConfig, MuxConfig, PoolConfig, ServerConfig,
    ShapingConfig, ShapingProfile, UdpMode, decode_psk, generate_psk,
};
use mirage::crypto::{
    aead_encrypt, derive_tcp_client_body_key, derive_tcp_client_hdr_key, fill_random,
    random_bytes, seq_to_nonce,
};
use mirage::export::{export_mihomo, export_sing_box, export_uri};
use mirage::obfs::{prepare_client_camouflage_aad, wrap_client_init};
use mirage::protocol::{
    FLAG_TCP_STREAM, FrameType, PROTOCOL_VERSION, TargetAddr, UDP_DIR_C2S, UdpPacket,
    build_client_init, decode_udp_datagram, encode_udp_datagram,
};
use mirage::replay::unix_now;
use mirage::server::start_server;
use mirage::uri::MirageUri;

fn fast_shaping() -> ShapingConfig {
    ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.1,
        ..Default::default()
    }
}

async fn spawn_tcp_echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&counter);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, counter)
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn spawn_decoy_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nDECOY_HELLO";
                let _ = s.write_all(resp).await;
            });
        }
    });
    addr
}

async fn spawn_decoy_capture_server() -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = tx.send(buf[..n].to_vec()).await;
                    let _ = s.write_all(b"CAPTURED").await;
                }
            });
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn tcp_proxy_all_modes_multimb_and_half_close() {
    let (echo_addr, _) = spawn_tcp_echo_server().await;
    let payload: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();

    for mode in [
        CamouflageMode::Tls,
        CamouflageMode::Printable,
        CamouflageMode::None,
    ] {
        let psk = generate_psk().unwrap();
        let cfg = ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: mode,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 32,
            max_idle_pool_sessions: 32,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        };
        let srv = start_server(cfg, CancellationToken::new()).await.unwrap();
        let client = MirageTcpClient::new(
            srv.tcp_addr,
            Arc::new(decode_psk(&psk).unwrap()),
            mode,
            "www.example.com".into(),
            fast_shaping(),
            None,
        );

        let (mut m_reader, mut m_writer) = client
            .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
            .await
            .unwrap();

        let p_send = payload.clone();
        let writer_task = tokio::spawn(async move {
            m_writer.write_data_shaped(&p_send).await.unwrap();
            m_writer.write_close().await.unwrap();
        });

        let mut received = Vec::with_capacity(payload.len());
        while let Some((ftype, data)) = m_reader.read_frame().await.unwrap() {
            assert_eq!(ftype, FrameType::Data);
            received.extend_from_slice(&data);
        }
        writer_task.await.unwrap();
        assert_eq!(received, payload, "mismatch in mode {mode:?}");
        srv.shutdown().await;
    }
}

#[tokio::test]
async fn native_udp_ooo_nat_rebinding_and_silent_drop() {
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());
    let cfg = ServerConfig {
        tcp_listen: "127.0.0.1:0".parse().unwrap(),
        udp_listen: Some("127.0.0.1:0".parse().unwrap()),
        psk,
        camouflage: CamouflageMode::None,
        tls_sni: "www.example.com".into(),
        fallback_addr: None,
        max_clock_skew_secs: 60,
        allow_private_targets: true,
        max_probe_tasks: 32,
        max_idle_pool_sessions: 32,
        pool_idle_timeout_secs: 60,
        max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
        cipher: CipherPreference::Auto,
        shaping_profile: None,
        shaping: fast_shaping(),
        tailscale: mirage::config::TailscaleConfig::default(),
    };
    let srv = start_server(cfg, CancellationToken::new()).await.unwrap();

    // 1. Out-of-order + concurrent sessions + NAT rebinding.
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let now = unix_now();
    let p1 = UdpPacket {
        direction: UDP_DIR_C2S,
        session_id: 1001,
        seq: 5,
        timestamp: now,
        addr: TargetAddr::from_socket_addr(udp_echo),
        payload: b"seq5".to_vec(),
    };
    let w1 = encode_udp_datagram(&psk_key, &p1, now, 1280, 64).unwrap();
    sock_a.send_to(&w1, srv.udp_addr).await.unwrap();

    let mut rbuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let (_, dec) = decode_udp_datagram(&psk_key, &rbuf[..n], unix_now(), 60).unwrap();
    assert_eq!(dec.payload, b"seq5");

    // Out-of-order earlier sequence still accepted inside sliding window.
    let p2 = UdpPacket {
        seq: 3,
        payload: b"seq3".to_vec(),
        ..p1.clone()
    };
    let w2 = encode_udp_datagram(&psk_key, &p2, now, 1280, 64).unwrap();
    sock_a.send_to(&w2, srv.udp_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let (_, dec) = decode_udp_datagram(&psk_key, &rbuf[..n], unix_now(), 60).unwrap();
    assert_eq!(dec.payload, b"seq3");

    // Rebind to sock_b with same session_id and higher seq -> reply returns to sock_b.
    let p3 = UdpPacket {
        seq: 6,
        payload: b"rebound".to_vec(),
        ..p1.clone()
    };
    let w3 = encode_udp_datagram(&psk_key, &p3, now, 1280, 64).unwrap();
    sock_b.send_to(&w3, srv.udp_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    let (_, dec) = decode_udp_datagram(&psk_key, &rbuf[..n], unix_now(), 60).unwrap();
    assert_eq!(dec.payload, b"rebound");

    // Replayed packet & corrupted garbage -> 0 bytes returned (silent drop).
    sock_b.send_to(&w3, srv.udp_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), sock_b.recv_from(&mut rbuf))
            .await
            .is_err(),
        "replayed UDP packet must be silently dropped"
    );
    let mut garbage = w3.clone();
    garbage[10] ^= 0xff;
    sock_b.send_to(&garbage, srv.udp_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), sock_b.recv_from(&mut rbuf))
            .await
            .is_err(),
        "corrupted UDP packet must be silently dropped"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn udp_over_tcp_and_auto_blackhole_failover() {
    let udp_echo = spawn_udp_echo_server().await;
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_sock.local_addr().unwrap();

    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());
    let cfg = ServerConfig {
        tcp_listen: "127.0.0.1:0".parse().unwrap(),
        udp_listen: Some("127.0.0.1:0".parse().unwrap()),
        psk,
        camouflage: CamouflageMode::Tls,
        tls_sni: "www.example.com".into(),
        fallback_addr: None,
        max_clock_skew_secs: 60,
        allow_private_targets: true,
        max_probe_tasks: 32,
        max_idle_pool_sessions: 32,
        pool_idle_timeout_secs: 60,
        max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
        cipher: CipherPreference::Auto,
        shaping_profile: None,
        shaping: fast_shaping(),
        tailscale: mirage::config::TailscaleConfig::default(),
    };
    let srv = start_server(cfg, CancellationToken::new()).await.unwrap();
    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));

    // Forced OverTcp.
    let s1 = CancellationToken::new();
    let udp_tcp = MirageUdpClient::new(
        srv.udp_addr,
        Arc::clone(&psk_key),
        UdpMode::OverTcp,
        60,
        fast_shaping(),
        None,
        Arc::clone(&tcp_client),
        None,
        None,
        s1.clone(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel::<UdpReply>(16);
    udp_tcp
        .send_datagram(
            1,
            "127.0.0.1:41000".parse().unwrap(),
            TargetAddr::from_socket_addr(udp_echo),
            b"uot-ping",
            &tx,
        )
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload, b"uot-ping");
    s1.cancel();

    // Auto failover from blackholed UDP port -> OverTcp.
    let s2 = CancellationToken::new();
    let udp_auto = MirageUdpClient::with_failover(
        blackhole_addr,
        Arc::clone(&psk_key),
        UdpMode::Auto,
        60,
        fast_shaping(),
        None,
        tcp_client,
        None,
        None,
        3,
        Duration::from_millis(200),
        Duration::from_secs(60),
        s2.clone(),
    )
    .unwrap();
    assert_eq!(udp_auto.active_transport().await, ActiveUdpTransport::Native);
    let (tx2, mut rx2) = mpsc::channel::<UdpReply>(16);
    for i in 0..3 {
        udp_auto
            .send_datagram(
                2,
                "127.0.0.1:42000".parse().unwrap(),
                TargetAddr::from_socket_addr(udp_echo),
                format!("failover-{i}").as_bytes(),
                &tx2,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    let reply2 = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply2.payload, b"failover-2");
    assert_eq!(udp_auto.active_transport().await, ActiveUdpTransport::OverTcp);
    s2.cancel();
    srv.shutdown().await;
}

#[tokio::test]
async fn active_probe_decoy_replay_expired_and_ssrf_guard() {
    let decoy_http = spawn_decoy_http_server().await;
    let (echo_addr, echo_conns) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    // TLS mode server with decoy HTTP fallback.
    let srv_tls = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: Some(decoy_http.to_string()),
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 32,
            max_idle_pool_sessions: 32,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // (a) HTTP probe in TLS mode -> fast decoy response.
    let t0 = Instant::now();
    let mut probe = TcpStream::connect(srv_tls.tcp_addr).await.unwrap();
    probe
        .write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), probe.read(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp[..n]).contains("DECOY_HELLO"));
    assert!(t0.elapsed() < Duration::from_secs(1));

    // (d) Exact byte-for-byte replay of valid ClientInit -> rejected & spliced to decoy.
    let (wire, _c_state) = build_client_init(
        &psk_key,
        FLAG_TCP_STREAM,
        &TargetAddr::from_socket_addr(echo_addr),
        CamouflageMode::Tls,
        "www.example.com",
        CipherPreference::Auto,
    )
    .unwrap();
    let mut legit = TcpStream::connect(srv_tls.tcp_addr).await.unwrap();
    legit.write_all(&wire).await.unwrap();
    let mut sinit = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), legit.read_exact(&mut sinit))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&sinit[..3], &[0x16, 0x03, 0x03]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(echo_conns.load(Ordering::Relaxed), 1);

    // Replay same bytes -> must NOT open a second connection to echo target.
    let (capture_addr, mut capture_rx) = spawn_decoy_capture_server().await;
    let srv_cap = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: Some(capture_addr.to_string()),
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 32,
            max_idle_pool_sessions: 32,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // Prime srv_cap with legit ClientInit, then replay it.
    let (wire_cap, _) = build_client_init(
        &psk_key,
        FLAG_TCP_STREAM,
        &TargetAddr::from_socket_addr(echo_addr),
        CamouflageMode::Tls,
        "www.example.com",
        CipherPreference::Auto,
    )
    .unwrap();
    let mut legit2 = TcpStream::connect(srv_cap.tcp_addr).await.unwrap();
    legit2.write_all(&wire_cap).await.unwrap();
    let mut sinit2 = [0u8; 5];
    legit2.read_exact(&mut sinit2).await.unwrap();

    let mut replayer = TcpStream::connect(srv_cap.tcp_addr).await.unwrap();
    replayer.write_all(&wire_cap).await.unwrap();
    let captured = tokio::time::timeout(Duration::from_secs(2), capture_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured, wire_cap, "replayed ClientInit must splice verbatim to decoy");
    assert_eq!(echo_conns.load(Ordering::Relaxed), 2);

    // (c) Fake non-Mirage TLS ClientHello -> verbatim spliced to decoy.
    let mut fake_tls = vec![0x16, 0x03, 0x01, 0x00, 0x70];
    fake_tls.extend_from_slice(&[0xaa; 0x70]);
    let mut tls_prober = TcpStream::connect(srv_cap.tcp_addr).await.unwrap();
    tls_prober.write_all(&fake_tls).await.unwrap();
    let captured_tls = tokio::time::timeout(Duration::from_secs(2), capture_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured_tls, fake_tls);

    // (e) Expired timestamp ClientInit -> spliced verbatim to decoy.
    let expired_wire = build_expired_client_init(&psk_key, CamouflageMode::Tls, "www.example.com");
    let mut exp_client = TcpStream::connect(srv_cap.tcp_addr).await.unwrap();
    exp_client.write_all(&expired_wire).await.unwrap();
    let captured_exp = tokio::time::timeout(Duration::from_secs(2), capture_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured_exp, expired_wire);

    // (b) None mode HTTP probe -> spliced to decoy HTTP server.
    let srv_none = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::None,
            tls_sni: "www.example.com".into(),
            fallback_addr: Some(decoy_http.to_string()),
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 32,
            max_idle_pool_sessions: 32,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let mut none_probe = TcpStream::connect(srv_none.tcp_addr).await.unwrap();
    none_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), none_probe.read(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp[..n]).contains("DECOY_HELLO"));

    // (g) SSRF guard blocks dialing loopback when allow_private_targets = false.
    let srv_strict = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: false,
            max_probe_tasks: 32,
            max_idle_pool_sessions: 32,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let strict_client = MirageTcpClient::new(
        srv_strict.tcp_addr,
        psk_key,
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    );
    assert!(
        strict_client
            .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
            .await
            .is_err(),
        "SSRF guard must block 127.0.0.1 when allow_private_targets=false"
    );

    srv_tls.shutdown().await;
    srv_cap.shutdown().await;
    srv_none.shutdown().await;
    srv_strict.shutdown().await;
}

fn build_expired_client_init(
    psk: &mirage::crypto::SecretKey,
    mode: CamouflageMode,
    sni: &str,
) -> Vec<u8> {
    let salt: [u8; 16] = random_bytes().unwrap();
    let mut body = vec![0u8; 64];
    fill_random(&mut body[..32]).unwrap();
    body[32] = 0x00; // TargetAddr::None
    fill_random(&mut body[33..]).unwrap();

    let mut hdr = [0u8; 32];
    hdr[0] = PROTOCOL_VERSION;
    hdr[1] = FLAG_TCP_STREAM;
    let old_ts = unix_now().saturating_sub(180);
    hdr[2..10].copy_from_slice(&old_ts.to_be_bytes());
    hdr[10..12].copy_from_slice(&(body.len() as u16).to_be_bytes());
    hdr[12..14].copy_from_slice(&31u16.to_be_bytes());
    hdr[14] = mirage::crypto::CIPHER_BIT_AES_256_GCM | mirage::crypto::CIPHER_BIT_CHACHA20_POLY1305;
    hdr[15] = mirage::crypto::CipherSuite::Aes256Gcm as u8;
    fill_random(&mut hdr[16..]).unwrap();

    let (prefix, aad) = prepare_client_camouflage_aad(mode, sni).unwrap();
    let hk = derive_tcp_client_hdr_key(psk, &salt);
    let bk = derive_tcp_client_body_key(psk, &salt);
    let enc_hdr = aead_encrypt(&hk, &seq_to_nonce(0), &aad, &hdr).unwrap();
    let mut baad = Vec::new();
    baad.extend_from_slice(&salt);
    baad.extend_from_slice(&enc_hdr);
    let enc_body = aead_encrypt(&bk, &seq_to_nonce(1), &baad, &body).unwrap();
    let mut inner = Vec::new();
    inner.extend_from_slice(&salt);
    inner.extend_from_slice(&enc_hdr);
    inner.extend_from_slice(&enc_body);
    wrap_client_init(mode, &inner, &prefix, sni).unwrap()
}

#[test]
fn mirage_uri_export_and_import_round_trip() {
    let psk = generate_psk().unwrap();
    let cfg = ClientConfig {
        server_tcp: "203.0.113.10:443".into(),
        server_udp: Some("203.0.113.10:8443".into()),
        multi_port: None,
        ports: None,
        hop_interval_secs: None,
        psk: psk.clone(),
        camouflage: CamouflageMode::Tls,
        tls_sni: "cdn.example.com".into(),
        udp_mode: UdpMode::Auto,
        transport: mirage::config::TransportMode::Tcp,
        up_mbps: 20,
        down_mbps: 50,
        fec: mirage::config::FecMode::Auto,
        max_clock_skew_secs: 60,
        cipher: CipherPreference::Auto,
        shaping_profile: None,
        shaping: fast_shaping(),
        tun: Default::default(),
        pool: PoolConfig::default(),
        mux: MuxConfig::default(),
        tailscale: mirage::config::TailscaleConfig::default(),
    };

    let uri = export_uri(&cfg).unwrap();
    assert!(uri.starts_with("mirage://"));
    let parsed = MirageUri::parse(&uri).unwrap();
    assert_eq!(parsed.psk, psk);
    assert_eq!(parsed.host, "203.0.113.10");
    assert_eq!(parsed.tcp_port, 443);
    assert_eq!(parsed.udp_port, 8443);
    let imported = parsed.into_client_config();
    imported.validate().unwrap();
    assert_eq!(imported.server_tcp, "203.0.113.10:443");
    assert_eq!(imported.server_udp.as_deref(), Some("203.0.113.10:8443"));

    let sb = export_sing_box(&cfg).unwrap();
    assert!(!sb.to_ascii_lowercase().contains("socks"));
    let parsed_json: serde_json::Value = serde_json::from_str(&sb).unwrap();
    assert_eq!(parsed_json["outbounds"][0]["type"], "mirage");
    assert_eq!(parsed_json["outbounds"][0]["udp_port"], 8443);

    let mh = export_mihomo(&cfg).unwrap();
    assert!(!mh.to_ascii_lowercase().contains("socks"));
    assert!(mh.contains("type: mirage"));
    assert!(mh.contains("udp-port: 8443"));
}

#[tokio::test]
async fn tcp_abrupt_reset_does_not_hang() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = eof_tx.send(());
                        break;
                    }
                    Ok(_) => {}
                }
            }
        }
    });

    let psk = generate_psk().unwrap();
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::new(decode_psk(&psk).unwrap()),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));

    let (client_end, proxy_end) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(async move {
        let _ = tcp_client
            .proxy_bidirectional(proxy_end, TargetAddr::from_socket_addr(target_addr))
            .await;
    });

    let mut c = client_end;
    c.write_all(b"partial-data").await.unwrap();
    drop(c); // Abrupt drop without orderly close.

    tokio::time::timeout(Duration::from_secs(2), eof_rx)
        .await
        .expect("server must propagate abrupt client drop promptly")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), proxy_task)
        .await
        .expect("proxy task must terminate promptly")
        .unwrap();
    srv.shutdown().await;
}

#[tokio::test]
async fn udp_auto_failover_resists_replayed_s2c_packets() {
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    // Relay UDP socket between client and server so we can capture 1 genuine S2C packet,
    // then blackhole native UDP while replaying that stale S2C packet.
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let drop_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (captured_tx, mut captured_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(4);

    let r_in = Arc::clone(&relay);
    let r_drop = Arc::clone(&drop_mode);
    let srv_udp = srv.udp_addr;
    let client_outer = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));
    let co_w = Arc::clone(&client_outer);
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let u_send = Arc::clone(&upstream);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = r_in.recv_from(&mut buf).await {
            *co_w.write().await = Some(peer);
            if !r_drop.load(Ordering::Relaxed) {
                let _ = u_send.send_to(&buf[..n], srv_udp).await;
            }
        }
    });
    let r_out = Arc::clone(&relay);
    let u_recv = Arc::clone(&upstream);
    let co_r = Arc::clone(&client_outer);
    let d_out = Arc::clone(&drop_mode);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, _)) = u_recv.recv_from(&mut buf).await {
            if let Some(peer) = *co_r.read().await
                && !d_out.load(Ordering::Relaxed)
            {
                let _ = captured_tx.send((peer, buf[..n].to_vec())).await;
                let _ = r_out.send_to(&buf[..n], peer).await;
            }
        }
    });

    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));
    let shutdown = CancellationToken::new();
    let udp_auto = MirageUdpClient::with_failover(
        relay_addr,
        psk_key,
        UdpMode::Auto,
        60,
        fast_shaping(),
        None,
        tcp_client,
        None,
        None,
        3,
        Duration::from_millis(200),
        Duration::from_secs(60),
        shutdown.clone(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel::<UdpReply>(16);
    let local_ep: SocketAddr = "127.0.0.1:43000".parse().unwrap();

    // 1 genuine packet succeeds and gives us a real S2C packet to replay.
    udp_auto
        .send_datagram(1, local_ep, TargetAddr::from_socket_addr(udp_echo), b"ok1", &tx)
        .await
        .unwrap();
    let r1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.payload, b"ok1");
    let (peer_addr, stale_s2c) = captured_rx.recv().await.unwrap();

    // Blackhole native UDP and inject the stale S2C packet before each attempt.
    drop_mode.store(true, Ordering::Relaxed);
    for i in 0..3 {
        let _ = relay.send_to(&stale_s2c, peer_addr).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        udp_auto
            .send_datagram(
                1,
                local_ep,
                TargetAddr::from_socket_addr(udp_echo),
                format!("after-replay-{i}").as_bytes(),
                &tx,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let r2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r2.payload, b"after-replay-2");
    assert_eq!(
        udp_auto.active_transport().await,
        ActiveUdpTransport::OverTcp,
        "replayed S2C packets must not suppress failover"
    );

    shutdown.cancel();
    srv.shutdown().await;
}

#[tokio::test]
async fn concurrent_tcp_and_udp_stress() {
    let (tcp_echo, _) = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 64,
            max_idle_pool_sessions: 64,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));
    let shutdown = CancellationToken::new();
    let udp_client = MirageUdpClient::new(
        srv.udp_addr,
        psk_key,
        UdpMode::Native,
        60,
        fast_shaping(),
        None,
        Arc::clone(&tcp_client),
        None,
        None,
        shutdown.clone(),
    )
    .unwrap();

    let mut handles = Vec::new();
    for i in 0..20usize {
        let tc = Arc::clone(&tcp_client);
        handles.push(tokio::spawn(async move {
            let data: Vec<u8> = (0..65536).map(|j| ((i + j) % 253) as u8).collect();
            let (mut r, mut w) = tc
                .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(tcp_echo))
                .await
                .unwrap();
            let send_data = data.clone();
            let wt = tokio::spawn(async move {
                w.write_data_shaped(&send_data).await.unwrap();
                w.write_close().await.unwrap();
            });
            let mut got = Vec::with_capacity(data.len());
            while let Some((ft, chunk)) = r.read_frame().await.unwrap() {
                assert_eq!(ft, FrameType::Data);
                got.extend_from_slice(&chunk);
            }
            wt.await.unwrap();
            assert_eq!(got, data);
        }));
    }

    for i in 0..20u16 {
        let uc = Arc::clone(&udp_client);
        handles.push(tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel::<UdpReply>(16);
            let local = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 50000 + i);
            for seq in 0..5u8 {
                let msg = format!("u-{i}-{seq}").into_bytes();
                uc.send_datagram(0, local, TargetAddr::from_socket_addr(udp_echo), &msg, &tx)
                    .await
                    .unwrap();
            }
            let mut count = 0usize;
            while count < 5 {
                let rep = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(rep.payload.starts_with(format!("u-{i}-").as_bytes()));
                count += 1;
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    shutdown.cancel();
    srv.shutdown().await;
}

#[tokio::test]
async fn udp_large_datagram_oversized_uot_isolation_and_dns_override() {
    let udp_echo = spawn_udp_echo_server().await;
    let udp_other = spawn_udp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));

    let large_payload: Vec<u8> = (0..4000usize).map(|i| (i % 251) as u8).collect();
    let shutdown = CancellationToken::new();

    // 1. Large 4000B EDNS0-style datagram over Native UDP + non-blocking full reply channel isolation.
    let tun_peer = std::net::Ipv4Addr::new(10, 88, 0, 1);
    let udp_native = MirageUdpClient::new(
        srv.udp_addr,
        Arc::clone(&psk_key),
        UdpMode::Native,
        60,
        fast_shaping(),
        None,
        Arc::clone(&tcp_client),
        Some(tun_peer),
        Some(udp_echo),
        shutdown.clone(),
    )
    .unwrap();
    let (tx_full, mut rx_full) = mpsc::channel::<UdpReply>(1);
    let scope_blocked = udp_native.alloc_scope_id();
    let scope_healthy = udp_native.alloc_scope_id();
    let (tx_ok, mut rx_ok) = mpsc::channel::<UdpReply>(8);

    // Fill scope_blocked's channel (capacity 1) without draining it.
    tx_full
        .send(UdpReply {
            payload: b"fill".to_vec(),
            remote: udp_echo,
            local: "127.0.0.1:44000".parse().unwrap(),
        })
        .await
        .unwrap();
    udp_native
        .send_datagram(
            scope_blocked,
            "127.0.0.1:44000".parse().unwrap(),
            TargetAddr::from_socket_addr(udp_echo),
            b"dropped-when-full",
            &tx_full,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Healthy scope must still receive the 4000B reply immediately without head-of-line blocking.
    udp_native
        .send_datagram(
            scope_healthy,
            "127.0.0.1:44001".parse().unwrap(),
            TargetAddr::from_socket_addr(udp_echo),
            &large_payload,
            &tx_ok,
        )
        .await
        .unwrap();
    let rep_native = tokio::time::timeout(Duration::from_secs(3), rx_ok.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rep_native.payload, large_payload);
    assert_eq!(rx_full.recv().await.unwrap().payload, b"fill");

    // 2. dns_override must rewrite ONLY replies from udp_echo, not replies from udp_other.
    let (tx_dns, mut rx_dns) = mpsc::channel::<UdpReply>(8);
    let local_dns: SocketAddr = "127.0.0.1:44002".parse().unwrap();
    udp_native
        .send_datagram(
            0,
            local_dns,
            TargetAddr::V4(tun_peer, 53),
            b"dns-q",
            &tx_dns,
        )
        .await
        .unwrap();
    let dns_rep = tokio::time::timeout(Duration::from_secs(3), rx_dns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dns_rep.remote, SocketAddr::new(tun_peer.into(), 53));

    udp_native
        .send_datagram(
            0,
            local_dns,
            TargetAddr::from_socket_addr(udp_other),
            b"other-udp",
            &tx_dns,
        )
        .await
        .unwrap();
    let other_rep = tokio::time::timeout(Duration::from_secs(3), rx_dns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other_rep.remote, udp_other);

    // 3. Large 4000B datagram over UoT + oversized (>16384B) rejected without killing tunnel.
    let udp_uot = MirageUdpClient::new(
        srv.udp_addr,
        psk_key,
        UdpMode::OverTcp,
        60,
        fast_shaping(),
        None,
        tcp_client,
        None,
        None,
        shutdown.clone(),
    )
    .unwrap();
    let (tx_uot, mut rx_uot) = mpsc::channel::<UdpReply>(8);
    let oversized = vec![0xabu8; 17000];
    assert!(
        udp_uot
            .send_datagram(
                1,
                "127.0.0.1:45000".parse().unwrap(),
                TargetAddr::from_socket_addr(udp_echo),
                &oversized,
                &tx_uot,
            )
            .await
            .is_err(),
        "oversized UoT datagram must be rejected"
    );
    udp_uot
        .send_datagram(
            1,
            "127.0.0.1:45000".parse().unwrap(),
            TargetAddr::from_socket_addr(udp_echo),
            &large_payload,
            &tx_uot,
        )
        .await
        .unwrap();
    let rep_uot = tokio::time::timeout(Duration::from_secs(3), rx_uot.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rep_uot.payload, large_payload);

    shutdown.cancel();
    srv.shutdown().await;
}

#[tokio::test]
async fn cipher_negotiation_and_mismatch_rejection() {
    let (echo_addr, echo_conns) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    let srv_auto = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // Auto <-> Auto selects Aes256Gcm when hardware AES is present.
    let expected_auto = if mirage::crypto::has_hardware_aes() {
        mirage::crypto::CipherSuite::Aes256Gcm
    } else {
        mirage::crypto::CipherSuite::ChaCha20Poly1305
    };
    let c_auto = MirageTcpClient::new(
        srv_auto.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    );
    let (mut r, mut w) = c_auto
        .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    assert_eq!(r.cipher(), expected_auto);
    assert_eq!(w.cipher(), expected_auto);
    w.write_data_shaped(b"auto-cipher").await.unwrap();
    w.write_close().await.unwrap();
    let mut got = Vec::new();
    while let Some((_, chunk)) = r.read_frame().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"auto-cipher");

    // Pinned ChaCha20Poly1305 client <-> Auto server negotiates ChaCha20Poly1305.
    let c_chacha = MirageTcpClient::new(
        srv_auto.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    )
    .with_cipher(CipherPreference::ChaCha20Poly1305);
    let (mut r2, mut w2) = c_chacha
        .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    assert_eq!(r2.cipher(), mirage::crypto::CipherSuite::ChaCha20Poly1305);
    w2.write_data_shaped(b"chacha-cipher").await.unwrap();
    w2.write_close().await.unwrap();
    got.clear();
    while let Some((_, chunk)) = r2.read_frame().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"chacha-cipher");
    srv_auto.shutdown().await;

    // Incompatible pinned Aes256Gcm client <-> pinned ChaCha20Poly1305 server fails cleanly.
    let srv_chacha = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::ChaCha20Poly1305,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let before_mismatch = echo_conns.load(Ordering::Relaxed);
    let c_aes = MirageTcpClient::new(
        srv_chacha.tcp_addr,
        psk_key,
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    )
    .with_cipher(CipherPreference::Aes256Gcm);
    assert!(
        c_aes
            .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        echo_conns.load(Ordering::Relaxed),
        before_mismatch,
        "cipher mismatch must fail before dialing upstream target"
    );
    srv_chacha.shutdown().await;
}

#[tokio::test]
async fn udp_closed_port_econnrefused_does_not_fail_send() {
    let udp_echo = spawn_udp_echo_server().await;
    let closed_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_sock.local_addr().unwrap();
    drop(closed_sock);

    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));

    // Native mode must swallow repeated ECONNREFUSED on connected UDP sends.
    let s1 = CancellationToken::new();
    let udp_native = MirageUdpClient::new(
        closed_addr,
        Arc::clone(&psk_key),
        UdpMode::Native,
        60,
        fast_shaping(),
        None,
        Arc::clone(&tcp_client),
        None,
        None,
        s1.clone(),
    )
    .unwrap();
    let (tx1, _rx1) = mpsc::channel::<UdpReply>(8);
    let local1: SocketAddr = "127.0.0.1:47000".parse().unwrap();
    for i in 0..5 {
        udp_native
            .send_datagram(
                1,
                local1,
                TargetAddr::from_socket_addr(udp_echo),
                format!("closed-native-{i}").as_bytes(),
                &tx1,
            )
            .await
            .expect("Native send must not fail with ECONNREFUSED");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    s1.cancel();

    // Auto mode must not abort before failing over to UDP-over-TCP.
    let s2 = CancellationToken::new();
    let udp_auto = MirageUdpClient::with_failover(
        closed_addr,
        psk_key,
        UdpMode::Auto,
        60,
        fast_shaping(),
        None,
        tcp_client,
        None,
        None,
        2,
        Duration::from_millis(50),
        Duration::from_secs(60),
        s2.clone(),
    )
    .unwrap();
    let (tx2, mut rx2) = mpsc::channel::<UdpReply>(8);
    let local2: SocketAddr = "127.0.0.1:47001".parse().unwrap();
    for i in 0..3 {
        udp_auto
            .send_datagram(
                2,
                local2,
                TargetAddr::from_socket_addr(udp_echo),
                format!("closed-auto-{i}").as_bytes(),
                &tx2,
            )
            .await
            .expect("Auto send must not fail with ECONNREFUSED");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let reply = tokio::time::timeout(Duration::from_secs(3), rx2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload, b"closed-auto-2");
    assert_eq!(udp_auto.active_transport().await, ActiveUdpTransport::OverTcp);
    s2.cancel();
    srv.shutdown().await;
}

#[tokio::test]
#[ignore = "local throughput micro-benchmark"]
async fn bench_framing_throughput() {
    const TOTAL_BYTES: usize = 64 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;

    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };
    let chunk = vec![0x5au8; CHUNK_SIZE];
    for suite in [
        mirage::crypto::CipherSuite::Aes256Gcm,
        mirage::crypto::CipherSuite::ChaCha20Poly1305,
    ] {
        let data_key = mirage::crypto::SecretKey::from_bytes(random_bytes().unwrap());
        let len_key = mirage::crypto::SecretKey::from_bytes(random_bytes().unwrap());
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        let mut writer = mirage::protocol::MirageWriter::new(
            client_io,
            suite,
            data_key.clone(),
            len_key.clone(),
            CamouflageMode::Tls,
            &shaping,
        )
        .unwrap();
        let mut reader = mirage::protocol::MirageReader::new(
            server_io,
            suite,
            data_key,
            len_key,
            CamouflageMode::Tls,
        );

        let send_chunk = chunk.clone();
        let t0 = Instant::now();
        let wt = tokio::spawn(async move {
            let mut remaining = TOTAL_BYTES;
            while remaining > 0 {
                let n = remaining.min(CHUNK_SIZE);
                writer.write_data_shaped(&send_chunk[..n]).await.unwrap();
                remaining -= n;
            }
            writer.write_close().await.unwrap();
        });

        let mut received = 0usize;
        let mut frame_buf = Vec::new();
        while let Some(ftype) = reader.read_frame_into(&mut frame_buf).await.unwrap() {
            assert_eq!(ftype, FrameType::Data);
            received += frame_buf.len();
        }
        wt.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(received, TOTAL_BYTES);
        let mib = TOTAL_BYTES as f64 / (1024.0 * 1024.0);
        let mib_per_sec = mib / elapsed.as_secs_f64();
        eprintln!(
            "bench_framing_throughput [{suite:?}]: {mib:.1} MiB in {:.2} ms ({mib_per_sec:.1} MiB/s)",
            elapsed.as_secs_f64() * 1000.0
        );
    }
}

#[tokio::test]
async fn udp_auto_recovery_rotates_ephemeral_port() {
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 16,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let drop_mode = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let seen_ports = Arc::new(tokio::sync::Mutex::new(Vec::<u16>::new()));
    let client_outer = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

    let r_in = Arc::clone(&relay);
    let r_drop = Arc::clone(&drop_mode);
    let r_ports = Arc::clone(&seen_ports);
    let co_w = Arc::clone(&client_outer);
    let u_send = Arc::clone(&upstream);
    let srv_udp = srv.udp_addr;
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = r_in.recv_from(&mut buf).await {
            *co_w.write().await = Some(peer);
            r_ports.lock().await.push(peer.port());
            if !r_drop.load(Ordering::Relaxed) {
                let _ = u_send.send_to(&buf[..n], srv_udp).await;
            }
        }
    });
    let r_out = Arc::clone(&relay);
    let u_recv = Arc::clone(&upstream);
    let co_r = Arc::clone(&client_outer);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, _)) = u_recv.recv_from(&mut buf).await {
            if let Some(peer) = *co_r.read().await {
                let _ = r_out.send_to(&buf[..n], peer).await;
            }
        }
    });

    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    ));
    let shutdown = CancellationToken::new();
    let udp_auto = MirageUdpClient::with_failover(
        relay_addr,
        psk_key,
        UdpMode::Auto,
        60,
        fast_shaping(),
        None,
        tcp_client,
        None,
        None,
        2,
        Duration::from_millis(80),
        Duration::from_millis(120),
        shutdown.clone(),
    )
    .unwrap();
    let initial_port = udp_auto.native_local_addr().await.unwrap().port();
    let (tx, mut rx) = mpsc::channel::<UdpReply>(16);
    let local_ep: SocketAddr = "127.0.0.1:46000".parse().unwrap();

    // Fail over to OverTcp while relay drops native UDP.
    for i in 0..2 {
        udp_auto
            .send_datagram(1, local_ep, TargetAddr::from_socket_addr(udp_echo), format!("fail-{i}").as_bytes(), &tx)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(udp_auto.active_transport().await, ActiveUdpTransport::OverTcp);

    // Re-enable native UDP and wait past recovery interval so the probe rotates the source port.
    drop_mode.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(160)).await;
    udp_auto
        .send_datagram(1, local_ep, TargetAddr::from_socket_addr(udp_echo), b"recover-probe", &tx)
        .await
        .unwrap();
    let rep = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
    assert_eq!(rep.payload, b"recover-probe");
    let rotated_port = udp_auto.native_local_addr().await.unwrap().port();
    assert_ne!(
        rotated_port, initial_port,
        "native recovery probe must rotate ephemeral UDP source port"
    );
    let ports = seen_ports.lock().await;
    assert!(ports.contains(&initial_port) && ports.contains(&rotated_port));

    // Allow native reply to switch active transport back to Native.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(udp_auto.active_transport().await, ActiveUdpTransport::Native);

    shutdown.cancel();
    srv.shutdown().await;
}

#[tokio::test]
async fn pooled_tcp_warm_sessions_ssrf_and_idle_timeout() {
    let (echo_addr, echo_conns) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    // 1. Pooled warm session reuse + multiple sequential flows.
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 8,
            pool_idle_timeout_secs: 5,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let shutdown = CancellationToken::new();
    let client = MirageTcpClient::with_pool(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
        PoolConfig {
            min_idle: 2,
            idle_ttl_secs: 30,
        },
        shutdown.clone(),
    );
    // First call triggers fallback direct stream + lazy async pool pre-warm.
    for i in 0..4 {
        let msg = format!("pooled-msg-{i}").into_bytes();
        let (mut r, mut w) = client
            .open_stream(FLAG_TCP_STREAM, TargetAddr::from_socket_addr(echo_addr))
            .await
            .unwrap();
        w.write_data_shaped(&msg).await.unwrap();
        w.write_close().await.unwrap();
        let mut got = Vec::new();
        while let Some((ft, data)) = r.read_frame().await.unwrap() {
            assert_eq!(ft, FrameType::Data);
            got.extend_from_slice(&data);
        }
        assert_eq!(got, msg);
        if i == 0 {
            // Wait for lazy jittered refill (100..=600 ms) to warm 2 idle sessions.
            let deadline = Instant::now() + Duration::from_secs(2);
            while client.pool_idle_len().await < 2 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(client.pool_idle_len().await >= 1, "pool should pre-warm after first flow");
        }
    }
    assert_eq!(echo_conns.load(Ordering::Relaxed), 4);

    // 2. Verify server enforces SSRF guard on FrameType::Connect for pooled sessions.
    let srv_strict = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: false,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 5,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let strict_client = MirageTcpClient::new(
        srv_strict.tcp_addr,
        psk_key,
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    );
    let (mut sr, mut sw) = strict_client
        .open_stream(mirage::protocol::FLAG_POOLED_TCP, TargetAddr::None)
        .await
        .unwrap();
    sw.write_connect(&TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    sw.write_data_shaped(b"blocked").await.unwrap();
    // Server must refuse dialing loopback and close stream without echoing data.
    let ssrf_res = tokio::time::timeout(Duration::from_secs(2), sr.read_frame())
        .await
        .expect("SSRF guard must close pooled stream promptly");
    assert!(
        !matches!(ssrf_res, Ok(Some(_))),
        "SSRF guard must not return any data frame on pooled stream targeting loopback: {ssrf_res:?}"
    );

    // 3. Idle pooled session receives Close after pool_idle_timeout_secs (5s).
    let (mut ir, _iw) = strict_client
        .open_stream(mirage::protocol::FLAG_POOLED_TCP, TargetAddr::None)
        .await
        .unwrap();
    let idle_res = tokio::time::timeout(Duration::from_secs(7), ir.read_frame())
        .await
        .expect("server must close idle pooled session");
    assert!(idle_res.unwrap().is_none());

    shutdown.cancel();
    srv.shutdown().await;
    srv_strict.shutdown().await;
}

#[test]
fn example_client_toml_parses_and_validates() {
    let cfg = ClientConfig::load("examples/client.toml").expect("examples/client.toml must be valid");
    assert_eq!(cfg.shaping_profile, Some(ShapingProfile::Balanced));
    assert_eq!(cfg.mux.max_conns, 0);
    assert_eq!(cfg.mux.max_streams, 32);
    assert_eq!(cfg.mux.max_lifetime_secs, 240);
    assert_eq!(cfg.mux.idle_timeout_secs, 90);
}

#[tokio::test]
async fn mux_multi_stream_window_update_ssrf_fin_drain_rotation_and_fallback() {
    use mirage::protocol::{
        FLAG_MUX, MUX_INITIAL_WINDOW, MirageReader, MirageWriter, build_client_init,
        encode_mux_data, encode_mux_open, encode_mux_stream_id, pump_mux_stream_with_idle_timeout,
        read_server_init,
    };

    let (echo_addr, echo_conns) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    // 1. Multi-stream over 1 mux TCP connection + >8 MiB flow-control window update (> 2x 4 MiB).
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 8,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 1,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let mux_shutdown = CancellationToken::new();
    let client_1 = MirageTcpClient::with_pool_mux_cipher_and_ports(
        srv.tcp_addr,
        Vec::new(),
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        CipherPreference::Auto,
        ShapingProfile::Fast.shaping_config(),
        None,
        PoolConfig::default(),
        MuxConfig {
            max_conns: 1,
            max_streams: 32,
            max_lifetime_secs: 240,
            idle_timeout_secs: 90,
        },
        mux_shutdown.clone(),
    );

    let mut handles = Vec::new();
    for i in 0..8usize {
        let c = Arc::clone(&client_1);
        handles.push(tokio::spawn(async move {
            let (mut app, proxy_end) = tokio::io::duplex(64 * 1024);
            let proxy_task = tokio::spawn(async move {
                c.proxy_bidirectional_with_shutdown(
                    proxy_end,
                    TargetAddr::from_socket_addr(echo_addr),
                    None,
                )
                .await
            });
            let payload = format!("mux-stream-{i}-payload").repeat(128).into_bytes();
            app.write_all(&payload).await.unwrap();
            app.shutdown().await.unwrap();
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.unwrap();
            let proxy_res = proxy_task.await.unwrap();
            assert_eq!(got, payload, "stream {i} proxy_res={proxy_res:?}");
            proxy_res.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(client_1.mux_conn_count().await, 1);
    assert_eq!(echo_conns.load(Ordering::Relaxed), 8);

    // >8 MiB transfer exercises MuxWindowUpdate refills across 4 MiB initial window (1 MiB step).
    {
        let (mut app, proxy_end) = tokio::io::duplex(128 * 1024);
        let c = Arc::clone(&client_1);
        let proxy_task = tokio::spawn(async move {
            c.proxy_bidirectional_with_shutdown(
                proxy_end,
                TargetAddr::from_socket_addr(echo_addr),
                None,
            )
            .await
        });
        let big_len = (MUX_INITIAL_WINDOW as usize) * 2 + 65_536;
        let big: Vec<u8> = (0..big_len).map(|i| (i % 253) as u8).collect();
        let big_send = big.clone();
        let writer = tokio::spawn(async move {
            app.write_all(&big_send).await.unwrap();
            app.shutdown().await.unwrap();
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.unwrap();
            got
        });
        let got = tokio::time::timeout(Duration::from_secs(15), writer)
            .await
            .expect(">8 MiB mux transfer must not stall on flow control window")
            .unwrap();
        assert_eq!(got.len(), big.len());
        assert_eq!(got, big);
        proxy_task.await.unwrap().unwrap();
    }

    // 2. Fallback: srv has max_mux_sessions = 1 (already occupied by client_1).
    // A second client with mux enabled must transparently fall back to direct TCP.
    let fallback_shutdown = CancellationToken::new();
    let client_fallback = MirageTcpClient::with_pool_mux_cipher_and_ports(
        srv.tcp_addr,
        Vec::new(),
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        CipherPreference::Auto,
        ShapingProfile::Fast.shaping_config(),
        None,
        PoolConfig::default(),
        MuxConfig {
            max_conns: 1,
            max_streams: 32,
            max_lifetime_secs: 240,
            idle_timeout_secs: 90,
        },
        fallback_shutdown.clone(),
    );
    {
        let (mut app, proxy_end) = tokio::io::duplex(16 * 1024);
        let c = Arc::clone(&client_fallback);
        let task = tokio::spawn(async move {
            c.proxy_bidirectional_with_shutdown(
                proxy_end,
                TargetAddr::from_socket_addr(echo_addr),
                None,
            )
            .await
        });
        app.write_all(b"fallback-after-mux-limit").await.unwrap();
        app.shutdown().await.unwrap();
        let mut got = Vec::new();
        app.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"fallback-after-mux-limit");
        task.await.unwrap().unwrap();
    }
    mux_shutdown.cancel();
    fallback_shutdown.cancel();
    srv.shutdown().await;

    // 3. Rotation across max_conns = 2 when max_streams = 1 (concurrent streams force 2 mux conns).
    let srv_rot = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 8,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 16,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let rot_shutdown = CancellationToken::new();
    let client_rot = MirageTcpClient::with_pool_mux_cipher_and_ports(
        srv_rot.tcp_addr,
        Vec::new(),
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        CipherPreference::Auto,
        ShapingProfile::Fast.shaping_config(),
        None,
        PoolConfig::default(),
        MuxConfig {
            max_conns: 2,
            max_streams: 1,
            max_lifetime_secs: 240,
            idle_timeout_secs: 90,
        },
        rot_shutdown.clone(),
    );
    let s1 = client_rot
        .open_mux_stream(TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    let s2 = client_rot
        .open_mux_stream(TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    assert_eq!(client_rot.mux_conn_count().await, 2);
    // Outer Chaff keepalive + 0-RTT optimistic data both work cleanly across rotated conns.
    s1.write_all(b"conn-one").await.unwrap();
    s2.write_all(b"conn-two").await.unwrap();
    s1.close_write().await;
    s2.close_write().await;
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let n1 = s1.read(&mut b1).await.unwrap();
    let n2 = s2.read(&mut b2).await.unwrap();
    assert_eq!(&b1[..n1], b"conn-one");
    assert_eq!(&b2[..n2], b"conn-two");
    drop(s1);
    drop(s2);

    // 4. MuxFin half-close idle drain test (shortened timeout).
    let s_drain = client_rot
        .open_mux_stream(TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    let (mut app, proxy_end) = tokio::io::duplex(4096);
    let drain_task = tokio::spawn(pump_mux_stream_with_idle_timeout(
        proxy_end,
        s_drain,
        None,
        Duration::from_millis(150),
    ));
    app.write_all(b"drain-ok").await.unwrap();
    app.shutdown().await.unwrap();
    let mut drain_got = Vec::new();
    app.read_to_end(&mut drain_got).await.unwrap();
    assert_eq!(drain_got, b"drain-ok");
    tokio::time::timeout(Duration::from_secs(2), drain_task)
        .await
        .expect("MuxFin drain must finish cleanly")
        .unwrap()
        .unwrap();
    rot_shutdown.cancel();
    srv_rot.shutdown().await;

    // 5. SSRF guard returns MuxReset (verified directly on wire) and keeps mux conn alive.
    let srv_strict = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: false,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 8,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let mut raw = TcpStream::connect(srv_strict.tcp_addr).await.unwrap();
    let (wire, c_state) = build_client_init(
        &psk_key,
        FLAG_MUX,
        &TargetAddr::None,
        CamouflageMode::Tls,
        "www.example.com",
        CipherPreference::Auto,
    )
    .unwrap();
    raw.write_all(&wire).await.unwrap();
    raw.flush().await.unwrap();
    let (mut rr, ww) = raw.into_split();
    let keys = read_server_init(&mut rr, c_state, &psk_key, CamouflageMode::Tls)
        .await
        .unwrap();
    let mut m_reader = MirageReader::new(
        rr,
        keys.cipher,
        keys.s2c_data,
        keys.s2c_len,
        CamouflageMode::Tls,
    );
    let mut m_writer = MirageWriter::new(
        ww,
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        CamouflageMode::Tls,
        &ShapingProfile::Fast.shaping_config(),
    )
    .unwrap();
    // Send outer Chaff keepalive + 0-RTT optimistic MuxOpen/MuxData/MuxFin to blocked loopback.
    m_writer.write_frame(FrameType::Chaff, &[0u8; 32]).await.unwrap();
    let open = encode_mux_open(1, &TargetAddr::from_socket_addr(echo_addr)).unwrap();
    m_writer.write_frame(FrameType::MuxOpen, &open).await.unwrap();
    let data = encode_mux_data(1, b"blocked-ssrf").unwrap();
    m_writer.write_frame(FrameType::MuxData, &data).await.unwrap();
    m_writer
        .write_frame(FrameType::MuxFin, &encode_mux_stream_id(1))
        .await
        .unwrap();
    let (ft, payload) = tokio::time::timeout(Duration::from_secs(2), m_reader.read_frame())
        .await
        .expect("server must respond promptly with MuxReset")
        .unwrap()
        .expect("must not close outer mux connection on single-stream SSRF denial");
    assert_eq!(ft, FrameType::MuxReset);
    assert_eq!(u32::from_be_bytes(payload.try_into().unwrap()), 1);

    // Confirm a second blocked stream also gets MuxReset on the SAME mux connection.
    let open2 = encode_mux_open(2, &TargetAddr::from_socket_addr(echo_addr)).unwrap();
    m_writer.write_frame(FrameType::MuxOpen, &open2).await.unwrap();
    let (ft2, payload2) = tokio::time::timeout(Duration::from_secs(2), m_reader.read_frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ft2, FrameType::MuxReset);
    assert_eq!(u32::from_be_bytes(payload2.try_into().unwrap()), 2);

    // Graceful outer Close.
    m_writer.write_close().await.unwrap();
    srv_strict.shutdown().await;
}

async fn spawn_lossy_udp_proxy(
    server_udp: SocketAddr,
    drop_pct: u64,
    delay_ms: u64,
) -> (
    SocketAddr,
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    CancellationToken,
) {
    let front_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let front_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = front_a.local_addr().unwrap();
    let addr_b = front_b.local_addr().unwrap();
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let last_front = Arc::new(tokio::sync::RwLock::new((Arc::clone(&front_a), None::<SocketAddr>)));
    let cancel = CancellationToken::new();

    let next_rand = |state: &mut u64| -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    };

    for (idx, (front, hits)) in [
        (Arc::clone(&front_a), Arc::clone(&hits_a)),
        (Arc::clone(&front_b), Arc::clone(&hits_b)),
    ]
    .into_iter()
    .enumerate()
    {
        let back_c = Arc::clone(&back);
        let lf = Arc::clone(&last_front);
        let tok = cancel.clone();
        tokio::spawn(async move {
            let mut rng = 0x9E37_79B9_7F4A_7C15u64
                ^ ((idx as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let mut buf = vec![0u8; 2048];
            let mut held: Option<Vec<u8>> = None;
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    res = front.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { break; };
                        hits.fetch_add(1, Ordering::Relaxed);
                        *lf.write().await = (Arc::clone(&front), Some(src));
                        let pkt = buf[..n].to_vec();
                        if next_rand(&mut rng) % 100 < drop_pct {
                            continue;
                        }
                        if let Some(prev) = held.take() {
                            let b2 = Arc::clone(&back_c);
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let _ = b2.send_to(&pkt, server_udp).await;
                                let _ = b2.send_to(&prev, server_udp).await;
                            });
                            continue;
                        }
                        if next_rand(&mut rng) % 20 == 0 {
                            held = Some(pkt);
                            continue;
                        }
                        let jitter = next_rand(&mut rng) % 16;
                        let b2 = Arc::clone(&back_c);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(delay_ms + jitter)).await;
                            let _ = b2.send_to(&pkt, server_udp).await;
                        });
                    }
                }
            }
        });
    }

    let tok_r = cancel.clone();
    let lf_r = Arc::clone(&last_front);
    tokio::spawn(async move {
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = tok_r.cancelled() => break,
                res = back.recv_from(&mut buf) => {
                    let Ok((n, _)) = res else { break; };
                    if next_rand(&mut rng) % 100 < drop_pct {
                        continue;
                    }
                    let (front, cli_opt) = lf_r.read().await.clone();
                    let Some(cli) = cli_opt else { continue; };
                    let pkt = buf[..n].to_vec();
                    let jitter = next_rand(&mut rng) % 16;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(delay_ms + jitter)).await;
                        let _ = front.send_to(&pkt, cli).await;
                    });
                }
            }
        }
    });

    (addr_a, addr_b, hits_a, hits_b, cancel)
}

#[tokio::test]
async fn rudp_lossy_multistream_porthop_and_auto_fallback() {
    use mirage::config::{FecMode, PortRange, TransportMode};
    use mirage::rudp::{MirageRudpClient, RudpClientConfig};

    let (echo_addr, _) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());

    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 8,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let srv_udp = srv.udp_addr;

    // 15% packet loss + 25-40ms simulated delay + occasional reordering across 2 proxy ports.
    let (proxy_a, proxy_b, hits_a, hits_b, proxy_cancel) =
        spawn_lossy_udp_proxy(srv_udp, 15, 25).await;
    let shut = CancellationToken::new();
    let rudp = MirageRudpClient::new(
        RudpClientConfig {
            server_udp: proxy_a,
            port_ranges: vec![
                PortRange {
                    start: proxy_a.port(),
                    end: proxy_a.port(),
                },
                PortRange {
                    start: proxy_b.port(),
                    end: proxy_b.port(),
                },
            ],
            hop_interval: Duration::from_secs(60),
            psk: Arc::clone(&psk_key),
            cipher_pref: CipherPreference::Auto,
            max_clock_skew_secs: 60,
            up_mbps: 50,
            down_mbps: 50,
            fec: FecMode::Auto,
            shaping: fast_shaping(),
            outbound_iface: None,
        },
        shut.clone(),
    );

    let sess = tokio::time::timeout(Duration::from_secs(10), rudp.get_or_connect())
        .await
        .expect("RUDP handshake timed out over lossy UDP")
        .unwrap();

    // 1. 2 MiB byte-for-byte echo transfer over 15% loss with mid-transfer UDP port hops.
    let big: Vec<u8> = (0..(2 * 1024 * 1024))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let mut s = sess.open_stream(TargetAddr::from_socket_addr(echo_addr)).unwrap();
    let send_data = big.clone();
    let writer = tokio::spawn(async move {
        let mid = send_data.len() / 2;
        s.write_all(&send_data[..mid]).await.unwrap();
        s.write_all(&send_data[mid..]).await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::with_capacity(send_data.len());
        s.read_to_end(&mut out).await.unwrap();
        out
    });
    // Trigger several hops so both proxy_a and proxy_b carry traffic mid-transfer.
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        sess.notify_port_hop();
    }
    let got = tokio::time::timeout(Duration::from_secs(45), writer)
        .await
        .expect("2 MiB lossy RUDP transfer timed out")
        .unwrap();
    assert_eq!(got.len(), big.len());
    assert_eq!(got, big, "2 MiB payload mismatch over 15% lossy RUDP");
    for _ in 0..32 {
        if hits_a.load(Ordering::Relaxed) > 0 && hits_b.load(Ordering::Relaxed) > 0 {
            break;
        }
        sess.notify_port_hop();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        hits_a.load(Ordering::Relaxed) > 0 && hits_b.load(Ordering::Relaxed) > 0,
        "expected hops across both ports: a={} b={}",
        hits_a.load(Ordering::Relaxed),
        hits_b.load(Ordering::Relaxed)
    );

    // 2. 4 concurrent streams completing independently without deadlock.
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let sess_c = Arc::clone(&sess);
        let data: Vec<u8> = (0..(128 * 1024))
            .map(|j| ((j + i as usize * 17) % 251) as u8)
            .collect();
        handles.push(tokio::spawn(async move {
            let mut st = sess_c
                .open_stream(TargetAddr::from_socket_addr(echo_addr))
                .unwrap();
            let (mut r, mut w) = tokio::io::split(st);
            let d2 = data.clone();
            let wt = tokio::spawn(async move {
                w.write_all(&d2).await.unwrap();
                w.shutdown().await.unwrap();
                w
            });
            let mut buf = Vec::with_capacity(data.len());
            r.read_to_end(&mut buf).await.unwrap();
            let w = wt.await.unwrap();
            st = r.unsplit(w);
            drop(st);
            assert_eq!(buf, data, "stream {i} mismatch");
        }));
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("concurrent RUDP streams timed out");

    shut.cancel();
    proxy_cancel.cancel();
    srv.shutdown().await;

    // 3. SSRF rejection returns STREAM_RESET when allow_private_targets = false.
    let srv_strict = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: false,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 8,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let strict_shut = CancellationToken::new();
    let strict_rudp = MirageRudpClient::new(
        RudpClientConfig {
            server_udp: srv_strict.udp_addr,
            port_ranges: Vec::new(),
            hop_interval: Duration::from_secs(30),
            psk: Arc::clone(&psk_key),
            cipher_pref: CipherPreference::Auto,
            max_clock_skew_secs: 60,
            up_mbps: 20,
            down_mbps: 20,
            fec: FecMode::Auto,
            shaping: fast_shaping(),
            outbound_iface: None,
        },
        strict_shut.clone(),
    );
    let mut blocked = strict_rudp
        .open_stream(TargetAddr::from_socket_addr(echo_addr))
        .await
        .unwrap();
    blocked.write_all(b"blocked").await.unwrap();
    let mut rbuf = [0u8; 32];
    let res = tokio::time::timeout(Duration::from_secs(3), blocked.read(&mut rbuf))
        .await
        .expect("SSRF STREAM_RESET must arrive promptly");
    assert!(
        matches!(res, Ok(0) | Err(_)),
        "SSRF loopback target must be reset, got {res:?}"
    );
    strict_shut.cancel();

    // 4. transport = "auto" falls back cleanly to TCP when UDP is blackholed.
    let dead_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_udp.local_addr().unwrap().port();
    drop(dead_udp);
    let srv_auto = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 8,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let auto_shut = CancellationToken::new();
    let auto_rudp = MirageRudpClient::new(
        RudpClientConfig {
            server_udp: format!("127.0.0.1:{dead_port}").parse().unwrap(),
            port_ranges: Vec::new(),
            hop_interval: Duration::from_secs(30),
            psk: Arc::clone(&psk_key),
            cipher_pref: CipherPreference::Auto,
            max_clock_skew_secs: 60,
            up_mbps: 20,
            down_mbps: 20,
            fec: FecMode::Auto,
            shaping: fast_shaping(),
            outbound_iface: None,
        },
        auto_shut.clone(),
    );
    let tcp_client = MirageTcpClient::new(
        srv_auto.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    )
    .with_rudp(auto_rudp, TransportMode::Auto);
    let (mut cli_io, srv_io) = tokio::io::duplex(16 * 1024);
    let proxy_task = tokio::spawn(async move {
        tcp_client
            .proxy_bidirectional_with_shutdown(
                srv_io,
                TargetAddr::from_socket_addr(echo_addr),
                Some(CancellationToken::new()),
            )
            .await
    });
    let msg = b"auto-fallback-over-tcp";
    cli_io.write_all(msg).await.unwrap();
    cli_io.shutdown().await.unwrap();
    let mut got_fb = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), cli_io.read_to_end(&mut got_fb))
        .await
        .expect("auto fallback to TCP timed out")
        .unwrap();
    assert_eq!(got_fb, msg);
    let _ = proxy_task.await.unwrap();
    auto_shut.cancel();
    srv_auto.shutdown().await;
    srv_strict.shutdown().await;
}

#[tokio::test]
async fn rudp_auto_tcp_first_stutter_promotes_to_rudp() {
    use mirage::config::{FecMode, TransportMode};
    use mirage::rudp::{AutoTransport, AutoTransportConfig, MirageRudpClient, RudpClientConfig};

    let (echo_addr, _) = spawn_tcp_echo_server().await;
    let psk = generate_psk().unwrap();
    let psk_key = Arc::new(decode_psk(&psk).unwrap());
    let srv = start_server(
        ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 16,
            max_idle_pool_sessions: 4,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 8,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: Some(ShapingProfile::Fast),
            shaping: fast_shaping(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // Throttled TCP proxy (~120 KiB/s S->C) forwarding to srv.tcp_addr.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let throttled_addr = listener.local_addr().unwrap();
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&tcp_hits);
    let real_tcp = srv.tcp_addr;
    let proxy_tok = CancellationToken::new();
    let pt_c = proxy_tok.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = pt_c.cancelled() => break,
                res = listener.accept() => {
                    let Ok((cli, _)) = res else { break; };
                    hits_c.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let Ok(up) = TcpStream::connect(real_tcp).await else { return; };
                        let (mut cr, mut cw) = cli.into_split();
                        let (mut ur, mut uw) = up.into_split();
                        tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut cr, &mut uw).await;
                        });
                        let mut buf = vec![0u8; 16 * 1024];
                        while let Ok(n) = ur.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(130)).await;
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    let shut = CancellationToken::new();
    let rudp = MirageRudpClient::new(
        RudpClientConfig {
            server_udp: srv.udp_addr,
            port_ranges: Vec::new(),
            hop_interval: Duration::from_secs(30),
            psk: Arc::clone(&psk_key),
            cipher_pref: CipherPreference::Auto,
            max_clock_skew_secs: 60,
            up_mbps: 50,
            down_mbps: 50,
            fec: FecMode::Auto,
            shaping: fast_shaping(),
            outbound_iface: None,
        },
        shut.clone(),
    );
    let auto = Arc::new(AutoTransport::new(AutoTransportConfig {
        bulk_window_dur: Duration::from_millis(400),
        bulk_min_bytes: 32 * 1024,
        bulk_win_min_bytes: 16 * 1024,
        bulk_win_min_reads: 2,
        ..Default::default()
    }));
    let tcp_client = MirageTcpClient::new(
        throttled_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        fast_shaping(),
        None,
    )
    .with_auto_transport(Arc::clone(&auto))
    .with_rudp(Arc::clone(&rudp), TransportMode::Auto);

    assert!(!auto.is_rudp(), "auto mode must start TCP-first");

    // Stream 1 hits throttled TCP and promotes auto -> RUDP.
    let p1 = vec![0x41u8; 240 * 1024];
    let (mut c1, s1) = tokio::io::duplex(32 * 1024);
    let tc1 = Arc::new(tcp_client);
    let tc_run1 = Arc::clone(&tc1);
    let task1 = tokio::spawn(async move {
        tc_run1
            .proxy_bidirectional_with_shutdown(s1, TargetAddr::from_socket_addr(echo_addr), None)
            .await
    });
    let p1_w = p1.clone();
    let w1 = tokio::spawn(async move {
        c1.write_all(&p1_w).await.unwrap();
        c1.shutdown().await.unwrap();
        let mut out = Vec::new();
        c1.read_to_end(&mut out).await.unwrap();
        out
    });
    let got1 = tokio::time::timeout(Duration::from_secs(20), w1)
        .await
        .expect("stream 1 timed out")
        .unwrap();
    let _ = task1.await.unwrap();
    assert_eq!(got1, p1);
    assert!(auto.is_rudp(), "throttled TCP stream 1 must promote to RUDP");
    let hits_after_1 = tcp_hits.load(Ordering::Relaxed);
    assert!(hits_after_1 > 0);

    // Stream 2 automatically routes over RUDP without hitting the TCP proxy.
    let p2 = vec![0x42u8; 256 * 1024];
    let (mut c2, s2) = tokio::io::duplex(32 * 1024);
    let tc_run2 = Arc::clone(&tc1);
    let task2 = tokio::spawn(async move {
        tc_run2
            .proxy_bidirectional_with_shutdown(s2, TargetAddr::from_socket_addr(echo_addr), None)
            .await
    });
    let p2_w = p2.clone();
    let w2 = tokio::spawn(async move {
        c2.write_all(&p2_w).await.unwrap();
        c2.shutdown().await.unwrap();
        let mut out = Vec::new();
        c2.read_to_end(&mut out).await.unwrap();
        out
    });
    let got2 = tokio::time::timeout(Duration::from_secs(15), w2)
        .await
        .expect("stream 2 over RUDP timed out")
        .unwrap();
    let _ = task2.await.unwrap();
    assert_eq!(got2, p2);
    assert_eq!(
        tcp_hits.load(Ordering::Relaxed),
        hits_after_1,
        "stream 2 must bypass TCP proxy after RUDP promotion"
    );

    proxy_tok.cancel();
    shut.cancel();
    srv.shutdown().await;
}
