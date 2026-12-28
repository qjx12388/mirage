use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use netstack_smoltcp::smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use netstack_smoltcp::smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use netstack_smoltcp::smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpBuf};
use netstack_smoltcp::smoltcp::time::Instant as SmolInstant;
use netstack_smoltcp::smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use mirage::client::netstack::run_netstack_bridge;
use mirage::client::tcp::MirageTcpClient;
use mirage::client::udp::MirageUdpClient;
use mirage::config::{
    CamouflageMode, CipherPreference, ServerConfig, ShapingConfig, UdpMode, decode_psk,
    generate_psk,
};
use mirage::server::start_server;

struct VirtualDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
    mtu: usize,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: Vec::new(),
            mtu,
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push(buf);
        res
    }
}

impl Device for VirtualDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VecTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[tokio::test]
async fn rootless_virtual_tun_tcp_and_udp_dns_override() {
    // 1. Local echo targets (TCP and UDP).
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_echo_addr = udp_sock.local_addr().unwrap();
    let u_ref = Arc::clone(&udp_sock);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = u_ref.recv_from(&mut buf).await {
            let _ = u_ref.send_to(&buf[..n], peer).await;
        }
    });

    // 2. Live Mirage server (allow_private_targets = true for loopback echo).
    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };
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
            shaping: shaping.clone(),
            tailscale: mirage::config::TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // 3. Rootless netstack bridge wired over in-memory mpsc channels.
    let shutdown = CancellationToken::new();
    let tun_peer = Ipv4Addr::new(10, 88, 0, 1);
    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        shaping.clone(),
        None,
    ));
    let udp_client = MirageUdpClient::new(
        srv.udp_addr,
        psk_key,
        UdpMode::Native,
        60,
        shaping,
        None,
        Arc::clone(&tcp_client),
        Some(tun_peer),
        Some(udp_echo_addr), // rewrite 10.88.0.1:53 -> udp_echo_addr
        shutdown.clone(),
    )
    .unwrap();

    let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(256);
    let bridge_task = tokio::spawn(run_netstack_bridge(
        tun_in_rx,
        tun_out_tx,
        1400,
        HashSet::new(),
        Vec::new(),
        tcp_client,
        udp_client,
        shutdown.clone(),
    ));

    // 4. Test real IPv4/UDP packet + transparent DNS override (10.88.0.2:40000 -> 10.88.0.1:53).
    let dns_payload = b"\x12\x34\x01\x00\x00\x01dns-query-virtual-tun";
    let builder = PacketBuilder::ipv4([10, 88, 0, 2], [10, 88, 0, 1], 64).udp(40000, 53);
    let mut raw_udp = Vec::with_capacity(builder.size(dns_payload.len()));
    builder.write(&mut raw_udp, dns_payload).unwrap();
    tun_in_tx.send(raw_udp).await.unwrap();

    let reply_pkt = tokio::time::timeout(Duration::from_secs(3), tun_out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let sliced = SlicedPacket::from_ip(&reply_pkt).unwrap();
    let (src_ip, dst_ip) = match sliced.net.unwrap() {
        etherparse::NetSlice::Ipv4(v4) => (
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
        ),
        _ => panic!("expected IPv4 UDP reply"),
    };
    assert_eq!(src_ip, IpAddr::V4(tun_peer), "DNS override must restore tun_peer src");
    assert_eq!(dst_ip, IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)));
    let udp_slice = match sliced.transport.unwrap() {
        TransportSlice::Udp(u) => u,
        _ => panic!("expected UDP reply"),
    };
    assert_eq!(udp_slice.source_port(), 53);
    assert_eq!(udp_slice.destination_port(), 40000);
    assert_eq!(udp_slice.payload(), dns_payload);

    // 5. Test real IPv4 TCP 3-way handshake, payload echo, and close via virtual smoltcp stack.
    let mut vdev = VirtualDevice::new(1400);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut vdev, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 2), 24)).unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 88, 0, 1))
        .unwrap();

    let mut sockets = SocketSet::new(vec![]);
    let tcp_handle = sockets.add(TcpSocket::new(
        TcpBuf::new(vec![0; 16384]),
        TcpBuf::new(vec![0; 16384]),
    ));
    let dst_v4 = match tcp_echo_addr {
        SocketAddr::V4(v4) => v4,
        _ => panic!("expected IPv4"),
    };
    sockets
        .get_mut::<TcpSocket>(tcp_handle)
        .connect(
            iface.context(),
            (IpAddress::Ipv4(*dst_v4.ip()), dst_v4.port()),
            45001,
        )
        .unwrap();

    let message = b"virtual-tun-tcp-through-mirage-v1";
    let mut sent = false;
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    while tokio::time::Instant::now() < deadline {
        // Pump outgoing packets from virtual client -> netstack bridge.
        iface.poll(SmolInstant::now(), &mut vdev, &mut sockets);
        for pkt in vdev.tx_queue.drain(..) {
            tun_in_tx.send(pkt).await.unwrap();
        }
        // Pump incoming packets from netstack bridge -> virtual client.
        while let Ok(pkt) = tun_out_rx.try_recv() {
            vdev.rx_queue.push_back(pkt);
        }
        iface.poll(SmolInstant::now(), &mut vdev, &mut sockets);
        for pkt in vdev.tx_queue.drain(..) {
            tun_in_tx.send(pkt).await.unwrap();
        }

        let sock = sockets.get_mut::<TcpSocket>(tcp_handle);
        if !sent && sock.can_send() {
            let n = sock.send_slice(message).unwrap();
            assert_eq!(n, message.len());
            sent = true;
        }
        if sock.can_recv() {
            let mut tmp = [0u8; 256];
            let n = sock.recv_slice(&mut tmp).unwrap();
            received.extend_from_slice(&tmp[..n]);
            if received.len() == message.len() {
                sock.close();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(received, message, "virtual TUN TCP echo mismatch");

    shutdown.cancel();
    bridge_task.abort();
    srv.shutdown().await;
}

fn make_dns_wire_query(labels: &[&str]) -> Vec<u8> {
    let mut p = vec![
        0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for l in labels {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    p
}

async fn read_http_hdr(s: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await.unwrap();
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return buf;
        }
    }
}

async fn spawn_mock_tailscale_ipc(
    token: String,
    dialed: Arc<tokio::sync::Mutex<Vec<String>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let tok = token.clone();
            let dialed = Arc::clone(&dialed);
            tokio::spawn(async move {
                let hdr = read_http_hdr(&mut s).await;
                let text = String::from_utf8_lossy(&hdr);
                let mut lines = text.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut auth_ok = false;
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        if kl == "x-mirage-token" && v.trim() == tok {
                            auth_ok = true;
                        } else if kl == "content-length" {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    s.read_exact(&mut body).await.unwrap();
                }
                if !auth_ok {
                    let _ = s
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                if req_line.starts_with("GET /v1/status ") {
                    let payload = serde_json::json!({
                        "backend_state": "Running",
                        "self_ips": ["100.64.0.10"],
                        "magic_dns_suffix": "test.ts.net",
                        "accepted_subnets": ["192.168.50.0/24", "127.0.0.0/8"],
                        "peers": [{
                            "id": "peer-nas",
                            "hostname": "nas",
                            "dns_name": "nas.test.ts.net",
                            "tailscale_ips": ["100.64.0.42"],
                            "online": true
                        }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req_line.starts_with("POST /v1/dns ") {
                    let mut ans = body;
                    if ans.len() >= 4 {
                        ans[2] = 0x81;
                        ans[3] = 0x80;
                    }
                    ans.push(0x42); // sentinel proving MagicDNS handled this query
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                        ans.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(&ans).await;
                } else if req_line.starts_with("POST /v1/dial?") {
                    let target = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .split("addr=")
                        .nth(1)
                        .unwrap_or("")
                        .replace("%3A", ":");
                    dialed.lock().await.push(target);
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                        .await;
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                } else if req_line.starts_with("POST /v1/shutdown ") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn rootless_virtual_tun_tailscale_split_routing_and_magic_dns() {
    use mirage::client::netstack::run_netstack_bridge_with_tailscale;
    use mirage::config::TailscaleConfig;
    use mirage::tailscale::{IpcEndpoint, TailscaleBridge};

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_addr = tcp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_echo_addr = udp_sock.local_addr().unwrap();
    let u_ref = Arc::clone(&udp_sock);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = u_ref.recv_from(&mut buf).await {
            let mut reply = buf[..n].to_vec();
            reply.push(0x99); // sentinel proving Mirage DNS override handled this query
            let _ = u_ref.send_to(&reply, peer).await;
        }
    });

    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };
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
            shaping: shaping.clone(),
            tailscale: TailscaleConfig::default(),
        },
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let token = "tun-test-tok".to_string();
    let dialed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let (ipc_addr, ipc_task) = spawn_mock_tailscale_ipc(token.clone(), Arc::clone(&dialed)).await;
    let shutdown = CancellationToken::new();
    let ts_bridge = Arc::new(
        TailscaleBridge::connect_endpoint(
            TailscaleConfig {
                enabled: true,
                magic_dns: true,
                ..Default::default()
            },
            IpcEndpoint::Tcp(ipc_addr),
            token,
            shutdown.clone(),
        )
        .await
        .unwrap(),
    );

    let tun_peer = Ipv4Addr::new(10, 88, 0, 1);
    let tcp_client = Arc::new(MirageTcpClient::new(
        srv.tcp_addr,
        Arc::clone(&psk_key),
        CamouflageMode::Tls,
        "www.example.com".into(),
        shaping.clone(),
        None,
    ));
    let udp_client = MirageUdpClient::new(
        srv.udp_addr,
        psk_key,
        UdpMode::Native,
        60,
        shaping,
        None,
        Arc::clone(&tcp_client),
        Some(tun_peer),
        Some(udp_echo_addr),
        shutdown.clone(),
    )
    .unwrap();

    let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(256);
    let bridge_task = tokio::spawn(run_netstack_bridge_with_tailscale(
        tun_in_rx,
        tun_out_tx,
        1400,
        1_048_576,
        HashSet::new(),
        Vec::new(),
        tcp_client,
        udp_client,
        Some(Arc::clone(&ts_bridge)),
        shutdown.clone(),
    ));

    async fn send_udp_and_recv(
        tun_in_tx: &mpsc::Sender<Vec<u8>>,
        dst_ip: [u8; 4],
        src_port: u16,
        payload: &[u8],
        rx: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Vec<u8> {
        let b = PacketBuilder::ipv4([10, 88, 0, 2], dst_ip, 64).udp(src_port, 53);
        let mut raw = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut raw, payload).unwrap();
        tun_in_tx.send(raw).await.unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let sliced = SlicedPacket::from_ip(&pkt).unwrap();
        match sliced.transport.unwrap() {
            TransportSlice::Udp(u) => u.payload().to_vec(),
            _ => panic!("expected UDP reply"),
        }
    }

    // 1. 100.100.100.100:53 -> MagicDNS (sentinel 0x42).
    let q_quad = make_dns_wire_query(&["example", "com"]);
    let r_quad = send_udp_and_recv(&tun_in_tx, [100, 100, 100, 100], 41001, &q_quad, &mut tun_out_rx).await;
    assert_eq!(r_quad.last().copied(), Some(0x42));

    // 2. nas.test.ts.net sent to 10.88.0.1:53 -> MagicDNS (sentinel 0x42).
    let q_ts = make_dns_wire_query(&["nas", "test", "ts", "net"]);
    let r_ts = send_udp_and_recv(&tun_in_tx, [10, 88, 0, 1], 41002, &q_ts, &mut tun_out_rx).await;
    assert_eq!(r_ts.last().copied(), Some(0x42));

    // 3. example.com sent to 10.88.0.1:53 -> Mirage DNS override (sentinel 0x99).
    let q_pub = make_dns_wire_query(&["example", "com"]);
    let r_pub = send_udp_and_recv(&tun_in_tx, [10, 88, 0, 1], 41003, &q_pub, &mut tun_out_rx).await;
    assert_eq!(r_pub.last().copied(), Some(0x99));

    // 4. TCP flow to 100.64.0.42:9000 -> TailscaleBridge::dial_tcp.
    let mut vdev = VirtualDevice::new(1400);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut vdev, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 2), 24)).unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 88, 0, 1))
        .unwrap();

    async fn run_tcp_echo(
        tx: &mpsc::Sender<Vec<u8>>,
        iface: &mut Interface,
        vdev: &mut VirtualDevice,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        dst: ([u8; 4], u16),
        src_port: u16,
        msg: &[u8],
    ) -> Vec<u8> {
        let mut sockets = SocketSet::new(vec![]);
        let h = sockets.add(TcpSocket::new(TcpBuf::new(vec![0; 8192]), TcpBuf::new(vec![0; 8192])));
        sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                iface.context(),
                (IpAddress::v4(dst.0[0], dst.0[1], dst.0[2], dst.0[3]), dst.1),
                src_port,
            )
            .unwrap();
        let mut sent = false;
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            iface.poll(SmolInstant::now(), vdev, &mut sockets);
            for pkt in vdev.tx_queue.drain(..) {
                tx.send(pkt).await.unwrap();
            }
            while let Ok(pkt) = rx.try_recv() {
                vdev.rx_queue.push_back(pkt);
            }
            iface.poll(SmolInstant::now(), vdev, &mut sockets);
            for pkt in vdev.tx_queue.drain(..) {
                tx.send(pkt).await.unwrap();
            }
            let sock = sockets.get_mut::<TcpSocket>(h);
            if !sent && sock.can_send() {
                sock.send_slice(msg).unwrap();
                sent = true;
            }
            if sock.can_recv() {
                let mut tmp = [0u8; 256];
                let n = sock.recv_slice(&mut tmp).unwrap();
                got.extend_from_slice(&tmp[..n]);
                if got.len() == msg.len() {
                    sock.close();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        got
    }

    let ts_msg = b"hello-tailnet-tun";
    assert_eq!(
        run_tcp_echo(&tun_in_tx, &mut iface, &mut vdev, &mut tun_out_rx, ([100, 64, 0, 42], 9000), 46001, ts_msg).await,
        ts_msg
    );
    assert!(dialed.lock().await.contains(&"100.64.0.42:9000".to_string()));

    // 5. TCP flow to non-Tailnet IP -> Mirage proxy (NOT Tailscale).
    let mirage_msg = b"hello-mirage-tun";
    assert_eq!(
        run_tcp_echo(&tun_in_tx, &mut iface, &mut vdev, &mut tun_out_rx, ([127, 0, 0, 1], tcp_echo_addr.port()), 46002, mirage_msg).await,
        mirage_msg
    );
    assert_eq!(dialed.lock().await.len(), 1);

    shutdown.cancel();
    bridge_task.abort();
    ts_bridge.shutdown().await;
    ipc_task.abort();
    srv.shutdown().await;
}

#[tokio::test]
async fn server_connect_upstream_tcp_ssrf_guard_with_tailscale() {
    use mirage::MirageError;
    use mirage::config::TailscaleConfig;
    use mirage::protocol::TargetAddr;
    use mirage::server::tcp::{UpstreamStream, connect_upstream_tcp};
    use mirage::tailscale::{IpcEndpoint, TailscaleBridge};

    let token = "ssrf-test-tok".to_string();
    let dialed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let (ipc_addr, ipc_task) = spawn_mock_tailscale_ipc(token.clone(), Arc::clone(&dialed)).await;
    let ts_bridge = TailscaleBridge::connect_endpoint(
        TailscaleConfig {
            enabled: true,
            ..Default::default()
        },
        IpcEndpoint::Tcp(ipc_addr),
        token,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    // Tailnet IP and accepted subnet route succeed via Tailscale even with allow_private = false.
    let s1 = connect_upstream_tcp(
        &TargetAddr::V4(Ipv4Addr::new(100, 64, 0, 42), 9000),
        false,
        Some(&ts_bridge),
    )
    .await
    .unwrap();
    assert!(matches!(s1, UpstreamStream::Tailscale(_)));

    let s2 = connect_upstream_tcp(
        &TargetAddr::V4(Ipv4Addr::new(192, 168, 50, 10), 80),
        false,
        Some(&ts_bridge),
    )
    .await
    .unwrap();
    assert!(matches!(s2, UpstreamStream::Tailscale(_)));

    // Loopback (even though poisoned into accepted_subnets), metadata, and non-accepted RFC1918 stay blocked.
    for blocked in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(192, 168, 1, 10),
    ] {
        let res = connect_upstream_tcp(&TargetAddr::V4(blocked, 80), false, Some(&ts_bridge)).await;
        assert!(
            matches!(res, Err(MirageError::TargetDenied(_))),
            "expected TargetDenied for {blocked}"
        );
    }

    ts_bridge.shutdown().await;
    ipc_task.abort();
}
