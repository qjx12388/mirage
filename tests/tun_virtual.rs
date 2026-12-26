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
