use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

use crate::Result;
use crate::client::protect::bind_protected_udp;
use crate::client::tcp::MirageTcpClient;
use crate::config::{ShapingConfig, UdpMode};
use crate::crypto::{SecretKey, random_bytes};
use crate::protocol::{
    FLAG_UDP_OVER_TCP, FrameType, MirageWriter, TargetAddr, UDP_DIR_C2S, UDP_DIR_S2C,
    UdpOverTcpPacket, UdpPacket, decode_udp_datagram, encode_udp_datagram,
};
use crate::replay::{SlidingWindow, unix_now};

const MAX_CLIENT_UDP_SESSIONS: usize = 4096;
const CLIENT_SESSION_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct UdpReply {
    pub payload: Vec<u8>,
    pub remote: SocketAddr,
    pub local: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveUdpTransport {
    Native,
    OverTcp,
}

struct FailoverState {
    active: ActiveUdpTransport,
    unanswered_count: u32,
    unanswered_since: Option<Instant>,
    next_native_probe: Instant,
}

struct ClientUdpSession {
    scope_id: u64,
    local_addr: SocketAddr,
    /// When `dns_override` rewrites `tun_peer:53 -> dns_override`, replies rewrite src back.
    dns_orig_dst: Option<SocketAddr>,
    reply_tx: mpsc::Sender<UdpReply>,
    window: SlidingWindow,
    send_seq: u64,
    last_active: Instant,
}

struct NatTables {
    by_local: HashMap<(u64, SocketAddr), u64>,
    by_session: HashMap<u64, ClientUdpSession>,
}

pub struct MirageUdpClient {
    server_udp: SocketAddr,
    psk: Arc<SecretKey>,
    udp_mode: UdpMode,
    max_clock_skew_secs: u64,
    shaping: ShapingConfig,
    tcp_client: Arc<MirageTcpClient>,
    native_socket: Arc<UdpSocket>,
    tun_peer: Option<Ipv4Addr>,
    dns_override: Option<SocketAddr>,
    failover_threshold: u32,
    failover_window: Duration,
    native_recovery_interval: Duration,
    tables: Arc<Mutex<NatTables>>,
    failover: Arc<Mutex<FailoverState>>,
    uot_tx: mpsc::Sender<Vec<u8>>,
    next_scope_id: AtomicU64,
}

impl MirageUdpClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_udp: SocketAddr,
        psk: Arc<SecretKey>,
        udp_mode: UdpMode,
        max_clock_skew_secs: u64,
        shaping: ShapingConfig,
        outbound_iface: Option<&str>,
        tcp_client: Arc<MirageTcpClient>,
        tun_peer: Option<Ipv4Addr>,
        dns_override: Option<SocketAddr>,
        shutdown: CancellationToken,
    ) -> Result<Arc<Self>> {
        Self::with_failover(
            server_udp,
            psk,
            udp_mode,
            max_clock_skew_secs,
            shaping,
            outbound_iface,
            tcp_client,
            tun_peer,
            dns_override,
            5,
            Duration::from_secs(5),
            Duration::from_secs(120),
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_failover(
        server_udp: SocketAddr,
        psk: Arc<SecretKey>,
        udp_mode: UdpMode,
        max_clock_skew_secs: u64,
        shaping: ShapingConfig,
        outbound_iface: Option<&str>,
        tcp_client: Arc<MirageTcpClient>,
        tun_peer: Option<Ipv4Addr>,
        dns_override: Option<SocketAddr>,
        failover_threshold: u32,
        failover_window: Duration,
        native_recovery_interval: Duration,
        shutdown: CancellationToken,
    ) -> Result<Arc<Self>> {
        let native_socket = Arc::new(bind_protected_udp(server_udp, outbound_iface)?);
        let initial_active = match udp_mode {
            UdpMode::OverTcp => ActiveUdpTransport::OverTcp,
            UdpMode::Native | UdpMode::Auto => ActiveUdpTransport::Native,
        };
        let (uot_tx, uot_rx) = mpsc::channel::<Vec<u8>>(512);

        let client = Arc::new(Self {
            server_udp,
            psk,
            udp_mode,
            max_clock_skew_secs,
            shaping,
            tcp_client,
            native_socket,
            tun_peer,
            dns_override,
            failover_threshold,
            failover_window,
            native_recovery_interval,
            tables: Arc::new(Mutex::new(NatTables {
                by_local: HashMap::new(),
                by_session: HashMap::new(),
            })),
            failover: Arc::new(Mutex::new(FailoverState {
                active: initial_active,
                unanswered_count: 0,
                unanswered_since: None,
                next_native_probe: Instant::now() + native_recovery_interval,
            })),
            uot_tx,
            next_scope_id: AtomicU64::new(1), // 0 is reserved for TUN
        });

        let recv_client = Arc::clone(&client);
        let recv_shutdown = shutdown.clone();
        tokio::spawn(async move {
            recv_client.native_recv_loop(recv_shutdown).await;
        });

        let uot_client = Arc::clone(&client);
        let uot_shutdown = shutdown.clone();
        tokio::spawn(async move {
            uot_client.uot_loop(uot_rx, uot_shutdown).await;
        });

        let evict_client = Arc::clone(&client);
        tokio::spawn(async move {
            evict_client.evict_loop(shutdown).await;
        });

        Ok(client)
    }

    pub fn alloc_scope_id(&self) -> u64 {
        self.next_scope_id.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn active_transport(&self) -> ActiveUdpTransport {
        self.failover.lock().await.active
    }

    pub async fn clear_scope(&self, scope_id: u64) {
        let mut tables = self.tables.lock().await;
        let to_remove: Vec<(u64, SocketAddr)> = tables
            .by_local
            .keys()
            .copied()
            .filter(|(scope, _)| *scope == scope_id)
            .collect();
        for key in to_remove {
            if let Some(sid) = tables.by_local.remove(&key) {
                tables.by_session.remove(&sid);
            }
        }
    }

    pub async fn send_datagram(
        &self,
        scope_id: u64,
        local_addr: SocketAddr,
        dst: TargetAddr,
        payload: &[u8],
        reply_tx: &mpsc::Sender<UdpReply>,
    ) -> Result<()> {
        let (effective_dst, dns_orig_dst) = match (self.tun_peer, self.dns_override, &dst) {
            (Some(peer), Some(dns), TargetAddr::V4(ip, 53))
                if scope_id == 0 && *ip == peer =>
            {
                (
                    TargetAddr::from_socket_addr(dns),
                    Some(SocketAddr::new(IpAddr::V4(peer), 53)),
                )
            }
            _ => (dst, None),
        };

        let (session_id, seq) = {
            let mut tables = self.tables.lock().await;
            let now = Instant::now();
            if let Some(&sid) = tables.by_local.get(&(scope_id, local_addr))
                && let Some(sess) = tables.by_session.get_mut(&sid)
            {
                sess.last_active = now;
                sess.send_seq = sess.send_seq.wrapping_add(1);
                if dns_orig_dst.is_some() {
                    sess.dns_orig_dst = dns_orig_dst;
                }
                (sid, sess.send_seq)
            } else {
                if tables.by_session.len() >= MAX_CLIENT_UDP_SESSIONS {
                    return Err(crate::MirageError::Protocol("UDP NAT table full".into()));
                }
                let sid = u64::from_le_bytes(random_bytes::<8>()?);
                let sid = if sid == 0 { 1 } else { sid };
                tables.by_local.insert((scope_id, local_addr), sid);
                tables.by_session.insert(
                    sid,
                    ClientUdpSession {
                        scope_id,
                        local_addr,
                        dns_orig_dst,
                        reply_tx: reply_tx.clone(),
                        window: SlidingWindow::new(),
                        send_seq: 1,
                        last_active: now,
                    },
                );
                (sid, 1)
            }
        };

        match self.udp_mode {
            UdpMode::Native => {
                self.send_native(session_id, seq, effective_dst, payload)
                    .await
            }
            UdpMode::OverTcp => self.send_over_tcp(session_id, effective_dst, payload).await,
            UdpMode::Auto => {
                let (send_native, send_tcp) = {
                    let mut st = self.failover.lock().await;
                    let now = Instant::now();
                    match st.active {
                        ActiveUdpTransport::Native => {
                            st.unanswered_count = st.unanswered_count.saturating_add(1);
                            let since = *st.unanswered_since.get_or_insert(now);
                            if st.unanswered_count >= self.failover_threshold
                                && now.duration_since(since) >= self.failover_window
                            {
                                info!(
                                    "native UDP unresponsive ({} packets over {:?}); failing over to UDP-over-TCP",
                                    st.unanswered_count,
                                    now.duration_since(since)
                                );
                                st.active = ActiveUdpTransport::OverTcp;
                                st.next_native_probe = now + self.native_recovery_interval;
                                (false, true)
                            } else {
                                (true, false)
                            }
                        }
                        ActiveUdpTransport::OverTcp => {
                            if now >= st.next_native_probe {
                                st.next_native_probe = now + self.native_recovery_interval;
                                (true, true)
                            } else {
                                (false, true)
                            }
                        }
                    }
                };

                if send_native {
                    let _ = self
                        .send_native(session_id, seq, effective_dst.clone(), payload)
                        .await;
                }
                if send_tcp {
                    self.send_over_tcp(session_id, effective_dst, payload)
                        .await?;
                }
                Ok(())
            }
        }
    }

    async fn send_native(
        &self,
        session_id: u64,
        seq: u64,
        dst: TargetAddr,
        payload: &[u8],
    ) -> Result<()> {
        let now = unix_now();
        let pkt = UdpPacket {
            direction: UDP_DIR_C2S,
            session_id,
            seq,
            timestamp: now,
            addr: dst,
            payload: payload.to_vec(),
        };
        let wire = encode_udp_datagram(
            &self.psk,
            &pkt,
            now,
            self.shaping.udp_max_wire_size,
            self.shaping.udp_pad_max,
        )?;
        self.native_socket.send_to(&wire, self.server_udp).await?;
        Ok(())
    }

    async fn send_over_tcp(&self, session_id: u64, dst: TargetAddr, payload: &[u8]) -> Result<()> {
        let pkt = UdpOverTcpPacket {
            session_id,
            addr: dst,
            payload: payload.to_vec(),
        };
        let encoded = pkt.encode()?;
        if encoded.len() > crate::protocol::MAX_FRAME_PAYLOAD {
            return Err(crate::MirageError::Protocol(
                "UDP-over-TCP datagram exceeds max frame payload".into(),
            ));
        }
        self.uot_tx
            .send(encoded)
            .await
            .map_err(|_| crate::MirageError::Protocol("UDP-over-TCP channel closed".into()))
    }

    /// Returns `true` iff the reply matched a live session and passed the sliding window.
    async fn deliver_reply(
        &self,
        session_id: u64,
        src: SocketAddr,
        payload: Vec<u8>,
        seq: Option<u64>,
    ) -> bool {
        let target = {
            let mut tables = self.tables.lock().await;
            let Some(sess) = tables.by_session.get_mut(&session_id) else {
                return false;
            };
            if let Some(s) = seq
                && !sess.window.check_and_mark(s)
            {
                return false;
            }
            sess.last_active = Instant::now();
            let remote = match (sess.dns_orig_dst, self.dns_override) {
                (Some(orig), Some(override_addr)) if src == override_addr => orig,
                _ => src,
            };
            (sess.reply_tx.clone(), remote, sess.local_addr)
        };
        let (tx, remote, local) = target;
        let _ = tx.try_send(UdpReply {
            payload,
            remote,
            local,
        });
        true
    }

    async fn native_recv_loop(&self, shutdown: CancellationToken) {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                res = self.native_socket.recv_from(&mut buf) => {
                    let (n, _from) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            warn!("client native UDP recv error: {e}");
                            continue;
                        }
                    };
                    let now = unix_now();
                    let Ok((_nonce, pkt)) = decode_udp_datagram(&self.psk, &buf[..n], now, self.max_clock_skew_secs) else {
                        continue;
                    };
                    if pkt.direction != UDP_DIR_S2C {
                        continue;
                    }
                    let Ok((host, port)) = pkt.addr.to_host_port() else {
                        continue;
                    };
                    let Ok(ip) = host.parse::<IpAddr>() else {
                        continue;
                    };
                    // Reset failover state ONLY after session lookup and sliding-window replay check pass.
                    if self
                        .deliver_reply(
                            pkt.session_id,
                            SocketAddr::new(ip, port),
                            pkt.payload,
                            Some(pkt.seq),
                        )
                        .await
                    {
                        let mut st = self.failover.lock().await;
                        if st.active == ActiveUdpTransport::OverTcp && self.udp_mode == UdpMode::Auto {
                            info!("native UDP recovered; switching back from UDP-over-TCP");
                            st.active = ActiveUdpTransport::Native;
                        }
                        st.unanswered_count = 0;
                        st.unanswered_since = None;
                    }
                }
            }
        }
    }

    async fn uot_loop(&self, mut uot_rx: mpsc::Receiver<Vec<u8>>, shutdown: CancellationToken) {
        loop {
            let first = tokio::select! {
                _ = shutdown.cancelled() => break,
                item = uot_rx.recv() => match item {
                    Some(v) => v,
                    None => break,
                },
            };

            let (mut reader, mut writer) = match self
                .tcp_client
                .open_stream(FLAG_UDP_OVER_TCP, TargetAddr::None)
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    debug!("failed to open UDP-over-TCP tunnel: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };

            if writer
                .write_frame(FrameType::UdpOverTcp, &first)
                .await
                .is_err()
            {
                continue;
            }

            {
                let shutdown = shutdown.clone();
                let pending_rx = &mut uot_rx;
                let mut w = writer;
                let inner_send = async move {
                    loop {
                        tokio::select! {
                            _ = shutdown.cancelled() => break,
                            item = pending_rx.recv() => {
                                let Some(pkt) = item else { break; };
                                if send_uot_frame(&mut w, &pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };
                let inner_recv = async move {
                    loop {
                        match reader.read_frame().await {
                            Ok(Some((FrameType::UdpOverTcp, data))) => {
                                if let Ok(pkt) = UdpOverTcpPacket::decode(&data)
                                    && let Ok((host, port)) = pkt.addr.to_host_port()
                                    && let Ok(ip) = host.parse::<IpAddr>()
                                {
                                    self.deliver_reply(
                                        pkt.session_id,
                                        SocketAddr::new(ip, port),
                                        pkt.payload,
                                        None,
                                    )
                                    .await;
                                }
                            }
                            Ok(Some(_)) => continue,
                            Ok(None) | Err(_) => break,
                        }
                    }
                };
                tokio::select! {
                    _ = inner_send => {},
                    _ = inner_recv => {},
                }
                trace!("UDP-over-TCP tunnel closed; will reconnect on demand");
            }
            if shutdown.is_cancelled() {
                break;
            }
        }
    }

    async fn evict_loop(&self, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    let mut tables = self.tables.lock().await;
                    let now = Instant::now();
                    let expired: Vec<(u64, u64, SocketAddr)> = tables
                        .by_session
                        .iter()
                        .filter(|(_, s)| now.duration_since(s.last_active) >= CLIENT_SESSION_IDLE)
                        .map(|(&sid, s)| (sid, s.scope_id, s.local_addr))
                        .collect();
                    for (sid, scope, local) in expired {
                        tables.by_session.remove(&sid);
                        tables.by_local.remove(&(scope, local));
                    }
                }
            }
        }
    }
}

async fn send_uot_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut MirageWriter<W>,
    pkt: &[u8],
) -> Result<()> {
    writer.write_frame(FrameType::UdpOverTcp, pkt).await
}
