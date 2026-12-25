use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

use crate::Result;
use crate::client::protect::bind_protected_udp;
use crate::client::tcp::MirageTcpClient;
use crate::config::{PortRange, ShapingConfig, UdpMode, pick_port};
use crate::crypto::{SecretKey, UdpEpochCipherCache, random_bytes, random_range_u64};
use crate::obfs::SessionRng;
use crate::protocol::{
    FLAG_UDP_OVER_TCP, FrameType, MirageWriter, TargetAddr, UDP_DIR_C2S, UDP_DIR_S2C,
    UdpOverTcpPacket, decode_udp_datagram_into, encode_udp_datagram_into,
};
use crate::replay::{SlidingWindow, unix_now};

const MAX_CLIENT_UDP_SESSIONS: usize = 4096;
const CLIENT_SESSION_IDLE: Duration = Duration::from_secs(60);
const UDP_BURST_DRAIN_LIMIT: usize = 31;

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
    next_hop: Instant,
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
    port_ranges: Vec<PortRange>,
    hop_interval: Duration,
    udp_cache: Arc<UdpEpochCipherCache>,
    udp_mode: UdpMode,
    max_clock_skew_secs: u64,
    shaping: ShapingConfig,
    outbound_iface: Option<String>,
    tcp_client: Arc<MirageTcpClient>,
    native_socket: Arc<RwLock<Arc<UdpSocket>>>,
    socket_rotated: Arc<Notify>,
    shutdown: CancellationToken,
    tun_peer: Option<Ipv4Addr>,
    dns_override: Option<SocketAddr>,
    failover_threshold: u32,
    failover_window: Duration,
    native_recovery_interval: Duration,
    tables: Arc<Mutex<NatTables>>,
    failover: Arc<Mutex<FailoverState>>,
    tx_state: std::sync::Mutex<(SessionRng, Option<Vec<u8>>)>,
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
        Self::with_port_rotation(
            server_udp,
            Vec::new(),
            Duration::from_secs(30),
            psk,
            udp_mode,
            max_clock_skew_secs,
            shaping,
            outbound_iface,
            tcp_client,
            tun_peer,
            dns_override,
            failover_threshold,
            failover_window,
            native_recovery_interval,
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_port_rotation(
        server_udp: SocketAddr,
        port_ranges: Vec<PortRange>,
        hop_interval: Duration,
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
        let initial_udp = pick_server_udp(server_udp, &port_ranges);
        let native_socket = Arc::new(RwLock::new(Arc::new(bind_protected_udp(
            initial_udp,
            outbound_iface,
        )?)));
        let udp_cache = Arc::new(UdpEpochCipherCache::new((*psk).clone()));
        let socket_rotated = Arc::new(Notify::new());
        let initial_active = match udp_mode {
            UdpMode::OverTcp => ActiveUdpTransport::OverTcp,
            UdpMode::Native | UdpMode::Auto => ActiveUdpTransport::Native,
        };
        let (uot_tx, uot_rx) = mpsc::channel::<Vec<u8>>(512);
        let send_rng = SessionRng::from_os()?;
        let now = Instant::now();

        let client = Arc::new(Self {
            server_udp,
            port_ranges,
            hop_interval,
            udp_cache,
            udp_mode,
            max_clock_skew_secs,
            shaping,
            outbound_iface: outbound_iface.map(str::to_string),
            tcp_client,
            native_socket,
            socket_rotated,
            shutdown: shutdown.clone(),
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
                next_native_probe: now + native_recovery_interval,
                next_hop: now + jittered_hop(hop_interval),
            })),
            tx_state: std::sync::Mutex::new((send_rng, Some(Vec::with_capacity(1536)))),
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

    pub async fn native_local_addr(&self) -> std::io::Result<SocketAddr> {
        let sock = Arc::clone(&*self.native_socket.read().await);
        sock.local_addr()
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
        self: &Arc<Self>,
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
                if !self.port_ranges.is_empty() {
                    let do_hop = {
                        let mut st = self.failover.lock().await;
                        let now = Instant::now();
                        if now >= st.next_hop {
                            st.next_hop = now + jittered_hop(self.hop_interval);
                            true
                        } else {
                            false
                        }
                    };
                    if do_hop {
                        self.hop_native_socket(true).await;
                    }
                }
                self.send_native(session_id, seq, effective_dst, payload)
                    .await
            }
            UdpMode::OverTcp => self.send_over_tcp(session_id, effective_dst, payload).await,
            UdpMode::Auto => {
                let (send_native, send_tcp, rotate_socket, hop_socket) = {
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
                                (false, true, false, false)
                            } else {
                                let hop = !self.port_ranges.is_empty() && now >= st.next_hop;
                                if hop {
                                    st.next_hop = now + jittered_hop(self.hop_interval);
                                }
                                (true, false, false, hop)
                            }
                        }
                        ActiveUdpTransport::OverTcp => {
                            if now >= st.next_native_probe {
                                st.next_native_probe = now + self.native_recovery_interval;
                                st.next_hop = now + jittered_hop(self.hop_interval);
                                (true, true, true, false)
                            } else {
                                (false, true, false, false)
                            }
                        }
                    }
                };

                if rotate_socket {
                    // Rotate ephemeral local port (and destination port when configured) to escape residual UDP blocks.
                    self.hop_native_socket(false).await;
                } else if hop_socket {
                    self.hop_native_socket(true).await;
                }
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

    async fn hop_native_socket(self: &Arc<Self>, drain_old: bool) {
        let dest = pick_server_udp(self.server_udp, &self.port_ranges);
        match bind_protected_udp(dest, self.outbound_iface.as_deref()) {
            Ok(new_sock) => {
                let old_sock = {
                    let mut guard = self.native_socket.write().await;
                    std::mem::replace(&mut *guard, Arc::new(new_sock))
                };
                self.socket_rotated.notify_one();
                if drain_old {
                    let client = Arc::clone(self);
                    let shutdown = self.shutdown.clone();
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(3), async {
                            let mut buf = vec![0u8; 65535];
                            let mut decode_scratch = Vec::new();
                            loop {
                                tokio::select! {
                                    _ = shutdown.cancelled() => break,
                                    res = old_sock.recv(&mut buf) => {
                                        let Ok(n) = res else { break };
                                        client.handle_native_datagram(&buf[..n], &mut decode_scratch).await;
                                    }
                                }
                            }
                        })
                        .await;
                    });
                }
            }
            Err(e) => {
                debug!("failed to rotate native UDP socket: {e}");
            }
        }
    }

    async fn handle_native_datagram(&self, raw: &[u8], decode_scratch: &mut Vec<u8>) {
        let now = unix_now();
        let Ok((_nonce, pkt)) = decode_udp_datagram_into(
            &self.udp_cache,
            raw,
            now,
            self.max_clock_skew_secs,
            decode_scratch,
        ) else {
            return;
        };
        if pkt.direction != UDP_DIR_S2C {
            return;
        }
        let Ok((host, port)) = pkt.addr.to_host_port() else {
            return;
        };
        let Ok(ip) = host.parse::<IpAddr>() else {
            return;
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

    async fn send_native(
        &self,
        session_id: u64,
        seq: u64,
        dst: TargetAddr,
        payload: &[u8],
    ) -> Result<()> {
        let now = unix_now();
        let wire = {
            let mut st = self.tx_state.lock().expect("udp tx_state poisoned");
            let (rng, buf_opt) = &mut *st;
            let mut wire = buf_opt.take().unwrap_or_default();
            if let Err(e) = encode_udp_datagram_into(
                &self.udp_cache,
                rng,
                UDP_DIR_C2S,
                session_id,
                seq,
                now,
                &dst,
                payload,
                now,
                self.shaping.udp_max_wire_size,
                self.shaping.udp_pad_max,
                &mut wire,
            ) {
                if st.1.is_none() {
                    st.1 = Some(wire);
                }
                return Err(e);
            }
            wire
        };
        let sock = Arc::clone(&*self.native_socket.read().await);
        let res = match sock.send(&wire).await {
            Ok(_) => Ok(()),
            // Retry once to clear a queued ICMP Port Unreachable error; treat repeated ECONNREFUSED as silent drop.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                match sock.send(&wire).await {
                    Ok(_) => Ok(()),
                    Err(e2) if e2.kind() == std::io::ErrorKind::ConnectionRefused => Ok(()),
                    Err(e2) => Err(e2.into()),
                }
            }
            Err(e) => Err(e.into()),
        };
        let mut st = self.tx_state.lock().expect("udp tx_state poisoned");
        if st.1.is_none() {
            st.1 = Some(wire);
        }
        res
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
        let mut decode_scratch = Vec::new();
        let mut sock = Arc::clone(&*self.native_socket.read().await);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = self.socket_rotated.notified() => {
                    sock = Arc::clone(&*self.native_socket.read().await);
                    continue;
                }
                res = sock.recv(&mut buf) => {
                    let first_n = match res {
                        Ok(n) => n,
                        // Treat ICMP Port Unreachable as silent drop so spoofed ICMP cannot trigger TCP downgrade.
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            debug!("client native UDP ICMP unreachable ignored: {e}");
                            continue;
                        }
                        Err(e) => {
                            warn!("client native UDP recv error: {e}");
                            continue;
                        }
                    };
                    let mut cur = Some(first_n);
                    for burst in 0..=UDP_BURST_DRAIN_LIMIT {
                        let Some(n) = cur.take() else { break };
                        self.handle_native_datagram(&buf[..n], &mut decode_scratch).await;
                        if burst < UDP_BURST_DRAIN_LIMIT {
                            cur = sock.try_recv(&mut buf).ok();
                        }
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

fn pick_server_udp(base: SocketAddr, ranges: &[PortRange]) -> SocketAddr {
    let port = pick_port(ranges, base.port()).unwrap_or_else(|_| base.port());
    SocketAddr::new(base.ip(), port)
}

fn jittered_hop(interval: Duration) -> Duration {
    let base_ms = interval.as_millis().max(1000) as u64;
    let delta = base_ms / 5;
    let min_ms = base_ms.saturating_sub(delta).max(1000);
    let max_ms = base_ms.saturating_add(delta);
    Duration::from_millis(random_range_u64(min_ms, max_ms).unwrap_or(base_ms))
}
