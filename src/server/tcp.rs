use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::config::{CamouflageMode, ServerConfig, is_target_ip_allowed};
use crate::crypto::{AEAD_TAG_LEN, SecretKey, random_range_u64};
use crate::obfs::{PRINTABLE_PREFIX_LEN, TLS_RECORD_HEADER_LEN, unwrap_client_init};
use crate::protocol::{
    CLIENT_FIXED_INNER_LEN, FLAG_MUX, FLAG_POOLED_TCP, FLAG_TCP_STREAM, FLAG_UDP_OVER_TCP,
    FrameType, MAX_BODY_LEN, MAX_HANDSHAKE_WIRE, MirageReader, MirageWriter, ParsedClientInit,
    PrefixedReader, TargetAddr, UdpOverTcpPacket, build_server_init, parse_client_init,
    peek_client_hdr, pump_mirage_stream,
};
use crate::replay::{ReplayCache, unix_now};
use crate::server::fallback::handle_probe_fallback;
use crate::server::mux::handle_mux;
use crate::{MirageError, Result};

const MAX_UOT_SESSIONS_PER_CONN: usize = 512;
const UOT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

enum HandshakeResult {
    Ok(ParsedClientInit, Vec<u8>),
    Probe(Vec<u8>),
    IoDrop,
}

pub async fn run_tcp_server(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    psk: Arc<SecretKey>,
    replay_cache: Arc<ReplayCache>,
    shutdown: CancellationToken,
) {
    let probe_sem = Arc::new(Semaphore::new(cfg.max_probe_tasks));
    let pool_sem = Arc::new(Semaphore::new(cfg.max_idle_pool_sessions));
    let mux_sem = Arc::new(Semaphore::new(cfg.max_mux_sessions));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nodelay(true);
                        let _ = crate::client::protect::apply_tcp_keepalive_stream(&stream);
                        let cfg = Arc::clone(&cfg);
                        let psk = Arc::clone(&psk);
                        let replay = Arc::clone(&replay_cache);
                        let sem = Arc::clone(&probe_sem);
                        let pool_sem = Arc::clone(&pool_sem);
                        let mux_sem = Arc::clone(&mux_sem);
                        let shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_client(stream, peer, cfg, psk, replay, sem, pool_sem, mux_sem, shutdown).await;
                        });
                    }
                    Err(e) => {
                        warn!("TCP accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    psk: Arc<SecretKey>,
    replay_cache: Arc<ReplayCache>,
    probe_sem: Arc<Semaphore>,
    pool_sem: Arc<Semaphore>,
    mux_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) {
    let (parsed, leftover) = match read_and_auth(&mut stream, &cfg, &psk, &replay_cache).await {
        HandshakeResult::Ok(p, leftover) => (p, leftover),
        HandshakeResult::Probe(peek_buf) => {
            trace!("active probe or invalid handshake from {peer} ({} B)", peek_buf.len());
            handle_probe_fallback(stream, peek_buf, cfg.fallback_addr.clone(), probe_sem).await;
            return;
        }
        HandshakeResult::IoDrop => return,
    };

    match parsed.flags {
        FLAG_TCP_STREAM => {
            if let Err(e) = handle_tcp_tunnel(stream, leftover, parsed, &cfg, &psk, shutdown).await
            {
                debug!("TCP tunnel from {peer} ended: {e}");
            }
        }
        FLAG_UDP_OVER_TCP => {
            if let Err(e) =
                handle_udp_over_tcp(stream, leftover, parsed, &cfg, &psk, shutdown).await
            {
                debug!("UDP-over-TCP tunnel from {peer} ended: {e}");
            }
        }
        FLAG_POOLED_TCP => {
            if let Err(e) =
                handle_pooled_tcp(stream, leftover, parsed, &cfg, &psk, pool_sem, shutdown).await
            {
                debug!("pooled TCP session from {peer} ended: {e}");
            }
        }
        FLAG_MUX => {
            if let Err(e) =
                handle_mux(stream, leftover, parsed, &cfg, &psk, mux_sem, shutdown).await
            {
                debug!("mux session from {peer} ended: {e}");
            }
        }
        _ => {}
    }
}

async fn read_and_auth(
    stream: &mut TcpStream,
    cfg: &ServerConfig,
    psk: &SecretKey,
    replay_cache: &ReplayCache,
) -> HandshakeResult {
    let mut peek_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];

    // Wait for first bytes (no fallback needed if peer closes silently with 0 bytes).
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
        Ok(Ok(0)) | Err(_) => return HandshakeResult::IoDrop,
        Ok(Err(_)) => return HandshakeResult::IoDrop,
        Ok(Ok(n)) => peek_buf.extend_from_slice(&tmp[..n]),
    }

    match cfg.camouflage {
        CamouflageMode::Tls => {
            // Check 3-byte TLS handshake header as soon as available; non-TLS triggers 0ms decoy splice.
            if peek_buf.len() >= 3 && !is_tls_handshake_prefix(&peek_buf) {
                return HandshakeResult::Probe(peek_buf);
            }
            if !read_until_exact(stream, &mut peek_buf, TLS_RECORD_HEADER_LEN, Duration::from_millis(1500)).await {
                return HandshakeResult::Probe(peek_buf);
            }
            if !is_tls_handshake_prefix(&peek_buf) {
                return HandshakeResult::Probe(peek_buf);
            }
            let rec_len = u16::from_be_bytes([peek_buf[3], peek_buf[4]]) as usize;
            let total_needed = TLS_RECORD_HEADER_LEN + rec_len;
            if rec_len < 96 || total_needed > MAX_HANDSHAKE_WIRE {
                return HandshakeResult::Probe(peek_buf);
            }
            if !read_until_exact(stream, &mut peek_buf, total_needed, Duration::from_secs(5)).await {
                return HandshakeResult::Probe(peek_buf);
            }
            let Ok((inner, aad)) = unwrap_client_init(CamouflageMode::Tls, &peek_buf[..total_needed]) else {
                return HandshakeResult::Probe(peek_buf);
            };
            match parse_client_init(&inner, &aad, psk, unix_now(), cfg.max_clock_skew_secs, replay_cache) {
                Ok(parsed) => HandshakeResult::Ok(parsed, peek_buf[total_needed..].to_vec()),
                Err(_) => HandshakeResult::Probe(peek_buf),
            }
        }
        CamouflageMode::None | CamouflageMode::Printable => {
            let prefix_len = if cfg.camouflage == CamouflageMode::Printable {
                PRINTABLE_PREFIX_LEN
            } else {
                0
            };
            let min_hdr = prefix_len + CLIENT_FIXED_INNER_LEN;
            let short_wait = Duration::from_millis(random_range_u64(250, 500).unwrap_or(350));
            if !read_until_exact(stream, &mut peek_buf, min_hdr, short_wait).await {
                return HandshakeResult::Probe(peek_buf);
            }
            let (cam_aad, fixed_inner) = if prefix_len > 0 {
                if !peek_buf[..prefix_len]
                    .iter()
                    .all(|b| (0x21..=0x7e).contains(b))
                {
                    return HandshakeResult::Probe(peek_buf);
                }
                (&peek_buf[..prefix_len], &peek_buf[prefix_len..min_hdr])
            } else {
                (&[][..], &peek_buf[..min_hdr])
            };
            let now = unix_now();
            let Ok(body_len) = peek_client_hdr(fixed_inner, cam_aad, psk, now, cfg.max_clock_skew_secs) else {
                return HandshakeResult::Probe(peek_buf);
            };
            if body_len > MAX_BODY_LEN {
                return HandshakeResult::Probe(peek_buf);
            }
            let total_needed = min_hdr + body_len + AEAD_TAG_LEN;
            if total_needed > MAX_HANDSHAKE_WIRE {
                return HandshakeResult::Probe(peek_buf);
            }
            if !read_until_exact(stream, &mut peek_buf, total_needed, Duration::from_secs(5)).await {
                return HandshakeResult::Probe(peek_buf);
            }
            let Ok((inner, aad)) = unwrap_client_init(cfg.camouflage, &peek_buf[..total_needed]) else {
                return HandshakeResult::Probe(peek_buf);
            };
            match parse_client_init(&inner, &aad, psk, now, cfg.max_clock_skew_secs, replay_cache) {
                Ok(parsed) => HandshakeResult::Ok(parsed, peek_buf[total_needed..].to_vec()),
                Err(_) => HandshakeResult::Probe(peek_buf),
            }
        }
    }
}

fn is_tls_handshake_prefix(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && (0x01..=0x03).contains(&buf[2])
}

async fn read_until_exact(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    target_len: usize,
    timeout: Duration,
) -> bool {
    if buf.len() >= target_len {
        return true;
    }
    let deadline = Instant::now() + timeout;
    while buf.len() < target_len {
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        if remaining_time.is_zero() {
            return false;
        }
        let need = target_len - buf.len();
        let mut chunk = vec![0u8; need.min(1024)];
        match tokio::time::timeout(remaining_time, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

pub async fn resolve_and_check_targets(
    target: &TargetAddr,
    allow_private: bool,
) -> Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::V4(ip, port) => {
            if *port == 0 {
                return Err(MirageError::Protocol("target port cannot be 0".into()));
            }
            let addr = SocketAddr::new(std::net::IpAddr::V4(*ip), *port);
            if !is_target_ip_allowed(addr.ip(), allow_private) {
                return Err(MirageError::TargetDenied(addr.ip()));
            }
            Ok(vec![addr])
        }
        TargetAddr::V6(ip, port) => {
            if *port == 0 {
                return Err(MirageError::Protocol("target port cannot be 0".into()));
            }
            let addr = SocketAddr::new(std::net::IpAddr::V6(*ip), *port);
            if !is_target_ip_allowed(addr.ip(), allow_private) {
                return Err(MirageError::TargetDenied(addr.ip()));
            }
            Ok(vec![addr])
        }
        TargetAddr::Domain(host, port) => {
            if *port == 0 {
                return Err(MirageError::Protocol("target port cannot be 0".into()));
            }
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), *port)),
            )
            .await
            .map_err(|_| MirageError::Protocol(format!("DNS resolve timed out for {host}")))?
            .map_err(|e| MirageError::Protocol(format!("DNS resolve failed for {host}: {e}")))?
            .collect();
            if addrs.is_empty() {
                return Err(MirageError::Protocol(format!("no addresses for {host}")));
            }
            for addr in &addrs {
                if !is_target_ip_allowed(addr.ip(), allow_private) {
                    return Err(MirageError::TargetDenied(addr.ip()));
                }
            }
            Ok(addrs)
        }
        TargetAddr::None => Err(MirageError::Protocol("missing target address".into())),
    }
}

pub async fn resolve_and_check_target(
    target: &TargetAddr,
    allow_private: bool,
) -> Result<SocketAddr> {
    let addrs = resolve_and_check_targets(target, allow_private).await?;
    Ok(addrs[0])
}

async fn handle_tcp_tunnel(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    shutdown: CancellationToken,
) -> Result<()> {
    let _ = crate::crypto::select_server_cipher(
        cfg.cipher,
        parsed.cipher_offer,
        parsed.cipher_prefer,
    )?;
    let target_addrs = resolve_and_check_targets(&parsed.target, cfg.allow_private_targets).await?;
    let target =
        tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target_addrs.as_slice()))
            .await
            .map_err(|_| MirageError::Protocol("target connect timeout".into()))??;
    let _ = target.set_nodelay(true);
    let _ = crate::client::protect::apply_tcp_keepalive_stream(&target);

    let (srv_wire, keys) = build_server_init(&parsed, psk, cfg.camouflage, cfg.cipher)?;
    stream.write_all(&srv_wire).await?;
    stream.flush().await?;

    let (c_read, c_write) = stream.into_split();
    let m_reader = MirageReader::new(
        PrefixedReader::new(leftover, c_read),
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        cfg.camouflage,
    );
    let shaping = cfg.effective_shaping();
    let m_writer = MirageWriter::new(
        c_write,
        keys.cipher,
        keys.s2c_data,
        keys.s2c_len,
        cfg.camouflage,
        &shaping,
    )?;

    pump_mirage_stream(target, m_reader, m_writer, Some(shutdown)).await
}

async fn handle_pooled_tcp(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    pool_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) -> Result<()> {
    if parsed.target != TargetAddr::None {
        return Err(MirageError::Protocol(
            "FLAG_POOLED_TCP requires TargetAddr::None in ClientInit".into(),
        ));
    }
    let Ok(permit) = pool_sem.try_acquire_owned() else {
        debug!("idle pooled TCP semaphore saturated; dropping connection");
        return Ok(());
    };

    let (srv_wire, keys) = build_server_init(&parsed, psk, cfg.camouflage, cfg.cipher)?;
    stream.write_all(&srv_wire).await?;
    stream.flush().await?;

    let (c_read, c_write) = stream.into_split();
    let mut m_reader = MirageReader::new(
        PrefixedReader::new(leftover, c_read),
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        cfg.camouflage,
    );
    let shaping = cfg.effective_shaping();
    let mut m_writer = MirageWriter::new(
        c_write,
        keys.cipher,
        keys.s2c_data,
        keys.s2c_len,
        cfg.camouflage,
        &shaping,
    )?;

    let mut connect_buf = Vec::new();
    let idle_dur = Duration::from_secs(cfg.pool_idle_timeout_secs);
    let frame = tokio::select! {
        _ = shutdown.cancelled() => {
            let _ = m_writer.write_close().await;
            return Ok(());
        }
        res = tokio::time::timeout(idle_dur, m_reader.read_frame_into(&mut connect_buf)) => {
            match res {
                Ok(r) => r?,
                Err(_) => {
                    let _ = m_writer.write_close().await;
                    return Ok(());
                }
            }
        }
    };
    let Some(FrameType::Connect) = frame else {
        let _ = m_writer.write_close().await;
        return Err(MirageError::Protocol(
            "expected FrameType::Connect on pooled TCP session".into(),
        ));
    };
    let (target_addr, consumed) = TargetAddr::decode(&connect_buf)?;
    if consumed != connect_buf.len() || target_addr == TargetAddr::None {
        let _ = m_writer.write_close().await;
        return Err(MirageError::Protocol(
            "invalid target address in FrameType::Connect".into(),
        ));
    }
    drop(permit);

    let target_addrs = match resolve_and_check_targets(&target_addr, cfg.allow_private_targets).await {
        Ok(addrs) => addrs,
        Err(e) => {
            let _ = m_writer.write_close().await;
            return Err(e);
        }
    };
    let target = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(target_addrs.as_slice()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = m_writer.write_close().await;
            return Err(e.into());
        }
        Err(_) => {
            let _ = m_writer.write_close().await;
            return Err(MirageError::Protocol("target connect timeout".into()));
        }
    };
    let _ = target.set_nodelay(true);
    let _ = crate::client::protect::apply_tcp_keepalive_stream(&target);

    pump_mirage_stream(target, m_reader, m_writer, Some(shutdown)).await
}

struct UotEntry {
    socket: Arc<UdpSocket>,
    last_active: Instant,
    task: tokio::task::JoinHandle<()>,
}

async fn handle_udp_over_tcp(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    shutdown: CancellationToken,
) -> Result<()> {
    let (srv_wire, keys) = build_server_init(&parsed, psk, cfg.camouflage, cfg.cipher)?;
    stream.write_all(&srv_wire).await?;
    stream.flush().await?;

    let (c_read, c_write) = stream.into_split();
    let mut m_reader = MirageReader::new(
        PrefixedReader::new(leftover, c_read),
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        cfg.camouflage,
    );
    let shaping = cfg.effective_shaping();
    let mut m_writer = MirageWriter::new(
        c_write,
        keys.cipher,
        keys.s2c_data,
        keys.s2c_len,
        cfg.camouflage,
        &shaping,
    )?;

    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(256);
    let writer_shutdown = shutdown.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = writer_shutdown.cancelled() => break,
                item = reply_rx.recv() => {
                    let Some(encoded) = item else { break; };
                    if m_writer.write_frame(FrameType::UdpOverTcp, &encoded).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Key by (session_id, is_ipv6) so dual-stack traffic under one session never mixes families.
    let sessions: Arc<Mutex<HashMap<(u64, bool), UotEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut evict_tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = evict_tick.tick() => {
                let mut map = sessions.lock().await;
                let now = Instant::now();
                map.retain(|_, entry| {
                    let keep = now.duration_since(entry.last_active) < UOT_IDLE_TIMEOUT;
                    if !keep {
                        entry.task.abort();
                    }
                    keep
                });
            }
            frame = m_reader.read_frame() => {
                let Ok(Some((ftype, payload))) = frame else {
                    break;
                };
                if ftype != FrameType::UdpOverTcp {
                    continue;
                }
                let Ok(pkt) = UdpOverTcpPacket::decode(&payload) else {
                    continue;
                };
                let Ok(dst) = resolve_and_check_target(&pkt.addr, cfg.allow_private_targets).await else {
                    continue;
                };
                let key = (pkt.session_id, dst.is_ipv6());
                let sock = {
                    let mut map = sessions.lock().await;
                    if let Some(entry) = map.get_mut(&key) {
                        entry.last_active = Instant::now();
                        Arc::clone(&entry.socket)
                    } else {
                        if map.len() >= MAX_UOT_SESSIONS_PER_CONN {
                            continue;
                        }
                        let bind_addr = if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
                            continue;
                        };
                        let sock = Arc::new(sock);
                        let recv_sock = Arc::clone(&sock);
                        let tx = reply_tx.clone();
                        let sid = pkt.session_id;
                        let task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            while let Ok((n, src)) = recv_sock.recv_from(&mut buf).await {
                                let reply = UdpOverTcpPacket {
                                    session_id: sid,
                                    addr: TargetAddr::from_socket_addr(src),
                                    payload: buf[..n].to_vec(),
                                };
                                if let Ok(encoded) = reply.encode()
                                    && encoded.len() <= crate::protocol::MAX_FRAME_PAYLOAD
                                    && tx.send(encoded).await.is_err()
                                {
                                    break;
                                }
                            }
                        });
                        map.insert(
                            key,
                            UotEntry {
                                socket: Arc::clone(&sock),
                                last_active: Instant::now(),
                                task,
                            },
                        );
                        sock
                    }
                };
                let _ = sock.send_to(&pkt.payload, dst).await;
            }
        }
    }

    let mut map = sessions.lock().await;
    for (_, entry) in map.drain() {
        entry.task.abort();
    }
    drop(reply_tx);
    writer_task.abort();
    Ok(())
}
