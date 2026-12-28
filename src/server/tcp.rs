use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::config::{CamouflageMode, QUAD100_IPV4, ServerConfig, is_target_ip_allowed};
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
use crate::tailscale::{IpcStream, TailscaleBridge};
use crate::{MirageError, Result};

pub enum UpstreamStream {
    Direct(TcpStream),
    Tailscale(IpcStream),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Direct(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tailscale(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Direct(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Tailscale(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Direct(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tailscale(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Direct(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tailscale(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

const MAX_UOT_SESSIONS_PER_CONN: usize = 512;
const UOT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);

struct DnsCacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

struct DnsCache {
    entries: StdMutex<HashMap<String, DnsCacheEntry>>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            entries: StdMutex::new(HashMap::new()),
        }
    }

    fn get(&self, host_lower: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let mut map = self.entries.lock().expect("dns cache poisoned");
        if let Some(entry) = map.get(host_lower) {
            if now < entry.expires_at {
                return Some(entry.ips.clone());
            }
            map.remove(host_lower);
        }
        None
    }

    fn insert(&self, host_lower: String, ips: Vec<IpAddr>, now: Instant) {
        let mut map = self.entries.lock().expect("dns cache poisoned");
        if map.len() >= DNS_CACHE_MAX_ENTRIES {
            map.retain(|_, v| now < v.expires_at);
            if map.len() >= DNS_CACHE_MAX_ENTRIES
                && let Some(k) = map.keys().next().cloned()
            {
                map.remove(&k);
            }
        }
        map.insert(
            host_lower,
            DnsCacheEntry {
                ips,
                expires_at: now + DNS_CACHE_TTL,
            },
        );
    }
}

fn global_dns_cache() -> &'static DnsCache {
    static CACHE: OnceLock<DnsCache> = OnceLock::new();
    CACHE.get_or_init(DnsCache::new)
}

fn interleave_happy_eyeballs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v4 = Vec::with_capacity(addrs.len());
    let mut v6 = Vec::with_capacity(addrs.len());
    for &a in addrs {
        if a.is_ipv4() {
            v4.push(a);
        } else {
            v6.push(a);
        }
    }
    let mut out = Vec::with_capacity(addrs.len());
    let mut i4 = v4.into_iter();
    let mut i6 = v6.into_iter();
    loop {
        match (i4.next(), i6.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

/// Connects to `addrs` using IPv4-first Happy Eyeballs with a 150 ms stagger.
pub async fn connect_happy_eyeballs(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream> {
    if addrs.is_empty() {
        return Err(MirageError::Protocol("no target addresses".into()));
    }
    if addrs.len() == 1 {
        return tokio::time::timeout(timeout, TcpStream::connect(addrs[0]))
            .await
            .map_err(|_| MirageError::Protocol("target connect timeout".into()))?
            .map_err(Into::into);
    }
    let ordered = interleave_happy_eyeballs(addrs);
    let mut next_idx = 0usize;
    let mut pending = FuturesUnordered::new();
    let mut last_err: Option<std::io::Error> = None;

    tokio::time::timeout(timeout, async {
        loop {
            if pending.is_empty() && next_idx < ordered.len() {
                let addr = ordered[next_idx];
                next_idx += 1;
                pending.push(TcpStream::connect(addr));
            } else if pending.is_empty() {
                return Err(last_err
                    .map(MirageError::Io)
                    .unwrap_or_else(|| MirageError::Protocol("target connect failed".into())));
            }

            if next_idx < ordered.len() {
                tokio::select! {
                    res = pending.next() => {
                        match res {
                            Some(Ok(stream)) => return Ok(stream),
                            Some(Err(e)) => {
                                last_err = Some(e);
                                if next_idx < ordered.len() {
                                    let addr = ordered[next_idx];
                                    next_idx += 1;
                                    pending.push(TcpStream::connect(addr));
                                }
                            }
                            None => {}
                        }
                    }
                    _ = tokio::time::sleep(HAPPY_EYEBALLS_DELAY) => {
                        if next_idx < ordered.len() {
                            let addr = ordered[next_idx];
                            next_idx += 1;
                            pending.push(TcpStream::connect(addr));
                        }
                    }
                }
            } else {
                match pending.next().await {
                    Some(Ok(stream)) => return Ok(stream),
                    Some(Err(e)) => last_err = Some(e),
                    None => {
                        return Err(last_err
                            .map(MirageError::Io)
                            .unwrap_or_else(|| MirageError::Protocol("target connect failed".into())));
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| MirageError::Protocol("target connect timeout".into()))?
}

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
    tailscale: Option<Arc<TailscaleBridge>>,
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
                        let ts = tailscale.clone();
                        let sem = Arc::clone(&probe_sem);
                        let pool_sem = Arc::clone(&pool_sem);
                        let mux_sem = Arc::clone(&mux_sem);
                        let shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_client(stream, peer, cfg, psk, replay, ts, sem, pool_sem, mux_sem, shutdown).await;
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
    tailscale: Option<Arc<TailscaleBridge>>,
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
            if let Err(e) =
                handle_tcp_tunnel(stream, leftover, parsed, &cfg, &psk, tailscale.as_deref(), shutdown).await
            {
                debug!("TCP tunnel from {peer} ended: {e}");
            }
        }
        FLAG_UDP_OVER_TCP => {
            if let Err(e) =
                handle_udp_over_tcp(stream, leftover, parsed, &cfg, &psk, tailscale, shutdown).await
            {
                debug!("UDP-over-TCP tunnel from {peer} ended: {e}");
            }
        }
        FLAG_POOLED_TCP => {
            if let Err(e) = handle_pooled_tcp(
                stream,
                leftover,
                parsed,
                &cfg,
                &psk,
                tailscale.as_deref(),
                pool_sem,
                shutdown,
            )
            .await
            {
                debug!("pooled TCP session from {peer} ended: {e}");
            }
        }
        FLAG_MUX => {
            if let Err(e) =
                handle_mux(stream, leftover, parsed, &cfg, &psk, tailscale, mux_sem, shutdown).await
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
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_target_ip_allowed(ip, allow_private) {
                    return Err(MirageError::TargetDenied(ip));
                }
                return Ok(vec![SocketAddr::new(ip, *port)]);
            }
            let key = host.to_ascii_lowercase();
            let now = Instant::now();
            let ips = if let Some(cached) = global_dns_cache().get(&key, now) {
                cached
            } else {
                let mut resolved: Vec<IpAddr> = Vec::new();
                for addr in tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::net::lookup_host((host.as_str(), *port)),
                )
                .await
                .map_err(|_| MirageError::Protocol(format!("DNS resolve timed out for {host}")))?
                .map_err(|e| MirageError::Protocol(format!("DNS resolve failed for {host}: {e}")))?
                {
                    let ip = addr.ip();
                    if !resolved.contains(&ip) {
                        resolved.push(ip);
                    }
                }
                if resolved.is_empty() {
                    return Err(MirageError::Protocol(format!("no addresses for {host}")));
                }
                global_dns_cache().insert(key, resolved.clone(), now);
                resolved
            };
            let mut addrs = Vec::with_capacity(ips.len());
            for ip in ips {
                if !is_target_ip_allowed(ip, allow_private) {
                    return Err(MirageError::TargetDenied(ip));
                }
                addrs.push(SocketAddr::new(ip, *port));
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

/// Connects to `target` over Tailscale (for Tailnet IPs, accepted subnet routes, MagicDNS
/// names, or public IPs when `exit_node_mode = "all"`) or directly via host TCP.
/// Preserves the SSRF guard: loopback, metadata/link-local, and non-accepted RFC1918 remain
/// denied when `allow_private` is false even when `[tailscale]` is enabled.
pub async fn connect_upstream_tcp(
    target: &TargetAddr,
    allow_private: bool,
    ts: Option<&TailscaleBridge>,
) -> Result<UpstreamStream> {
    if let Some(bridge) = ts {
        let (ip_opt, port, domain_opt) = match target {
            TargetAddr::V4(ip, p) => (Some(IpAddr::V4(*ip)), *p, None),
            TargetAddr::V6(ip, p) => (Some(IpAddr::V6(*ip)), *p, None),
            TargetAddr::Domain(host, p) => match host.parse::<IpAddr>() {
                Ok(ip) => (Some(ip), *p, None),
                Err(_) => (None, *p, Some(host.as_str())),
            },
            TargetAddr::None => return Err(MirageError::Protocol("missing target address".into())),
        };
        if port == 0 {
            return Err(MirageError::Protocol("target port cannot be 0".into()));
        }
        if let Some(ip) = ip_opt {
            if bridge.is_tailnet_or_accepted_ip(ip) {
                let s = bridge.dial_tcp(&SocketAddr::new(ip, port).to_string()).await?;
                return Ok(UpstreamStream::Tailscale(s));
            }
            if !is_target_ip_allowed(ip, allow_private) {
                return Err(MirageError::TargetDenied(ip));
            }
            if bridge.should_route_ip(ip) {
                let s = bridge.dial_tcp(&SocketAddr::new(ip, port).to_string()).await?;
                return Ok(UpstreamStream::Tailscale(s));
            }
        } else if let Some(host) = domain_opt
            && bridge.should_route_dns_name(host)
        {
            let s = bridge.dial_tcp(&format!("{host}:{port}")).await?;
            return Ok(UpstreamStream::Tailscale(s));
        }
    }

    let target_addrs = resolve_and_check_targets(target, allow_private).await?;
    let stream = connect_happy_eyeballs(&target_addrs, Duration::from_secs(10)).await?;
    let _ = stream.set_nodelay(true);
    let _ = crate::client::protect::apply_tcp_keepalive_stream(&stream);
    Ok(UpstreamStream::Direct(stream))
}

/// Checks whether a server-side UDP target should be forwarded through Tailscale
/// (returning `Ok(Some((target_str, is_quad100_dns)))`), rejected by SSRF guard, or
/// handled by normal host UDP (`Ok(None)`).
pub fn should_route_server_udp_via_tailscale(
    target: &TargetAddr,
    allow_private: bool,
    ts: Option<&TailscaleBridge>,
) -> Result<Option<(String, bool)>> {
    let Some(bridge) = ts else {
        return Ok(None);
    };
    let (ip_opt, port, domain_opt) = match target {
        TargetAddr::V4(ip, p) => (Some(IpAddr::V4(*ip)), *p, None),
        TargetAddr::V6(ip, p) => (Some(IpAddr::V6(*ip)), *p, None),
        TargetAddr::Domain(host, p) => match host.parse::<IpAddr>() {
            Ok(ip) => (Some(ip), *p, None),
            Err(_) => (None, *p, Some(host.as_str())),
        },
        TargetAddr::None => return Err(MirageError::Protocol("missing target address".into())),
    };
    if port == 0 {
        return Err(MirageError::Protocol("target port cannot be 0".into()));
    }
    if let Some(ip) = ip_opt {
        if ip == IpAddr::V4(QUAD100_IPV4) && port == 53 && bridge.magic_dns_enabled() {
            return Ok(Some((SocketAddr::new(ip, port).to_string(), true)));
        }
        if bridge.is_tailnet_or_accepted_ip(ip) {
            return Ok(Some((SocketAddr::new(ip, port).to_string(), false)));
        }
        if !is_target_ip_allowed(ip, allow_private) {
            return Err(MirageError::TargetDenied(ip));
        }
        if bridge.should_route_ip(ip) {
            return Ok(Some((SocketAddr::new(ip, port).to_string(), false)));
        }
    } else if let Some(host) = domain_opt
        && bridge.should_route_dns_name(host)
    {
        return Ok(Some((format!("{host}:{port}"), false)));
    }
    Ok(None)
}

async fn handle_tcp_tunnel(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    tailscale: Option<&TailscaleBridge>,
    shutdown: CancellationToken,
) -> Result<()> {
    let _ = crate::crypto::select_server_cipher(
        cfg.cipher,
        parsed.cipher_offer,
        parsed.cipher_prefer,
    )?;
    let target = connect_upstream_tcp(&parsed.target, cfg.allow_private_targets, tailscale).await?;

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

#[allow(clippy::too_many_arguments)]
async fn handle_pooled_tcp(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    tailscale: Option<&TailscaleBridge>,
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

    let target = match connect_upstream_tcp(&target_addr, cfg.allow_private_targets, tailscale).await
    {
        Ok(s) => s,
        Err(e) => {
            let _ = m_writer.write_close().await;
            return Err(e);
        }
    };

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
    tailscale: Option<Arc<TailscaleBridge>>,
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
    let ts_udp_sem = Arc::new(Semaphore::new(64));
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
                match should_route_server_udp_via_tailscale(
                    &pkt.addr,
                    cfg.allow_private_targets,
                    tailscale.as_deref(),
                ) {
                    Ok(Some((target_str, is_dns))) => {
                        if let Some(ts) = tailscale.clone()
                            && let Ok(permit) = Arc::clone(&ts_udp_sem).try_acquire_owned()
                        {
                            let tx = reply_tx.clone();
                            let sid = pkt.session_id;
                            let reply_addr = pkt.addr;
                            let data = pkt.payload;
                            tokio::spawn(async move {
                                let _permit = permit;
                                let res = if is_dns {
                                    ts.query_dns(&data).await
                                } else {
                                    ts.send_udp(&target_str, &data, 5000).await
                                };
                                if let Ok(resp) = res {
                                    let reply = UdpOverTcpPacket {
                                        session_id: sid,
                                        addr: reply_addr,
                                        payload: resp,
                                    };
                                    if let Ok(encoded) = reply.encode()
                                        && encoded.len() <= crate::protocol::MAX_FRAME_PAYLOAD
                                    {
                                        let _ = tx.send(encoded).await;
                                    }
                                }
                            });
                        }
                        continue;
                    }
                    Err(_) => continue,
                    Ok(None) => {}
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn dns_cache_enforces_ssrf_and_happy_eyeballs_falls_back() {
        let host = "unit-cache-ssrf.invalid";
        let now = Instant::now();
        global_dns_cache().insert(
            host.to_string(),
            vec!["127.0.0.1".parse().unwrap()],
            now,
        );
        let target = TargetAddr::Domain(host.to_string(), 443);
        let allowed = resolve_and_check_targets(&target, true).await.unwrap();
        assert_eq!(allowed, vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]);
        let denied = resolve_and_check_targets(&target, false).await;
        assert!(matches!(denied, Err(MirageError::TargetDenied(_))));

        // First port refuses immediately; Happy Eyeballs falls back to working listener.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { ok_listener.accept().await });
        let stream = connect_happy_eyeballs(&[closed_addr, ok_addr], Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), ok_addr);
        let _ = accept.await.unwrap().unwrap();
    }
}
