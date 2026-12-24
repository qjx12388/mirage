use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::config::ServerConfig;
use crate::crypto::{SecretKey, UdpEpochCipherCache};
use crate::protocol::{
    TargetAddr, UDP_DIR_C2S, UDP_DIR_CHAFF, UDP_DIR_S2C, UdpPacket, decode_udp_datagram_cached,
    encode_udp_datagram_cached,
};
use crate::replay::{ReplayCache, SlidingWindow, unix_now};
use crate::server::tcp::resolve_and_check_target;

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_IDLE_SECS: u64 = 60;
const MAX_UDP_DNS_TASKS: usize = 64;

struct ServerUdpSession {
    client_addr: Arc<RwLock<SocketAddr>>,
    window: SlidingWindow,
    last_active: Arc<AtomicU64>,
    send_seq: Arc<AtomicU64>,
    out_v4: Option<(Arc<UdpSocket>, tokio::task::JoinHandle<()>)>,
    out_v6: Option<(Arc<UdpSocket>, tokio::task::JoinHandle<()>)>,
}

impl ServerUdpSession {
    fn abort_tasks(&self) {
        if let Some((_, t)) = &self.out_v4 {
            t.abort();
        }
        if let Some((_, t)) = &self.out_v6 {
            t.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_reply_task(
    recv_out: Arc<UdpSocket>,
    srv_sock: Arc<UdpSocket>,
    c_addr_ref: Arc<RwLock<SocketAddr>>,
    active_ref: Arc<AtomicU64>,
    seq_ref: Arc<AtomicU64>,
    udp_cache: Arc<UdpEpochCipherCache>,
    max_wire: usize,
    max_pad: usize,
    sid: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 4096];
        while let Ok((rn, src)) = recv_out.recv_from(&mut rbuf).await {
            let rnow = unix_now();
            active_ref.store(rnow, Ordering::Relaxed);
            let seq = seq_ref.fetch_add(1, Ordering::Relaxed);
            let reply = UdpPacket {
                direction: UDP_DIR_S2C,
                session_id: sid,
                seq,
                timestamp: rnow,
                addr: TargetAddr::from_socket_addr(src),
                payload: rbuf[..rn].to_vec(),
            };
            if let Ok(wire) = encode_udp_datagram_cached(&udp_cache, &reply, rnow, max_wire, max_pad) {
                let dest = *c_addr_ref.read().await;
                let _ = srv_sock.send_to(&wire, dest).await;
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn forward_udp_packet(
    pkt: UdpPacket,
    peer: SocketAddr,
    now: u64,
    socket: Arc<UdpSocket>,
    sessions: Arc<Mutex<HashMap<u64, ServerUdpSession>>>,
    cfg: Arc<ServerConfig>,
    udp_cache: Arc<UdpEpochCipherCache>,
) {
    let Ok(dst) = resolve_and_check_target(&pkt.addr, cfg.allow_private_targets).await else {
        debug!("UDP target denied for session {}", pkt.session_id);
        return;
    };
    let is_v6 = dst.is_ipv6();

    let outbound = {
        let mut map = sessions.lock().await;
        if let Some(sess) = map.get_mut(&pkt.session_id) {
            if !sess.window.check_and_mark(pkt.seq) {
                return;
            }
            sess.last_active.store(now, Ordering::Relaxed);
            // Support client NAT rebinding by updating outer address on authenticated packets.
            *sess.client_addr.write().await = peer;
            let slot = if is_v6 { &mut sess.out_v6 } else { &mut sess.out_v4 };
            if let Some((sock, _)) = slot {
                Arc::clone(sock)
            } else {
                let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
                let Ok(out) = UdpSocket::bind(bind_addr).await else {
                    return;
                };
                let out = Arc::new(out);
                let task = spawn_udp_reply_task(
                    Arc::clone(&out),
                    Arc::clone(&socket),
                    Arc::clone(&sess.client_addr),
                    Arc::clone(&sess.last_active),
                    Arc::clone(&sess.send_seq),
                    Arc::clone(&udp_cache),
                    cfg.shaping.udp_max_wire_size,
                    cfg.shaping.udp_pad_max,
                    pkt.session_id,
                );
                *slot = Some((Arc::clone(&out), task));
                out
            }
        } else {
            if map.len() >= MAX_UDP_SESSIONS {
                return;
            }
            let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(out) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            let out = Arc::new(out);
            let client_addr = Arc::new(RwLock::new(peer));
            let last_active = Arc::new(AtomicU64::new(now));
            let send_seq = Arc::new(AtomicU64::new(1));
            let task = spawn_udp_reply_task(
                Arc::clone(&out),
                Arc::clone(&socket),
                Arc::clone(&client_addr),
                Arc::clone(&last_active),
                Arc::clone(&send_seq),
                Arc::clone(&udp_cache),
                cfg.shaping.udp_max_wire_size,
                cfg.shaping.udp_pad_max,
                pkt.session_id,
            );
            let mut window = SlidingWindow::new();
            let _ = window.check_and_mark(pkt.seq);
            let (out_v4, out_v6) = if is_v6 {
                (None, Some((Arc::clone(&out), task)))
            } else {
                (Some((Arc::clone(&out), task)), None)
            };
            map.insert(
                pkt.session_id,
                ServerUdpSession {
                    client_addr,
                    window,
                    last_active,
                    send_seq,
                    out_v4,
                    out_v6,
                },
            );
            out
        }
    };
    let _ = outbound.send_to(&pkt.payload, dst).await;
}

pub async fn run_udp_server(
    socket: Arc<UdpSocket>,
    cfg: Arc<ServerConfig>,
    psk: Arc<SecretKey>,
    replay_cache: Arc<ReplayCache>,
    shutdown: CancellationToken,
) {
    let sessions: Arc<Mutex<HashMap<u64, ServerUdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let udp_cache = Arc::new(UdpEpochCipherCache::new((*psk).clone()));
    let dns_sem = Arc::new(Semaphore::new(MAX_UDP_DNS_TASKS));
    let mut buf = vec![0u8; 65535];
    let mut evict_tick = tokio::time::interval(Duration::from_secs(15));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = evict_tick.tick() => {
                let now = unix_now();
                let mut map = sessions.lock().await;
                map.retain(|_, s| {
                    let active = now.saturating_sub(s.last_active.load(Ordering::Relaxed)) < UDP_SESSION_IDLE_SECS;
                    if !active {
                        s.abort_tasks();
                    }
                    active
                });
            }
            res = socket.recv_from(&mut buf) => {
                let (n, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("UDP recv_from error: {e}");
                        continue;
                    }
                };
                let now = unix_now();
                let Ok((nonce, pkt)) = decode_udp_datagram_cached(&udp_cache, &buf[..n], now, cfg.max_clock_skew_secs) else {
                    // Silent drop on any auth or format error.
                    continue;
                };
                if pkt.direction != UDP_DIR_C2S && pkt.direction != UDP_DIR_CHAFF {
                    continue;
                }
                if !replay_cache.check_and_insert(nonce) {
                    trace!("UDP replay dropped from {peer}");
                    continue;
                }
                if pkt.direction == UDP_DIR_CHAFF {
                    continue;
                }
                if matches!(pkt.addr, TargetAddr::Domain(_, _)) {
                    let Ok(permit) = Arc::clone(&dns_sem).try_acquire_owned() else {
                        debug!("UDP DNS semaphore saturated; dropping datagram");
                        continue;
                    };
                    let socket = Arc::clone(&socket);
                    let sessions = Arc::clone(&sessions);
                    let cfg = Arc::clone(&cfg);
                    let cache = Arc::clone(&udp_cache);
                    tokio::spawn(async move {
                        let _permit = permit;
                        forward_udp_packet(pkt, peer, now, socket, sessions, cfg, cache).await;
                    });
                } else {
                    forward_udp_packet(
                        pkt,
                        peer,
                        now,
                        Arc::clone(&socket),
                        Arc::clone(&sessions),
                        Arc::clone(&cfg),
                        Arc::clone(&udp_cache),
                    )
                    .await;
                }
            }
        }
    }

    let mut map = sessions.lock().await;
    for (_, s) in map.drain() {
        s.abort_tasks();
    }
}
