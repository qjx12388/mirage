use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::ServerConfig;
use crate::crypto::{SecretKey, UdpEpochCipherCache};
use crate::obfs::SessionRng;
use crate::protocol::{
    TargetAddr, UDP_DIR_C2S, UDP_DIR_CHAFF, UDP_DIR_S2C, UdpPacket, decode_udp_datagram_into,
    encode_udp_datagram_into,
};
use crate::replay::{ReplayCache, SlidingWindow, unix_now};
use crate::rudp::{MAX_RUDP_WIRE, ServerRudpManager};
use crate::server::tcp::{resolve_and_check_target, should_route_server_udp_via_tailscale};
use crate::tailscale::TailscaleBridge;

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_IDLE_SECS: u64 = 60;
const MAX_UDP_DNS_TASKS: usize = 64;
const UDP_BURST_DRAIN_LIMIT: usize = 31;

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
        let Ok(mut rng) = SessionRng::from_os() else {
            return;
        };
        let mut rbuf = vec![0u8; 4096];
        let mut wire_buf = Vec::with_capacity(max_wire);
        while let Ok((first_n, first_src)) = recv_out.recv_from(&mut rbuf).await {
            let mut cur = Some((first_n, first_src));
            for burst in 0..=UDP_BURST_DRAIN_LIMIT {
                let Some((rn, src)) = cur.take() else { break };
                let rnow = unix_now();
                active_ref.store(rnow, Ordering::Relaxed);
                let seq = seq_ref.fetch_add(1, Ordering::Relaxed);
                let addr = TargetAddr::from_socket_addr(src);
                if encode_udp_datagram_into(
                    &udp_cache,
                    &mut rng,
                    UDP_DIR_S2C,
                    sid,
                    seq,
                    rnow,
                    &addr,
                    &rbuf[..rn],
                    rnow,
                    max_wire,
                    max_pad,
                    &mut wire_buf,
                )
                .is_ok()
                {
                    let dest = *c_addr_ref.read().await;
                    let _ = srv_sock.send_to(&wire_buf, dest).await;
                }
                if burst < UDP_BURST_DRAIN_LIMIT {
                    cur = recv_out.try_recv_from(&mut rbuf).ok();
                }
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
    tailscale: Option<Arc<TailscaleBridge>>,
    ts_udp_sem: Arc<Semaphore>,
) {
    match should_route_server_udp_via_tailscale(
        &pkt.addr,
        cfg.allow_private_targets,
        tailscale.as_deref(),
    ) {
        Ok(Some((target_str, is_dns))) => {
            if let Some(ts) = tailscale
                && let Ok(permit) = ts_udp_sem.try_acquire_owned()
            {
                let shaping = cfg.effective_shaping();
                tokio::spawn(async move {
                    let _permit = permit;
                    let res = if is_dns {
                        ts.query_dns(&pkt.payload).await
                    } else {
                        ts.send_udp(&target_str, &pkt.payload, 5000).await
                    };
                    if let Ok(resp) = res
                        && let Ok(mut rng) = SessionRng::from_os()
                    {
                        let rnow = unix_now();
                        let mut wire = Vec::with_capacity(shaping.udp_max_wire_size);
                        if encode_udp_datagram_into(
                            &udp_cache,
                            &mut rng,
                            UDP_DIR_S2C,
                            pkt.session_id,
                            pkt.seq,
                            rnow,
                            &pkt.addr,
                            &resp,
                            rnow,
                            shaping.udp_max_wire_size,
                            shaping.udp_pad_max,
                            &mut wire,
                        )
                        .is_ok()
                        {
                            let _ = socket.send_to(&wire, peer).await;
                        }
                    }
                });
            }
            return;
        }
        Err(_) => {
            debug!("UDP target denied for session {}", pkt.session_id);
            return;
        }
        Ok(None) => {}
    }
    let Ok(dst) = resolve_and_check_target(&pkt.addr, cfg.allow_private_targets).await else {
        debug!("UDP target denied for session {}", pkt.session_id);
        return;
    };
    let is_v6 = dst.is_ipv6();

    let (outbound, rebind_client_addr) = {
        let mut map = sessions.lock().await;
        if let Some(sess) = map.get_mut(&pkt.session_id) {
            if !sess.window.check_and_mark(pkt.seq) {
                return;
            }
            sess.last_active.store(now, Ordering::Relaxed);
            // Support client NAT rebinding after releasing `sessions` lock.
            let c_addr_ref = Arc::clone(&sess.client_addr);
            let slot = if is_v6 { &mut sess.out_v6 } else { &mut sess.out_v4 };
            let sock = if let Some((sock, _)) = slot {
                Arc::clone(sock)
            } else {
                let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
                let Ok(out) = UdpSocket::bind(bind_addr).await else {
                    return;
                };
                let out = Arc::new(out);
                let shaping = cfg.effective_shaping();
                let task = spawn_udp_reply_task(
                    Arc::clone(&out),
                    Arc::clone(&socket),
                    Arc::clone(&sess.client_addr),
                    Arc::clone(&sess.last_active),
                    Arc::clone(&sess.send_seq),
                    Arc::clone(&udp_cache),
                    shaping.udp_max_wire_size,
                    shaping.udp_pad_max,
                    pkt.session_id,
                );
                *slot = Some((Arc::clone(&out), task));
                out
            };
            (sock, Some(c_addr_ref))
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
            let shaping = cfg.effective_shaping();
            let task = spawn_udp_reply_task(
                Arc::clone(&out),
                Arc::clone(&socket),
                Arc::clone(&client_addr),
                Arc::clone(&last_active),
                Arc::clone(&send_seq),
                Arc::clone(&udp_cache),
                shaping.udp_max_wire_size,
                shaping.udp_pad_max,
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
            (out, None)
        }
    };
    if let Some(c_addr_ref) = rebind_client_addr
        && *c_addr_ref.read().await != peer
    {
        *c_addr_ref.write().await = peer;
    }
    let _ = outbound.send_to(&pkt.payload, dst).await;
}

pub async fn run_udp_server(
    socket: Arc<UdpSocket>,
    cfg: Arc<ServerConfig>,
    psk: Arc<SecretKey>,
    replay_cache: Arc<ReplayCache>,
    tailscale: Option<Arc<TailscaleBridge>>,
    shutdown: CancellationToken,
) {
    let sessions: Arc<Mutex<HashMap<u64, ServerUdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let udp_cache = Arc::new(UdpEpochCipherCache::new((*psk).clone()));
    let mut rudp_mgr = ServerRudpManager::new(
        cfg.max_rudp_sessions,
        cfg.rudp_max_down_mbps,
        cfg.rudp_max_up_mbps,
    );
    let dns_sem = Arc::new(Semaphore::new(MAX_UDP_DNS_TASKS));
    let ts_udp_sem = Arc::new(Semaphore::new(256));
    let mut buf = vec![0u8; 65535];
    let mut decode_scratch = Vec::new();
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
                drop(map);
                rudp_mgr.evict();
            }
            res = socket.recv_from(&mut buf) => {
                let (first_n, first_peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("UDP recv_from error: {e}");
                        continue;
                    }
                };
                let mut cur = Some((first_n, first_peer));
                for burst in 0..=UDP_BURST_DRAIN_LIMIT {
                    let Some((n, peer)) = cur.take() else { break };
                    // O(1) fast-path for active Mirage v2.2 RUDP sessions (zero XAES envelope overhead).
                    if (32..=MAX_RUDP_WIRE).contains(&n) {
                        let cid = u64::from_be_bytes(buf[0..8].try_into().expect("8 bytes"));
                        if let Some(entry) = rudp_mgr.sessions.get(&cid) {
                            let _ = entry.tx.try_send((buf[..n].to_vec(), peer));
                            if burst < UDP_BURST_DRAIN_LIMIT {
                                cur = socket.try_recv_from(&mut buf).ok();
                            }
                            continue;
                        }
                    }
                    let now = unix_now();
                    if let Ok((nonce, pkt)) = decode_udp_datagram_into(
                        &udp_cache,
                        &buf[..n],
                        now,
                        cfg.max_clock_skew_secs,
                        &mut decode_scratch,
                    )
                        && (pkt.direction == crate::protocol::UDP_DIR_RUDP_INIT
                            || pkt.direction == UDP_DIR_C2S
                            || pkt.direction == UDP_DIR_CHAFF)
                        && replay_cache.check_and_insert(nonce)
                        && pkt.direction != UDP_DIR_CHAFF
                    {
                        if pkt.direction == crate::protocol::UDP_DIR_RUDP_INIT {
                            rudp_mgr
                                .handle_init(
                                    nonce,
                                    pkt.seq,
                                    &pkt.payload,
                                    peer,
                                    Arc::clone(&socket),
                                    Arc::clone(&psk),
                                    Arc::clone(&udp_cache),
                                    cfg.cipher,
                                    cfg.allow_private_targets,
                                    cfg.effective_shaping(),
                                    tailscale.clone(),
                                    shutdown.clone(),
                                )
                                .await;
                        } else if matches!(pkt.addr, TargetAddr::Domain(_, _)) {
                            if let Ok(permit) = Arc::clone(&dns_sem).try_acquire_owned() {
                                let socket = Arc::clone(&socket);
                                let sessions = Arc::clone(&sessions);
                                let cfg = Arc::clone(&cfg);
                                let cache = Arc::clone(&udp_cache);
                                let ts = tailscale.clone();
                                let sem = Arc::clone(&ts_udp_sem);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    forward_udp_packet(pkt, peer, now, socket, sessions, cfg, cache, ts, sem).await;
                                });
                            } else {
                                debug!("UDP DNS semaphore saturated; dropping datagram");
                            }
                        } else {
                            forward_udp_packet(
                                pkt,
                                peer,
                                now,
                                Arc::clone(&socket),
                                Arc::clone(&sessions),
                                Arc::clone(&cfg),
                                Arc::clone(&udp_cache),
                                tailscale.clone(),
                                Arc::clone(&ts_udp_sem),
                            )
                            .await;
                        }
                    }
                    if burst < UDP_BURST_DRAIN_LIMIT {
                        cur = socket.try_recv_from(&mut buf).ok();
                    }
                }
            }
        }
    }

    for (_, e) in rudp_mgr.sessions.drain() {
        e.shutdown.cancel();
    }
    let mut map = sessions.lock().await;
    for (_, s) in map.drain() {
        s.abort_tasks();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CamouflageMode, CipherPreference, ShapingConfig, decode_psk, generate_psk};
    use crate::server::tune_server_udp_socket;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn forward_udp_releases_sessions_lock_before_client_addr_write() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, src)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], src).await;
            }
        });

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        tune_server_udp_socket(&srv_sock);
        let psk = generate_psk().unwrap();
        let cache = Arc::new(UdpEpochCipherCache::new(decode_psk(&psk).unwrap()));
        let cfg = Arc::new(ServerConfig {
            tcp_listen: "127.0.0.1:0".parse().unwrap(),
            udp_listen: None,
            psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            fallback_addr: None,
            max_clock_skew_secs: 60,
            allow_private_targets: true,
            max_probe_tasks: 8,
            max_idle_pool_sessions: 8,
            pool_idle_timeout_secs: 60,
            max_mux_sessions: 64,
            max_rudp_sessions: 32,
            rudp_max_down_mbps: 200,
            rudp_max_up_mbps: 100,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tailscale: crate::config::TailscaleConfig::default(),
        });

        let sessions: Arc<Mutex<HashMap<u64, ServerUdpSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let client_addr_ref = Arc::new(RwLock::new("127.0.0.1:10001".parse().unwrap()));
        let out_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let noop_task = tokio::spawn(async {});
        let mut window = SlidingWindow::new();
        assert!(window.check_and_mark(1));
        sessions.lock().await.insert(
            42,
            ServerUdpSession {
                client_addr: Arc::clone(&client_addr_ref),
                window,
                last_active: Arc::new(AtomicU64::new(unix_now())),
                send_seq: Arc::new(AtomicU64::new(1)),
                out_v4: Some((out_sock, noop_task)),
                out_v6: None,
            },
        );

        // Hold client_addr write lock; forward_udp_packet must NOT hold sessions.lock() while waiting.
        let write_guard = client_addr_ref.write().await;
        let new_peer: SocketAddr = "127.0.0.1:20002".parse().unwrap();
        let pkt = UdpPacket {
            direction: UDP_DIR_C2S,
            session_id: 42,
            seq: 2,
            timestamp: unix_now(),
            addr: TargetAddr::V4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            payload: b"rebind".to_vec(),
        };
        let fwd = tokio::spawn(forward_udp_packet(
            pkt,
            new_peer,
            unix_now(),
            Arc::clone(&srv_sock),
            Arc::clone(&sessions),
            cfg,
            cache,
            None,
            Arc::new(Semaphore::new(8)),
        ));
        tokio::time::sleep(Duration::from_millis(40)).await;
        // If sessions.lock() were still held across client_addr.write().await, try_lock would fail.
        let map_guard = sessions
            .try_lock()
            .expect("sessions lock must be released before awaiting client_addr write lock");
        drop(map_guard);
        drop(write_guard);

        fwd.await.unwrap();
        assert_eq!(*client_addr_ref.read().await, new_peer);
        echo_task.abort();
    }
}
