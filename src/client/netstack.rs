use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::client::router::{DnsDestination, FlowDestination, route_dns, route_flow};
use crate::client::tcp::MirageTcpClient;
use crate::client::udp::{MirageUdpClient, UdpReply};
use crate::config::{TunConfig, ipv4_in_cidr};
use crate::protocol::TargetAddr;
use crate::tailscale::TailscaleBridge;
use crate::{MirageError, Result};

/// Rootless-testable bridge connecting raw L3 IP packet channels (`tun_rx`/`tun_tx`)
/// to `netstack-smoltcp` and dispatching TCP/UDP flows through the Mirage client.
#[allow(clippy::too_many_arguments)]
pub async fn run_netstack_bridge(
    tun_rx: mpsc::Receiver<Vec<u8>>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    bypass_ips: HashSet<IpAddr>,
    bypass_cidrs: Vec<(Ipv4Addr, u8)>,
    tcp_client: Arc<MirageTcpClient>,
    udp_client: Arc<MirageUdpClient>,
    shutdown: CancellationToken,
) -> Result<()> {
    run_netstack_bridge_with_window(
        tun_rx,
        tun_tx,
        mtu,
        TunConfig::default().tcp_window_bytes,
        bypass_ips,
        bypass_cidrs,
        tcp_client,
        udp_client,
        shutdown,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_netstack_bridge_with_window(
    tun_rx: mpsc::Receiver<Vec<u8>>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    tcp_window_bytes: u32,
    bypass_ips: HashSet<IpAddr>,
    bypass_cidrs: Vec<(Ipv4Addr, u8)>,
    tcp_client: Arc<MirageTcpClient>,
    udp_client: Arc<MirageUdpClient>,
    shutdown: CancellationToken,
) -> Result<()> {
    run_netstack_bridge_with_tailscale(
        tun_rx,
        tun_tx,
        mtu,
        tcp_window_bytes,
        bypass_ips,
        bypass_cidrs,
        tcp_client,
        udp_client,
        None,
        shutdown,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_netstack_bridge_with_tailscale(
    mut tun_rx: mpsc::Receiver<Vec<u8>>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    mtu: usize,
    tcp_window_bytes: u32,
    bypass_ips: HashSet<IpAddr>,
    bypass_cidrs: Vec<(Ipv4Addr, u8)>,
    tcp_client: Arc<MirageTcpClient>,
    udp_client: Arc<MirageUdpClient>,
    tailscale: Option<Arc<TailscaleBridge>>,
    shutdown: CancellationToken,
) -> Result<()> {
    let filter_ips = bypass_ips.clone();
    let filter_cidrs = bypass_cidrs.clone();

    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(false)
        .mtu(mtu)
        .stack_buffer_size(1024)
        .tcp_buffer_size(512)
        .udp_buffer_size(512)
        .tcp_recv_buffer_size(tcp_window_bytes)
        .tcp_send_buffer_size(tcp_window_bytes)
        .add_ip_filter_fn(move |src, dst| {
            if src.is_multicast() || dst.is_multicast() {
                return false;
            }
            if filter_ips.contains(dst) || filter_ips.contains(src) {
                return false;
            }
            if let IpAddr::V4(dst_v4) = dst {
                for (net, prefix) in &filter_cidrs {
                    if ipv4_in_cidr(*dst_v4, *net, *prefix) {
                        return false;
                    }
                }
            }
            true
        })
        .build()
        .map_err(|e| MirageError::Tun(format!("failed to build netstack: {e}")))?;

    let mut tcp_listener = tcp_listener
        .ok_or_else(|| MirageError::Tun("netstack TCP listener missing".into()))?;
    let udp_socket = udp_socket
        .ok_or_else(|| MirageError::Tun("netstack UDP socket missing".into()))?;

    let runner_task = runner.map(tokio::spawn);
    let (mut stack_sink, mut stack_stream) = stack.split();
    let (mut udp_read, mut udp_write) = udp_socket.split();

    let s_tun_in = shutdown.clone();
    let tun_in_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = s_tun_in.cancelled() => break,
                pkt = tun_rx.recv() => {
                    let Some(pkt) = pkt else { break; };
                    if let Err(e) = stack_sink.send(pkt).await {
                        warn!("failed sending packet to netstack: {e}");
                        break;
                    }
                }
            }
        }
    });

    let s_tun_out = shutdown.clone();
    let tun_out_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = s_tun_out.cancelled() => break,
                item = stack_stream.next() => {
                    match item {
                        Some(Ok(pkt)) => {
                            if tun_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            warn!("netstack output error: {e}");
                        }
                        None => break,
                    }
                }
            }
        }
    });

    let s_tcp = shutdown.clone();
    let ts_tcp = tailscale.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = s_tcp.cancelled() => break,
                item = tcp_listener.next() => {
                    let Some((mut stream, local, remote)) = item else { break; };
                    let client = Arc::clone(&tcp_client);
                    let flow_ts = ts_tcp.clone();
                    let flow_shutdown = s_tcp.clone();
                    tokio::spawn(async move {
                        trace!("TUN TCP {local} -> {remote}");
                        if route_flow(flow_ts.as_deref(), remote) == FlowDestination::Tailscale
                            && let Some(ts) = flow_ts
                        {
                            match ts.dial_tcp(&remote.to_string()).await {
                                Ok(mut peer) => {
                                    let _ = tokio::select! {
                                        _ = flow_shutdown.cancelled() => Ok((0, 0)),
                                        res = tokio::io::copy_bidirectional(&mut stream, &mut peer) => res,
                                    };
                                }
                                Err(e) => {
                                    debug!("TUN Tailscale TCP {local} -> {remote} failed: {e}");
                                }
                            }
                            return;
                        }
                        let target = TargetAddr::from_socket_addr(remote);
                        if let Err(e) = client
                            .proxy_bidirectional_with_shutdown(stream, target, Some(flow_shutdown))
                            .await
                        {
                            debug!("TUN TCP proxy {local} -> {remote} ended: {e}");
                        }
                    });
                }
            }
        }
    });

    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReply>(1024);
    let s_udp_out = shutdown.clone();
    let udp_write_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = s_udp_out.cancelled() => break,
                reply = udp_reply_rx.recv() => {
                    let Some(r) = reply else { break; };
                    // netstack-smoltcp WriteHalf expects (payload, src=remote, dst=local).
                    if let Err(e) = udp_write.send((r.payload, r.remote, r.local)).await {
                        debug!("netstack UDP write failed: {e}");
                    }
                }
            }
        }
    });

    let s_udp_in = shutdown.clone();
    let ts_udp = tailscale;
    let ts_udp_sem = Arc::new(Semaphore::new(256));
    let udp_read_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = s_udp_in.cancelled() => break,
                item = udp_read.next() => {
                    let Some((payload, local, remote)) = item else { break; };
                    trace!("TUN UDP {local} -> {remote} ({} B)", payload.len());
                    if route_dns(ts_udp.as_deref(), remote, &payload) == DnsDestination::TailscaleMagicDns
                        && let Some(ts) = ts_udp.clone()
                    {
                        if let Ok(permit) = Arc::clone(&ts_udp_sem).try_acquire_owned() {
                            let tx = udp_reply_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                match ts.query_dns(&payload).await {
                                    Ok(resp) => {
                                        let _ = tx.send(UdpReply { local, remote, payload: resp }).await;
                                    }
                                    Err(e) => debug!("TUN MagicDNS query failed: {e}"),
                                }
                            });
                        }
                        continue;
                    }
                    if route_flow(ts_udp.as_deref(), remote) == FlowDestination::Tailscale
                        && let Some(ts) = ts_udp.clone()
                    {
                        if let Ok(permit) = Arc::clone(&ts_udp_sem).try_acquire_owned() {
                            let tx = udp_reply_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                // shortcut: per-datagram /v1/udp instead of stateful /v1/udp/mux, upgrade if stateful UDP peer apps need fixed source ports
                                match ts.send_udp(&remote.to_string(), &payload, 5000).await {
                                    Ok(resp) => {
                                        let _ = tx.send(UdpReply { local, remote, payload: resp }).await;
                                    }
                                    Err(e) => debug!("TUN Tailscale UDP {remote} failed: {e}"),
                                }
                            });
                        }
                        continue;
                    }
                    if let Err(e) = udp_client
                        .send_datagram(
                            0,
                            local,
                            TargetAddr::from_socket_addr(remote),
                            &payload,
                            &udp_reply_tx,
                        )
                        .await
                    {
                        debug!("TUN UDP send failed: {e}");
                    }
                }
            }
        }
    });

    shutdown.cancelled().await;
    tun_in_task.abort();
    tun_out_task.abort();
    tcp_task.abort();
    udp_read_task.abort();
    udp_write_task.abort();
    if let Some(rt) = runner_task {
        rt.abort();
    }
    Ok(())
}
