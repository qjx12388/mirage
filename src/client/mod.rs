pub mod dns;
pub mod mux;
pub mod netstack;
pub mod protect;
pub mod route;
pub mod router;
pub mod tcp;
pub mod tun_dev;
pub mod udp;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use std::time::Duration;

use crate::config::{ClientConfig, TransportMode, decode_psk, ipv4_in_cidr, parse_ipv4_cidr};
use crate::client::protect::detect_default_route;
use crate::client::route::RouteGuard;
use crate::client::tcp::MirageTcpClient;
use crate::client::udp::MirageUdpClient;
use crate::rudp::{MirageRudpClient, RudpClientConfig};
use crate::tailscale::TailscaleBridge;
use crate::{MirageError, Result};

async fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = tokio::net::lookup_host(endpoint)
        .await
        .map_err(|e| MirageError::Config(format!("failed to resolve '{endpoint}': {e}")))?;
    addrs
        .next()
        .ok_or_else(|| MirageError::Config(format!("no addresses resolved for '{endpoint}'")))
}

pub async fn run_client(mut cfg: ClientConfig, force_auto_route: bool) -> Result<()> {
    cfg.validate()?;
    if force_auto_route {
        cfg.tun.auto_route = true;
    }
    if !cfg.tun.enabled {
        return Err(MirageError::Config("tun.enabled must be true".into()));
    }

    let psk = Arc::new(decode_psk(&cfg.psk)?);
    let server_tcp = resolve_endpoint(&cfg.server_tcp).await?;
    let server_udp = resolve_endpoint(cfg.effective_server_udp()).await?;

    let detected_route = if cfg.tun.enabled {
        detect_default_route().ok()
    } else {
        None
    };

    let outbound_iface = cfg
        .tun
        .outbound_interface
        .clone()
        .or_else(|| detected_route.as_ref().map(|r| r.interface.clone()));

    let shutdown = CancellationToken::new();
    let port_ranges = cfg.effective_port_ranges()?;
    let hop_interval = Duration::from_secs(cfg.hop_interval_secs.unwrap_or(30));
    let shaping = cfg.effective_shaping();
    let mut tcp_client = MirageTcpClient::with_pool_mux_cipher_and_ports(
        server_tcp,
        port_ranges.clone(),
        Arc::clone(&psk),
        cfg.camouflage,
        cfg.tls_sni.clone(),
        cfg.cipher,
        shaping.clone(),
        outbound_iface.clone(),
        cfg.pool.clone(),
        cfg.mux.clone(),
        shutdown.clone(),
    );
    if cfg.transport != TransportMode::Tcp {
        let rudp_client = MirageRudpClient::new(
            RudpClientConfig {
                server_udp,
                port_ranges: port_ranges.clone(),
                hop_interval,
                psk: Arc::clone(&psk),
                cipher_pref: cfg.cipher,
                max_clock_skew_secs: cfg.max_clock_skew_secs,
                up_mbps: cfg.up_mbps,
                down_mbps: cfg.down_mbps,
                fec: cfg.fec,
                shaping: shaping.clone(),
                outbound_iface: outbound_iface.clone(),
            },
            shutdown.clone(),
        );
        if cfg.transport == TransportMode::Rudp {
            let _ = rudp_client.get_or_connect().await;
        }
        if let Some(inner) = Arc::get_mut(&mut tcp_client) {
            let updated = std::mem::replace(
                inner,
                MirageTcpClient::new(
                    server_tcp,
                    Arc::clone(&psk),
                    cfg.camouflage,
                    cfg.tls_sni.clone(),
                    shaping.clone(),
                    outbound_iface.clone(),
                ),
            )
            .with_rudp(rudp_client, cfg.transport);
            *inner = updated;
        }
    }
    tcp_client.warmup();
    let udp_client = MirageUdpClient::with_port_rotation(
        server_udp,
        port_ranges,
        hop_interval,
        psk,
        cfg.udp_mode,
        cfg.max_clock_skew_secs,
        shaping,
        outbound_iface.as_deref(),
        Arc::clone(&tcp_client),
        Some(cfg.tun.peer),
        cfg.tun.dns_override,
        5,
        Duration::from_secs(5),
        Duration::from_secs(120),
        shutdown.clone(),
    )?;

    let mut tasks = Vec::new();
    let mut route_guard: Option<RouteGuard> = None;
    let tailscale = if cfg.tailscale.enabled {
        let ts = TailscaleBridge::start(
            cfg.tailscale.clone(),
            outbound_iface.clone(),
            shutdown.clone(),
        )
        .await?;
        Some(Arc::new(ts))
    } else {
        None
    };

    if cfg.tun.enabled {
        let (tun_dev, tun_name, offload_active) = tun_dev::create_tun_device(&cfg.tun)?;
        info!(
            "TUN device {tun_name} up ({}/{} peer {}, mtu={}, offload={}, tcp_window={}, outbound_iface={:?})",
            cfg.tun.address,
            cfg.tun.prefix_len,
            cfg.tun.peer,
            cfg.tun.mtu,
            offload_active,
            cfg.tun.tcp_window_bytes,
            outbound_iface
        );

        if cfg.tun.auto_route {
            let mut bypass_v4 = Vec::new();
            if let IpAddr::V4(v4) = server_tcp.ip() {
                bypass_v4.push(v4);
            }
            if let IpAddr::V4(v4) = server_udp.ip() {
                bypass_v4.push(v4);
            }
            if bypass_v4.is_empty() {
                return Err(MirageError::Routing(
                    "auto_route currently supports IPv4 server endpoints only".into(),
                ));
            }
            let orig_gw = detected_route
                .as_ref()
                .map(|r| r.gateway)
                .ok_or_else(|| MirageError::Routing("could not detect original IPv4 gateway".into()))?;
            route_guard = Some(RouteGuard::install(bypass_v4, orig_gw, &tun_name)?);
        }

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(1024);

        let dev_rx = Arc::clone(&tun_dev);
        let s_rx = shutdown.clone();
        let mtu = cfg.tun.mtu as usize;
        #[cfg(target_os = "linux")]
        if offload_active {
            tasks.push(tokio::spawn(async move {
                let mut original_buffer = vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN + 65535];
                let mut bufs = vec![vec![0u8; mtu.max(1500) + 64]; tun_rs::IDEAL_BATCH_SIZE];
                let mut sizes = vec![0usize; tun_rs::IDEAL_BATCH_SIZE];
                loop {
                    tokio::select! {
                        _ = s_rx.cancelled() => break,
                        res = dev_rx.recv_multiple(&mut original_buffer, &mut bufs, &mut sizes, 0) => {
                            match res {
                                Ok(count) => {
                                    for i in 0..count {
                                        let n = sizes[i];
                                        if n > 0 && tun_in_tx.send(bufs[i][..n].to_vec()).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!("TUN recv_multiple error: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        } else {
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; mtu.max(1500) + 64];
                loop {
                    tokio::select! {
                        _ = s_rx.cancelled() => break,
                        res = dev_rx.recv(&mut buf) => {
                            match res {
                                Ok(n) if n > 0 => {
                                    if tun_in_tx.send(buf[..n].to_vec()).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(_) => continue,
                                Err(e) => {
                                    warn!("TUN recv error: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = offload_active;
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; mtu.max(1500) + 64];
                loop {
                    tokio::select! {
                        _ = s_rx.cancelled() => break,
                        res = dev_rx.recv(&mut buf) => {
                            match res {
                                Ok(n) if n > 0 => {
                                    if tun_in_tx.send(buf[..n].to_vec()).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(_) => continue,
                                Err(e) => {
                                    warn!("TUN recv error: {e}");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }

        let dev_tx = Arc::clone(&tun_dev);
        let s_tx = shutdown.clone();
        #[cfg(target_os = "linux")]
        if offload_active {
            tasks.push(tokio::spawn(async move {
                let mut gro_table = tun_rs::GROTable::default();
                let mut batch: Vec<Vec<u8>> = (0..tun_rs::IDEAL_BATCH_SIZE)
                    .map(|_| Vec::with_capacity(tun_rs::VIRTIO_NET_HDR_LEN + 1600))
                    .collect();
                loop {
                    let first = tokio::select! {
                        _ = s_tx.cancelled() => break,
                        pkt = tun_out_rx.recv() => match pkt {
                            Some(p) => p,
                            None => break,
                        },
                    };
                    batch[0].clear();
                    batch[0].resize(tun_rs::VIRTIO_NET_HDR_LEN, 0u8);
                    batch[0].extend_from_slice(&first);
                    let mut count = 1usize;
                    while count < tun_rs::IDEAL_BATCH_SIZE {
                        match tun_out_rx.try_recv() {
                            Ok(pkt) => {
                                batch[count].clear();
                                batch[count].resize(tun_rs::VIRTIO_NET_HDR_LEN, 0u8);
                                batch[count].extend_from_slice(&pkt);
                                count += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    if let Err(e) = dev_tx
                        .send_multiple(&mut gro_table, &mut batch[..count], tun_rs::VIRTIO_NET_HDR_LEN)
                        .await
                    {
                        warn!("TUN send_multiple error: {e}");
                    }
                }
            }));
        } else {
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = s_tx.cancelled() => break,
                        pkt = tun_out_rx.recv() => {
                            let Some(pkt) = pkt else { break; };
                            if let Err(e) = dev_tx.send(&pkt).await {
                                warn!("TUN send error: {e}");
                            }
                        }
                    }
                }
            }));
        }
        #[cfg(not(target_os = "linux"))]
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = s_tx.cancelled() => break,
                    pkt = tun_out_rx.recv() => {
                        let Some(pkt) = pkt else { break; };
                        if let Err(e) = dev_tx.send(&pkt).await {
                            warn!("TUN send error: {e}");
                        }
                    }
                }
            }
        }));

        let mut bypass_ips = HashSet::new();
        bypass_ips.insert(server_tcp.ip());
        bypass_ips.insert(server_udp.ip());
        let mut bypass_cidrs = Vec::new();
        let cgnat_net = std::net::Ipv4Addr::new(100, 64, 0, 0);
        for cidr in &cfg.tun.bypass_cidrs {
            let (net, prefix) = parse_ipv4_cidr(cidr)?;
            if tailscale.is_some() && ipv4_in_cidr(net, cgnat_net, 10) && prefix >= 10 {
                warn!(
                    "ignoring tun.bypass_cidrs entry '{cidr}' while [tailscale] is enabled so Tailnet and MagicDNS (100.100.100.100) stay reachable"
                );
                continue;
            }
            bypass_cidrs.push((net, prefix));
        }

        let ns_shutdown = shutdown.clone();
        let ns_tcp = Arc::clone(&tcp_client);
        let ns_udp = Arc::clone(&udp_client);
        let ns_ts = tailscale.clone();
        let tcp_window_bytes = cfg.tun.tcp_window_bytes;
        tasks.push(tokio::spawn(async move {
            if let Err(e) = netstack::run_netstack_bridge_with_tailscale(
                tun_in_rx,
                tun_out_tx,
                mtu,
                tcp_window_bytes,
                bypass_ips,
                bypass_cidrs,
                ns_tcp,
                ns_udp,
                ns_ts,
                ns_shutdown,
            )
            .await
            {
                warn!("netstack bridge stopped with error: {e}");
            }
        }));
    }

    wait_for_shutdown_signal().await;
    info!("shutting down Mirage client");
    shutdown.cancel();
    if let Some(ts) = tailscale {
        ts.shutdown().await;
    }
    if let Some(mut guard) = route_guard {
        guard.cleanup();
    }
    for t in tasks {
        t.abort();
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
