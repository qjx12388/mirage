pub mod netstack;
pub mod protect;
pub mod route;
pub mod tcp;
pub mod tun_dev;
pub mod udp;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::{ClientConfig, decode_psk, parse_ipv4_cidr};
use crate::client::protect::detect_default_route;
use crate::client::route::RouteGuard;
use crate::client::tcp::MirageTcpClient;
use crate::client::udp::MirageUdpClient;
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
    let tcp_client = Arc::new(MirageTcpClient::new(
        server_tcp,
        Arc::clone(&psk),
        cfg.camouflage,
        cfg.tls_sni.clone(),
        cfg.shaping.clone(),
        outbound_iface.clone(),
    ));
    let udp_client = MirageUdpClient::new(
        server_udp,
        psk,
        cfg.udp_mode,
        cfg.max_clock_skew_secs,
        cfg.shaping.clone(),
        outbound_iface.as_deref(),
        Arc::clone(&tcp_client),
        Some(cfg.tun.peer),
        cfg.tun.dns_override,
        shutdown.clone(),
    )?;

    let mut tasks = Vec::new();
    let mut route_guard: Option<RouteGuard> = None;

    if cfg.tun.enabled {
        let (tun_dev, tun_name) = tun_dev::create_tun_device(&cfg.tun)?;
        info!(
            "TUN device {tun_name} up ({}/{} peer {}, mtu={}, outbound_iface={:?})",
            cfg.tun.address, cfg.tun.prefix_len, cfg.tun.peer, cfg.tun.mtu, outbound_iface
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

        let dev_tx = Arc::clone(&tun_dev);
        let s_tx = shutdown.clone();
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
        for cidr in &cfg.tun.bypass_cidrs {
            bypass_cidrs.push(parse_ipv4_cidr(cidr)?);
        }

        let ns_shutdown = shutdown.clone();
        let ns_tcp = Arc::clone(&tcp_client);
        let ns_udp = Arc::clone(&udp_client);
        tasks.push(tokio::spawn(async move {
            if let Err(e) = netstack::run_netstack_bridge(
                tun_in_rx,
                tun_out_tx,
                mtu,
                bypass_ips,
                bypass_cidrs,
                ns_tcp,
                ns_udp,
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
