pub mod fallback;
pub mod mux;
pub mod tcp;
pub mod udp;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::Result;
use crate::config::{ServerConfig, decode_psk};
use crate::replay::ReplayCache;
use crate::tailscale::TailscaleBridge;

pub const SERVER_UDP_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;

pub fn tune_server_udp_socket(socket: &UdpSocket) {
    let sock_ref = socket2::SockRef::from(socket);
    if let Err(e) = sock_ref.set_recv_buffer_size(SERVER_UDP_SOCKET_BUFFER_BYTES) {
        debug!("failed to set server UDP SO_RCVBUF to {SERVER_UDP_SOCKET_BUFFER_BYTES}: {e}");
    }
    if let Err(e) = sock_ref.set_send_buffer_size(SERVER_UDP_SOCKET_BUFFER_BYTES) {
        debug!("failed to set server UDP SO_SNDBUF to {SERVER_UDP_SOCKET_BUFFER_BYTES}: {e}");
    }
}

pub struct ServerHandle {
    pub tcp_addr: SocketAddr,
    pub udp_addr: SocketAddr,
    pub shutdown: CancellationToken,
    tcp_task: JoinHandle<()>,
    udp_task: JoinHandle<()>,
    tailscale: Option<Arc<TailscaleBridge>>,
}

impl ServerHandle {
    pub async fn wait(self) {
        let _ = tokio::join!(self.tcp_task, self.udp_task);
        if let Some(ts) = self.tailscale {
            ts.shutdown().await;
        }
    }

    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let _ = tokio::join!(self.tcp_task, self.udp_task);
        if let Some(ts) = self.tailscale {
            ts.shutdown().await;
        }
    }
}

pub async fn start_server(cfg: ServerConfig, shutdown: CancellationToken) -> Result<ServerHandle> {
    cfg.validate()?;
    let psk = Arc::new(decode_psk(&cfg.psk)?);
    let tailscale = if cfg.tailscale.enabled {
        Some(Arc::new(
            TailscaleBridge::start(cfg.tailscale.clone(), None, shutdown.clone()).await?,
        ))
    } else {
        None
    };
    let tcp_listener = TcpListener::bind(cfg.tcp_listen).await?;
    let tcp_addr = tcp_listener.local_addr()?;

    let udp_socket = Arc::new(UdpSocket::bind(cfg.effective_udp_listen()).await?);
    tune_server_udp_socket(&udp_socket);
    let udp_addr = udp_socket.local_addr()?;

    let replay_cache = Arc::new(ReplayCache::with_window_secs(cfg.max_clock_skew_secs));
    let cfg_arc = Arc::new(cfg);

    info!(
        "Mirage server listening: TCP={tcp_addr}, UDP={udp_addr}, camouflage={}, fallback={:?}, allow_private={}, tailscale={}",
        cfg_arc.camouflage.as_str(),
        cfg_arc.fallback_addr,
        cfg_arc.allow_private_targets,
        tailscale.is_some()
    );

    let tcp_task = tokio::spawn(tcp::run_tcp_server(
        tcp_listener,
        Arc::clone(&cfg_arc),
        Arc::clone(&psk),
        Arc::clone(&replay_cache),
        tailscale.clone(),
        shutdown.clone(),
    ));
    let udp_task = tokio::spawn(udp::run_udp_server(
        udp_socket,
        cfg_arc,
        psk,
        replay_cache,
        tailscale.clone(),
        shutdown.clone(),
    ));

    Ok(ServerHandle {
        tcp_addr,
        udp_addr,
        shutdown,
        tcp_task,
        udp_task,
        tailscale,
    })
}

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let shutdown = CancellationToken::new();
    let handle = start_server(cfg, shutdown.clone()).await?;
    wait_for_shutdown_signal().await;
    info!("shutting down Mirage server");
    handle.shutdown().await;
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
