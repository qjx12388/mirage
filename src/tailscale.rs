//! IPC bridge to the pure-Go `mirage-tailnet` companion process (`sdk/go/tailnet`).
//!
//! Desktop/server builds run `mirage-tailnet` over an authenticated local socket:
//! mode-`0600` Unix domain socket on Unix, ephemeral `127.0.0.1` TCP port on Windows,
//! both guarded by a 256-bit `X-Mirage-Token` passed exclusively via environment variable.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::{
    TailscaleConfig, TailscaleExitNodeMode, TailscaleInboundForward, ipv4_in_cidr, ipv6_in_cidr,
    is_loopback_or_link_local_ip, is_tailnet_ip, parse_ipv4_cidr, parse_ipv6_cidr,
};
use crate::crypto::random_bytes;
use crate::{MirageError, Result};

const IPC_HEADER_MAX_BYTES: usize = 16 * 1024;
const DIAL_HEADER_MAX_BYTES: usize = 4096;
const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(SocketAddr),
}

pub enum IpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(tokio::net::TcpStream),
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            IpcStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
            IpcStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_flush(cx),
            IpcStream::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            IpcStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            IpcStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl IpcEndpoint {
    async fn connect(&self) -> Result<IpcStream> {
        match self {
            #[cfg(unix)]
            IpcEndpoint::Unix(path) => {
                let s = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|e| MirageError::Routing(format!("tailnet IPC connect failed: {e}")))?;
                Ok(IpcStream::Unix(s))
            }
            IpcEndpoint::Tcp(addr) => {
                let s = tokio::net::TcpStream::connect(*addr)
                    .await
                    .map_err(|e| MirageError::Routing(format!("tailnet IPC connect failed: {e}")))?;
                let _ = s.set_nodelay(true);
                Ok(IpcStream::Tcp(s))
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TailscalePeerStatus {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub dns_name: String,
    #[serde(default)]
    pub tailscale_ips: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub exit_node_option: bool,
    #[serde(default)]
    pub exit_node: bool,
    #[serde(default)]
    pub relay: String,
    #[serde(default)]
    pub cur_addr: String,
    #[serde(default)]
    pub subnets: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TailscaleStatus {
    #[serde(default)]
    pub backend_state: String,
    #[serde(default)]
    pub auth_url: String,
    #[serde(default)]
    pub self_ips: Vec<String>,
    #[serde(default)]
    pub magic_dns_suffix: String,
    #[serde(default)]
    pub accepted_subnets: Vec<String>,
    #[serde(default)]
    pub exit_node_id: String,
    #[serde(default)]
    pub peers: Vec<TailscalePeerStatus>,
}

#[derive(Serialize)]
struct StartPayload<'a> {
    hostname: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_dir: Option<&'a str>,
    ephemeral: bool,
    accept_routes: bool,
    advertise_routes: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_node: Option<&'a str>,
    exit_node_allow_lan_access: bool,
    advertise_exit_node: bool,
    advertise_tags: &'a [String],
    magic_dns: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    outbound_interface: Option<&'a str>,
    inbound_forwards: &'a [TailscaleInboundForward],
    inbound_allow_ports: &'a [u16],
    dial_via_mirage: bool,
}

#[derive(Deserialize)]
struct ReadyLine {
    listen: String,
    network: String,
}

#[derive(Serialize)]
struct UdpRequest<'a> {
    target: &'a str,
    payload_b64: String,
    timeout_ms: u32,
}

#[derive(Deserialize)]
struct UdpResponse {
    payload_b64: String,
}

#[derive(Default)]
struct RoutingCache {
    status: TailscaleStatus,
    accepted_v4: Vec<(Ipv4Addr, u8)>,
    accepted_v6: Vec<(Ipv6Addr, u8)>,
    magic_dns_suffix: Option<String>,
    peer_short_names: HashSet<String>,
    last_auth_url: String,
}

impl RoutingCache {
    fn apply(&mut self, status: TailscaleStatus) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for raw in &status.accepted_subnets {
            let trimmed = raw.trim();
            if let Ok(cidr) = parse_ipv4_cidr(trimmed) {
                v4.push(cidr);
            } else if let Ok(cidr) = parse_ipv6_cidr(trimmed) {
                v6.push(cidr);
            }
        }
        let suffix = {
            let s = status.magic_dns_suffix.trim().trim_end_matches('.').to_ascii_lowercase();
            if s.is_empty() { None } else { Some(s) }
        };
        let mut short_names = HashSet::new();
        for p in &status.peers {
            let hn = p.hostname.trim().to_ascii_lowercase();
            if !hn.is_empty() && !hn.contains('.') {
                short_names.insert(hn);
            }
            let dns = p.dns_name.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(first) = dns.split('.').next()
                && !first.is_empty()
            {
                short_names.insert(first.to_string());
            }
        }
        if status.backend_state == "NeedsLogin"
            && !status.auth_url.is_empty()
            && status.auth_url != self.last_auth_url
        {
            warn!("Tailscale login required — open in browser: {}", status.auth_url);
            self.last_auth_url = status.auth_url.clone();
        }
        self.accepted_v4 = v4;
        self.accepted_v6 = v6;
        self.magic_dns_suffix = suffix;
        self.peer_short_names = short_names;
        self.status = status;
    }
}

struct TempSocketDir(PathBuf);

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct TailscaleBridge {
    cfg: TailscaleConfig,
    endpoint: IpcEndpoint,
    token: String,
    cache: Arc<RwLock<RoutingCache>>,
    stop_token: CancellationToken,
    child: Mutex<Option<Child>>,
    _temp_dir: Option<TempSocketDir>,
    poller: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl TailscaleBridge {
    /// Spawns the `mirage-tailnet` companion process, starts its embedded `tsnet` node,
    /// and begins periodic status synchronization.
    pub async fn start(
        cfg: TailscaleConfig,
        inherited_outbound_iface: Option<String>,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        cfg.validate()?;
        let bin = discover_tailnet_binary(&cfg);
        let token_bytes: [u8; 32] = random_bytes()?;
        let token = hex_encode(&token_bytes);

        let mut cmd = Command::new(&bin);
        cmd.env("MIRAGE_TAILNET_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        #[cfg(unix)]
        let (temp_dir, expected_unix_path) = {
            let dir = create_short_socket_dir()?;
            let sock = dir.0.join("s.sock");
            cmd.arg("--socket").arg(&sock);
            (Some(dir), Some(sock))
        };
        #[cfg(not(unix))]
        let temp_dir: Option<TempSocketDir> = {
            cmd.arg("--tcp");
            None
        };

        let mut child = cmd.spawn().map_err(|e| {
            MirageError::Config(format!(
                "failed to launch mirage-tailnet binary '{}': {e}",
                bin.display()
            ))
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| MirageError::Routing("mirage-tailnet stdout unavailable".into()))?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .map_err(|_| MirageError::Routing("timed out waiting for mirage-tailnet readiness".into()))?
            .map_err(|e| MirageError::Routing(format!("failed reading mirage-tailnet readiness: {e}")))?;

        let ready: ReadyLine = serde_json::from_str(line.trim()).map_err(|e| {
            MirageError::Routing(format!(
                "invalid mirage-tailnet readiness payload '{}': {e}",
                line.trim()
            ))
        })?;
        let endpoint = match ready.network.as_str() {
            #[cfg(unix)]
            "unix" => IpcEndpoint::Unix(expected_unix_path.unwrap_or_else(|| PathBuf::from(ready.listen))),
            "tcp" => {
                let addr: SocketAddr = ready.listen.parse().map_err(|e| {
                    MirageError::Routing(format!("invalid mirage-tailnet TCP address '{}': {e}", ready.listen))
                })?;
                IpcEndpoint::Tcp(addr)
            }
            other => {
                return Err(MirageError::Routing(format!(
                    "unsupported mirage-tailnet IPC network '{other}'"
                )));
            }
        };

        let stop_token = shutdown.child_token();
        let cache = Arc::new(RwLock::new(RoutingCache::default()));
        let bridge = Self {
            cfg,
            endpoint,
            token,
            cache,
            stop_token,
            child: Mutex::new(Some(child)),
            _temp_dir: temp_dir,
            poller: Mutex::new(None),
        };

        let effective_iface = bridge
            .cfg
            .outbound_interface
            .as_deref()
            .or(inherited_outbound_iface.as_deref());
        let start_payload = StartPayload {
            hostname: &bridge.cfg.hostname,
            auth_key: bridge.cfg.auth_key.as_deref(),
            control_url: bridge.cfg.control_url.as_deref(),
            state_dir: bridge.cfg.state_dir.as_deref(),
            ephemeral: bridge.cfg.ephemeral,
            accept_routes: bridge.cfg.accept_routes,
            advertise_routes: &bridge.cfg.advertise_routes,
            exit_node: bridge.cfg.exit_node.as_deref(),
            exit_node_allow_lan_access: bridge.cfg.exit_node_allow_lan_access,
            advertise_exit_node: bridge.cfg.advertise_exit_node,
            advertise_tags: &bridge.cfg.advertise_tags,
            magic_dns: bridge.cfg.magic_dns,
            outbound_interface: effective_iface,
            inbound_forwards: &bridge.cfg.inbound_forwards,
            inbound_allow_ports: &bridge.cfg.inbound_allow_ports,
            dial_via_mirage: bridge.cfg.dial_via_mirage,
        };
        let body = serde_json::to_vec(&start_payload)
            .map_err(|e| MirageError::Config(format!("tailscale start JSON failed: {e}")))?;
        let (code, resp) = bridge
            .http_request("POST", "/v1/start?wait_ms=5000", "application/json", &body, Duration::from_secs(35))
            .await?;
        if code != 200 {
            let msg = String::from_utf8_lossy(&resp);
            return Err(MirageError::Routing(format!(
                "mirage-tailnet /v1/start returned HTTP {code}: {msg}"
            )));
        }
        if let Ok(st) = serde_json::from_slice::<TailscaleStatus>(&resp) {
            info!(
                "Tailscale bridge started: state={} ips={:?} suffix={}",
                st.backend_state, st.self_ips, st.magic_dns_suffix
            );
            bridge.cache.write().expect("tailscale cache poisoned").apply(st);
        }
        bridge.spawn_poller().await;
        Ok(bridge)
    }

    /// Connects to an already-running `mirage-tailnet` IPC endpoint (used by tests and external hosts).
    pub async fn connect_endpoint(
        cfg: TailscaleConfig,
        endpoint: IpcEndpoint,
        token: String,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        cfg.validate()?;
        let stop_token = shutdown.child_token();
        let bridge = Self {
            cfg,
            endpoint,
            token,
            cache: Arc::new(RwLock::new(RoutingCache::default())),
            stop_token,
            child: Mutex::new(None),
            _temp_dir: None,
            poller: Mutex::new(None),
        };
        if let Ok(st) = bridge.fetch_status().await {
            bridge.cache.write().expect("tailscale cache poisoned").apply(st);
        }
        bridge.spawn_poller().await;
        Ok(bridge)
    }

    async fn spawn_poller(&self) {
        let endpoint = self.endpoint.clone();
        let token = self.token.clone();
        let cache = Arc::clone(&self.cache);
        let stop = self.stop_token.clone();
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(STATUS_POLL_INTERVAL);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tick.tick() => {
                        match fetch_status_raw(&endpoint, &token).await {
                            Ok(st) => cache.write().expect("tailscale cache poisoned").apply(st),
                            Err(e) => debug!("tailscale status poll failed: {e}"),
                        }
                    }
                }
            }
        });
        *self.poller.lock().await = Some(handle);
    }

    pub fn magic_dns_enabled(&self) -> bool {
        self.cfg.magic_dns
    }

    pub fn cached_status(&self) -> TailscaleStatus {
        self.cache.read().expect("tailscale cache poisoned").status.clone()
    }

    /// Reports whether `ip` belongs to Tailscale CGNAT/ULA or an accepted subnet router prefix,
    /// strictly excluding loopback, link-local (metadata), and unspecified addresses.
    pub fn is_tailnet_or_accepted_ip(&self, ip: IpAddr) -> bool {
        if is_loopback_or_link_local_ip(ip) {
            return false;
        }
        if is_tailnet_ip(ip) {
            return true;
        }
        let cache = self.cache.read().expect("tailscale cache poisoned");
        matches_accepted_subnet(ip, &cache)
    }

    /// Reports whether a flow to `ip` should be routed through Tailscale rather than Mirage.
    pub fn should_route_ip(&self, ip: IpAddr) -> bool {
        if is_tailnet_ip(ip) {
            return true;
        }
        if is_loopback_or_link_local_ip(ip) {
            return false;
        }
        let cache = self.cache.read().expect("tailscale cache poisoned");
        if matches_accepted_subnet(ip, &cache) {
            return true;
        }
        let has_exit = self.cfg.exit_node.as_deref().is_some_and(|s| !s.trim().is_empty())
            || !cache.status.exit_node_id.is_empty();
        if has_exit && self.cfg.exit_node_mode == TailscaleExitNodeMode::All {
            if self.cfg.exit_node_allow_lan_access && is_private_lan_ip(ip) {
                return false;
            }
            return true;
        }
        false
    }

    /// Reports whether a DNS name belongs to MagicDNS (`*.ts.net`, tailnet suffix,
    /// configured `dns_domains`, or an exact single-label peer hostname).
    pub fn should_route_dns_name(&self, qname: &str) -> bool {
        let name = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return false;
        }
        if name == "ts.net" || name.ends_with(".ts.net") {
            return true;
        }
        for raw in &self.cfg.dns_domains {
            let d = raw
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !d.is_empty() && (name == d || name.ends_with(&format!(".{d}"))) {
                return true;
            }
        }
        let cache = self.cache.read().expect("tailscale cache poisoned");
        if let Some(suffix) = &cache.magic_dns_suffix
            && (name == *suffix || name.ends_with(&format!(".{suffix}")))
        {
            return true;
        }
        if !name.contains('.') && cache.peer_short_names.contains(&name) {
            return true;
        }
        false
    }

    pub async fn fetch_status(&self) -> Result<TailscaleStatus> {
        let st = fetch_status_raw(&self.endpoint, &self.token).await?;
        self.cache.write().expect("tailscale cache poisoned").apply(st.clone());
        Ok(st)
    }

    /// Opens a hijacked bidirectional TCP tunnel to `addr` (IP:port or hostname:port) via Tailscale.
    pub async fn dial_tcp(&self, addr: &str) -> Result<IpcStream> {
        let mut stream = self.endpoint.connect().await?;
        let path = format!("/v1/dial?net=tcp&addr={}", percent_encode_query(addr));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: mirage-tailnet\r\nX-Mirage-Token: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            self.token
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| MirageError::Routing(format!("tailnet dial write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| MirageError::Routing(format!("tailnet dial flush failed: {e}")))?;

        // Read response headers one byte at a time so initial peer bytes are never over-read.
        let hdr = tokio::time::timeout(
            Duration::from_secs(20),
            read_http_header_unbuffered(&mut stream, DIAL_HEADER_MAX_BYTES),
        )
        .await
        .map_err(|_| MirageError::Routing("tailnet dial response timed out".into()))??;

        let status = parse_http_status(&hdr)?;
        if status != 200 {
            let mut body = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut body)).await;
            let msg = String::from_utf8_lossy(&body);
            return Err(MirageError::Routing(format!(
                "tailnet dial to {addr} failed (HTTP {status}): {}",
                msg.trim()
            )));
        }
        Ok(stream)
    }

    pub async fn send_udp(&self, target: &str, payload: &[u8], timeout_ms: u32) -> Result<Vec<u8>> {
        let req = UdpRequest {
            target,
            payload_b64: STANDARD.encode(payload),
            timeout_ms,
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| MirageError::Routing(format!("tailnet UDP JSON failed: {e}")))?;
        let wait = Duration::from_millis(u64::from(timeout_ms).saturating_add(2000));
        let (code, resp) = self
            .http_request("POST", "/v1/udp", "application/json", &body, wait)
            .await?;
        if code != 200 {
            let msg = String::from_utf8_lossy(&resp);
            return Err(MirageError::Routing(format!(
                "tailnet UDP to {target} failed (HTTP {code}): {}",
                msg.trim()
            )));
        }
        let parsed: UdpResponse = serde_json::from_slice(&resp)
            .map_err(|e| MirageError::Routing(format!("invalid tailnet UDP response: {e}")))?;
        STANDARD
            .decode(parsed.payload_b64.trim())
            .map_err(|e| MirageError::Routing(format!("invalid tailnet UDP payload_b64: {e}")))
    }

    pub async fn query_dns(&self, wire_query: &[u8]) -> Result<Vec<u8>> {
        let (code, resp) = self
            .http_request(
                "POST",
                "/v1/dns",
                "application/dns-message",
                wire_query,
                Duration::from_secs(7),
            )
            .await?;
        if code != 200 {
            let msg = String::from_utf8_lossy(&resp);
            return Err(MirageError::Routing(format!(
                "tailnet MagicDNS failed (HTTP {code}): {}",
                msg.trim()
            )));
        }
        Ok(resp)
    }

    pub async fn shutdown(&self) {
        self.stop_token.cancel();
        if let Some(h) = self.poller.lock().await.take() {
            h.abort();
        }
        let _ = self
            .http_request("POST", "/v1/shutdown", "application/json", b"{}", Duration::from_secs(2))
            .await;
        if let Some(mut child) = self.child.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            let _ = child.kill().await;
        }
    }

    async fn http_request(
        &self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        http_request_raw(&self.endpoint, &self.token, method, path, content_type, body, timeout).await
    }
}

async fn fetch_status_raw(endpoint: &IpcEndpoint, token: &str) -> Result<TailscaleStatus> {
    let (code, resp) =
        http_request_raw(endpoint, token, "GET", "/v1/status", "application/json", &[], Duration::from_secs(5))
            .await?;
    if code != 200 {
        let msg = String::from_utf8_lossy(&resp);
        return Err(MirageError::Routing(format!(
            "tailnet /v1/status failed (HTTP {code}): {}",
            msg.trim()
        )));
    }
    serde_json::from_slice(&resp)
        .map_err(|e| MirageError::Routing(format!("invalid tailnet status JSON: {e}")))
}

async fn http_request_raw(
    endpoint: &IpcEndpoint,
    token: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    tokio::time::timeout(timeout, async {
        let mut stream = endpoint.connect().await?;
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: mirage-tailnet\r\nX-Mirage-Token: {token}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;

        let hdr = read_http_header_unbuffered(&mut stream, IPC_HEADER_MAX_BYTES).await?;
        let status = parse_http_status(&hdr)?;
        let (content_len, is_chunked) = parse_body_framing(&hdr);
        let resp_body = if let Some(len) = content_len {
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            buf
        } else if is_chunked {
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            decode_chunked(&raw)?
        } else {
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await?;
            raw
        };
        Ok((status, resp_body))
    })
    .await
    .map_err(|_| MirageError::Routing(format!("tailnet IPC {method} {path} timed out")))?
}

async fn read_http_header_unbuffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= max_len {
            return Err(MirageError::Routing("tailnet IPC response header too large".into()));
        }
        let n = reader
            .read(&mut byte)
            .await
            .map_err(|e| MirageError::Routing(format!("tailnet IPC header read failed: {e}")))?;
        if n == 0 {
            return Err(MirageError::Routing("tailnet IPC closed before header end".into()));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

fn parse_http_status(hdr: &[u8]) -> Result<u16> {
    let text = std::str::from_utf8(hdr)
        .map_err(|_| MirageError::Routing("non-UTF8 tailnet IPC header".into()))?;
    let line = text
        .split("\r\n")
        .next()
        .ok_or_else(|| MirageError::Routing("missing HTTP status line".into()))?;
    let code_str = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| MirageError::Routing(format!("malformed HTTP status line: '{line}'")))?;
    code_str
        .parse::<u16>()
        .map_err(|_| MirageError::Routing(format!("invalid HTTP status code: '{code_str}'")))
}

fn parse_body_framing(hdr: &[u8]) -> (Option<usize>, bool) {
    let Ok(text) = std::str::from_utf8(hdr) else {
        return (None, false);
    };
    let mut content_len = None;
    let mut chunked = false;
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "content-length" {
                content_len = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.contains("chunked") {
                chunked = true;
            }
        }
    }
    (content_len, chunked)
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = src.windows(2).position(|w| w == b"\r\n") else {
            return Err(MirageError::Routing("truncated chunked HTTP size".into()));
        };
        let size_line = std::str::from_utf8(&src[..pos])
            .map_err(|_| MirageError::Routing("invalid chunked HTTP size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| MirageError::Routing(format!("bad chunk size '{size_hex}'")))?;
        src = &src[pos + 2..];
        if len == 0 {
            return Ok(out);
        }
        if src.len() < len + 2 {
            return Err(MirageError::Routing("truncated chunked HTTP body".into()));
        }
        out.extend_from_slice(&src[..len]);
        src = &src[len + 2..];
    }
}

fn matches_accepted_subnet(ip: IpAddr, cache: &RoutingCache) -> bool {
    match ip {
        IpAddr::V4(v4) => cache
            .accepted_v4
            .iter()
            .any(|(net, prefix)| ipv4_in_cidr(v4, *net, *prefix)),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return cache
                    .accepted_v4
                    .iter()
                    .any(|(net, prefix)| ipv4_in_cidr(mapped, *net, *prefix));
            }
            cache
                .accepted_v6
                .iter()
                .any(|(net, prefix)| ipv6_in_cidr(v6, *net, *prefix))
        }
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_private();
            }
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn discover_tailnet_binary(cfg: &TailscaleConfig) -> PathBuf {
    if let Some(explicit) = cfg.binary_path.as_deref().filter(|s| !s.trim().is_empty()) {
        return PathBuf::from(explicit);
    }
    if let Ok(env_bin) = std::env::var("MIRAGE_TAILNET_BIN")
        && !env_bin.trim().is_empty()
    {
        return PathBuf::from(env_bin);
    }
    let bin_name = if cfg!(windows) {
        "mirage-tailnet.exe"
    } else {
        "mirage-tailnet"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(bin_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from(bin_name)
}

#[cfg(unix)]
fn create_short_socket_dir() -> Result<TempSocketDir> {
    use std::os::unix::fs::DirBuilderExt;
    let rand: [u8; 4] = random_bytes()?;
    let pid = std::process::id();
    let dir = Path::new("/tmp").join(format!("mts-{pid}-{}", hex_encode(&rand)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| MirageError::Routing(format!("failed creating socket dir '{}': {e}", dir.display())))?;
    Ok(TempSocketDir(dir))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_mock_ipc(expected_token: String) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let tok = expected_token.clone();
                tokio::spawn(async move {
                    let Ok(hdr) = read_http_header_unbuffered(&mut s, 8192).await else {
                        return;
                    };
                    let hdr_str = String::from_utf8_lossy(&hdr);
                    let mut lines = hdr_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut authorized = false;
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            if kl == "x-mirage-token" && v.trim() == tok {
                                authorized = true;
                            } else if kl == "content-length" {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 && s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if !authorized {
                        let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").await;
                        return;
                    }
                    if req_line.starts_with("GET /v1/status ") {
                        let payload = serde_json::json!({
                            "backend_state": "Running",
                            "self_ips": ["100.64.0.10"],
                            "magic_dns_suffix": "tail1234.ts.net",
                            "accepted_subnets": ["192.168.50.0/24", "127.0.0.0/8"],
                            "peers": [{
                                "id": "n1",
                                "hostname": "nas",
                                "dns_name": "nas.tail1234.ts.net",
                                "tailscale_ips": ["100.64.0.42"],
                                "online": true
                            }]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if req_line.starts_with("POST /v1/dial") {
                        // Send immediate banner right after header end to catch any over-read bug.
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nBANNER-IMMEDIATE:")
                            .await;
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf).await
                            && n > 0
                        {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    } else if req_line.starts_with("POST /v1/dns ") {
                        let mut ans = body.clone();
                        if ans.len() >= 4 {
                            ans[2] = 0x81;
                            ans[3] = 0x80;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                            ans.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(&ans).await;
                    } else if req_line.starts_with("POST /v1/udp ") {
                        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let resp_body = serde_json::json!({
                            "payload_b64": req["payload_b64"]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if req_line.starts_with("POST /v1/shutdown ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .await;
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn mock_ipc_auth_routing_cache_hijack_banner_udp_dns_and_shutdown() {
        let token = "test-secret-token-0123456789".to_string();
        let (addr, server) = spawn_mock_ipc(token.clone()).await;

        let bad_res = fetch_status_raw(&IpcEndpoint::Tcp(addr), "wrong-token").await;
        assert!(bad_res.is_err());

        let cfg = TailscaleConfig {
            enabled: true,
            magic_dns: true,
            dns_domains: vec!["corp.internal".into()],
            ..Default::default()
        };
        let bridge = TailscaleBridge::connect_endpoint(
            cfg,
            IpcEndpoint::Tcp(addr),
            token,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let st = bridge.cached_status();
        assert_eq!(st.backend_state, "Running");
        assert!(bridge.is_tailnet_or_accepted_ip("100.64.0.42".parse().unwrap()));
        assert!(bridge.is_tailnet_or_accepted_ip("192.168.50.7".parse().unwrap()));
        // Loopback MUST stay blocked even if poisoned into accepted_subnets.
        assert!(!bridge.is_tailnet_or_accepted_ip("127.0.0.1".parse().unwrap()));
        assert!(!bridge.is_tailnet_or_accepted_ip("169.254.169.254".parse().unwrap()));
        assert!(!bridge.is_tailnet_or_accepted_ip("192.168.1.10".parse().unwrap()));

        assert!(bridge.should_route_dns_name("nas.tail1234.ts.net"));
        assert!(bridge.should_route_dns_name("nas"));
        assert!(bridge.should_route_dns_name("db.corp.internal"));
        assert!(!bridge.should_route_dns_name("example.com"));

        // Verify immediate banner bytes after hijacked /v1/dial header are NOT swallowed.
        let mut conn = bridge.dial_tcp("[fd7a:115c:a1e0::1]:22").await.unwrap();
        let mut banner = [0u8; 17];
        conn.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"BANNER-IMMEDIATE:");
        conn.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        conn.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        // Verify DNS and UDP round-trips.
        let dns_resp = bridge.query_dns(&[0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(&dns_resp[..4], &[0xab, 0xcd, 0x81, 0x80]);

        let udp_resp = bridge.send_udp("100.64.0.42:5353", b"udp-hi", 2000).await.unwrap();
        assert_eq!(udp_resp, b"udp-hi");

        bridge.shutdown().await;
        server.abort();
    }
}
