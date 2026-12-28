use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::crypto::{SecretKey, random_bytes, random_range_u64};
use crate::{MirageError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CamouflageMode {
    #[default]
    Tls,
    Printable,
    None,
}

impl CamouflageMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            CamouflageMode::Tls => "tls",
            CamouflageMode::Printable => "printable",
            CamouflageMode::None => "none",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tls" => Ok(CamouflageMode::Tls),
            "printable" => Ok(CamouflageMode::Printable),
            "none" => Ok(CamouflageMode::None),
            other => Err(MirageError::Config(format!(
                "invalid camouflage mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpMode {
    #[default]
    Auto,
    Native,
    OverTcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherPreference {
    #[default]
    Auto,
    #[serde(rename = "aes256gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20poly1305")]
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    Tcp,
    Rudp,
    #[default]
    Auto,
}

impl TransportMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportMode::Tcp => "tcp",
            TransportMode::Rudp => "rudp",
            TransportMode::Auto => "auto",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(TransportMode::Tcp),
            "rudp" => Ok(TransportMode::Rudp),
            "auto" | "" => Ok(TransportMode::Auto),
            other => Err(MirageError::Config(format!(
                "invalid transport mode: {other} (expected tcp, rudp, or auto)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FecMode {
    #[default]
    Auto,
    On,
    Off,
}

impl FecMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            FecMode::Auto => "auto",
            FecMode::On => "on",
            FecMode::Off => "off",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(FecMode::Auto),
            "on" | "1" | "true" => Ok(FecMode::On),
            "off" | "0" | "false" => Ok(FecMode::Off),
            other => Err(MirageError::Config(format!(
                "invalid fec mode: {other} (expected auto, on, or off)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShapingProfile {
    #[default]
    Balanced,
    Fast,
    Stealth,
}

impl ShapingProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            ShapingProfile::Balanced => "balanced",
            ShapingProfile::Fast => "fast",
            ShapingProfile::Stealth => "stealth",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(ShapingProfile::Balanced),
            "fast" => Ok(ShapingProfile::Fast),
            "stealth" => Ok(ShapingProfile::Stealth),
            other => Err(MirageError::Config(format!(
                "invalid shaping profile: {other}"
            ))),
        }
    }

    pub fn shaping_config(self) -> ShapingConfig {
        match self {
            ShapingProfile::Balanced => ShapingConfig {
                early_frames_min: 4,
                early_frames_max: 10,
                early_chunk_min: 128,
                early_chunk_max: 1400,
                bulk_chunk_min: 4096,
                bulk_chunk_max: 16384,
                early_pad_min: 48,
                early_pad_max: 512,
                bulk_pad_max: 48,
                jitter_max_ms: 12,
                chaff_prob: 0.15,
                udp_max_wire_size: 1280,
                udp_pad_max: 96,
            },
            ShapingProfile::Fast => ShapingConfig {
                early_frames_min: 2,
                early_frames_max: 4,
                early_chunk_min: 256,
                early_chunk_max: 1400,
                bulk_chunk_min: 8192,
                bulk_chunk_max: 16384,
                early_pad_min: 16,
                early_pad_max: 160,
                bulk_pad_max: 16,
                jitter_max_ms: 0,
                chaff_prob: 0.0,
                udp_max_wire_size: 1280,
                udp_pad_max: 32,
            },
            ShapingProfile::Stealth => ShapingConfig {
                early_frames_min: 6,
                early_frames_max: 14,
                early_chunk_min: 128,
                early_chunk_max: 1200,
                bulk_chunk_min: 4096,
                bulk_chunk_max: 16384,
                early_pad_min: 64,
                early_pad_max: 512,
                bulk_pad_max: 96,
                jitter_max_ms: 20,
                chaff_prob: 0.25,
                udp_max_wire_size: 1280,
                udp_pad_max: 128,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShapingConfig {
    pub early_frames_min: usize,
    pub early_frames_max: usize,
    pub early_chunk_min: usize,
    pub early_chunk_max: usize,
    pub bulk_chunk_min: usize,
    pub bulk_chunk_max: usize,
    pub early_pad_min: usize,
    pub early_pad_max: usize,
    pub bulk_pad_max: usize,
    pub jitter_max_ms: u64,
    pub chaff_prob: f64,
    pub udp_max_wire_size: usize,
    pub udp_pad_max: usize,
}

impl Default for ShapingConfig {
    fn default() -> Self {
        ShapingProfile::Balanced.shaping_config()
    }
}

impl ShapingConfig {
    pub fn from_profile(profile: ShapingProfile) -> Self {
        profile.shaping_config()
    }

    pub fn validate(&self) -> Result<()> {
        if self.early_frames_min > self.early_frames_max {
            return Err(MirageError::Config(
                "early_frames_min must be <= early_frames_max".into(),
            ));
        }
        if self.early_chunk_min == 0 || self.early_chunk_min > self.early_chunk_max {
            return Err(MirageError::Config(
                "invalid early_chunk_min/early_chunk_max".into(),
            ));
        }
        if self.early_chunk_max > crate::protocol::MAX_FRAME_PAYLOAD
            || self.bulk_chunk_max > crate::protocol::MAX_FRAME_PAYLOAD
        {
            return Err(MirageError::Config(format!(
                "chunk_max must be <= {}",
                crate::protocol::MAX_FRAME_PAYLOAD
            )));
        }
        if self.bulk_chunk_min == 0 || self.bulk_chunk_min > self.bulk_chunk_max {
            return Err(MirageError::Config(
                "invalid bulk_chunk_min/bulk_chunk_max".into(),
            ));
        }
        if self.early_pad_min > self.early_pad_max
            || self.early_pad_max > crate::protocol::MAX_FRAME_PAD
            || self.bulk_pad_max > crate::protocol::MAX_FRAME_PAD
        {
            return Err(MirageError::Config(format!(
                "padding bounds must be ordered and <= {}",
                crate::protocol::MAX_FRAME_PAD
            )));
        }
        if !(0.0..=1.0).contains(&self.chaff_prob) {
            return Err(MirageError::Config(
                "chaff_prob must be in [0.0, 1.0]".into(),
            ));
        }
        if self.udp_max_wire_size < 256 || self.udp_max_wire_size > 1500 {
            return Err(MirageError::Config(
                "udp_max_wire_size must be in [256, 1500]".into(),
            ));
        }
        if self.udp_pad_max > 512 {
            return Err(MirageError::Config("udp_pad_max must be <= 512".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub tcp_listen: SocketAddr,
    #[serde(default)]
    pub udp_listen: Option<SocketAddr>,
    pub psk: String,
    #[serde(default)]
    pub camouflage: CamouflageMode,
    #[serde(default = "default_tls_sni")]
    pub tls_sni: String,
    #[serde(default)]
    pub fallback_addr: Option<String>,
    #[serde(default = "default_max_clock_skew")]
    pub max_clock_skew_secs: u64,
    #[serde(default)]
    pub allow_private_targets: bool,
    #[serde(default = "default_max_probe_tasks")]
    pub max_probe_tasks: usize,
    #[serde(default = "default_max_idle_pool_sessions")]
    pub max_idle_pool_sessions: usize,
    #[serde(default = "default_pool_idle_timeout_secs")]
    pub pool_idle_timeout_secs: u64,
    #[serde(default = "default_max_mux_sessions")]
    pub max_mux_sessions: usize,
    #[serde(default = "default_max_rudp_sessions")]
    pub max_rudp_sessions: usize,
    #[serde(default = "default_rudp_max_down_mbps")]
    pub rudp_max_down_mbps: u32,
    #[serde(default = "default_rudp_max_up_mbps")]
    pub rudp_max_up_mbps: u32,
    #[serde(default)]
    pub cipher: CipherPreference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shaping_profile: Option<ShapingProfile>,
    #[serde(default)]
    pub shaping: ShapingConfig,
    #[serde(default)]
    pub tailscale: TailscaleConfig,
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)
            .map_err(|e| MirageError::Config(format!("failed to parse server config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn effective_udp_listen(&self) -> SocketAddr {
        self.udp_listen.unwrap_or(self.tcp_listen)
    }

    pub fn effective_shaping(&self) -> ShapingConfig {
        match self.shaping_profile {
            Some(profile) => profile.shaping_config(),
            None => self.shaping.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let _ = decode_psk(&self.psk)?;
        if self.max_clock_skew_secs == 0 || self.max_clock_skew_secs > 600 {
            return Err(MirageError::Config(
                "max_clock_skew_secs must be in [1, 600]".into(),
            ));
        }
        if self.max_probe_tasks == 0 {
            return Err(MirageError::Config("max_probe_tasks must be >= 1".into()));
        }
        if self.max_idle_pool_sessions == 0 {
            return Err(MirageError::Config(
                "max_idle_pool_sessions must be >= 1".into(),
            ));
        }
        if !(5..=600).contains(&self.pool_idle_timeout_secs) {
            return Err(MirageError::Config(
                "pool_idle_timeout_secs must be in [5, 600]".into(),
            ));
        }
        if self.max_mux_sessions == 0 {
            return Err(MirageError::Config("max_mux_sessions must be >= 1".into()));
        }
        if self.max_rudp_sessions == 0 {
            return Err(MirageError::Config("max_rudp_sessions must be >= 1".into()));
        }
        if self.rudp_max_down_mbps == 0 || self.rudp_max_up_mbps == 0 {
            return Err(MirageError::Config(
                "rudp_max_down_mbps and rudp_max_up_mbps must be >= 1".into(),
            ));
        }
        validate_sni(&self.tls_sni)?;
        self.shaping.validate()?;
        self.effective_shaping().validate()?;
        self.tailscale.validate()?;
        Ok(())
    }
}

pub const QUAD100_IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailscaleExitNodeMode {
    #[default]
    TailnetOnly,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleInboundForward {
    pub network: String,
    pub listen: String,
    pub target: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleConfig {
    pub enabled: bool,
    pub binary_path: Option<String>,
    pub hostname: String,
    pub auth_key: Option<String>,
    pub control_url: Option<String>,
    pub state_dir: Option<String>,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub advertise_routes: Vec<String>,
    pub exit_node: Option<String>,
    pub exit_node_mode: TailscaleExitNodeMode,
    pub exit_node_allow_lan_access: bool,
    pub advertise_exit_node: bool,
    pub advertise_tags: Vec<String>,
    pub magic_dns: bool,
    pub dns_domains: Vec<String>,
    pub outbound_interface: Option<String>,
    pub inbound_forwards: Vec<TailscaleInboundForward>,
    pub inbound_allow_ports: Vec<u16>,
    pub dial_via_mirage: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary_path: None,
            hostname: "mirage".to_string(),
            auth_key: None,
            control_url: None,
            state_dir: None,
            ephemeral: false,
            accept_routes: false,
            advertise_routes: Vec::new(),
            exit_node: None,
            exit_node_mode: TailscaleExitNodeMode::TailnetOnly,
            exit_node_allow_lan_access: false,
            advertise_exit_node: false,
            advertise_tags: Vec::new(),
            magic_dns: true,
            dns_domains: Vec::new(),
            outbound_interface: None,
            inbound_forwards: Vec::new(),
            inbound_allow_ports: Vec::new(),
            dial_via_mirage: false,
        }
    }
}

impl fmt::Debug for TailscaleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_key = self.auth_key.as_ref().map(|_| "<redacted>");
        f.debug_struct("TailscaleConfig")
            .field("enabled", &self.enabled)
            .field("binary_path", &self.binary_path)
            .field("hostname", &self.hostname)
            .field("auth_key", &redacted_key)
            .field("control_url", &self.control_url)
            .field("state_dir", &self.state_dir)
            .field("ephemeral", &self.ephemeral)
            .field("accept_routes", &self.accept_routes)
            .field("advertise_routes", &self.advertise_routes)
            .field("exit_node", &self.exit_node)
            .field("exit_node_mode", &self.exit_node_mode)
            .field("exit_node_allow_lan_access", &self.exit_node_allow_lan_access)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("advertise_tags", &self.advertise_tags)
            .field("magic_dns", &self.magic_dns)
            .field("dns_domains", &self.dns_domains)
            .field("outbound_interface", &self.outbound_interface)
            .field("inbound_forwards", &self.inbound_forwards)
            .field("inbound_allow_ports", &self.inbound_allow_ports)
            .field("dial_via_mirage", &self.dial_via_mirage)
            .finish()
    }
}

fn validate_host_port_allow_empty_host(addr: &str, field: &str) -> Result<()> {
    let trimmed = addr.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| MirageError::Config(format!("invalid IPv6 {field}: '{addr}'")))?;
        let p = after
            .strip_prefix(':')
            .ok_or_else(|| MirageError::Config(format!("missing port in {field}: '{addr}'")))?;
        (h, p)
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| MirageError::Config(format!("missing port in {field}: '{addr}'")))?;
        if h.contains(':') {
            return Err(MirageError::Config(format!(
                "IPv6 host must be bracketed in {field}: '{addr}'"
            )));
        }
        (h, p)
    };
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(MirageError::Config(format!(
            "invalid host in {field}: '{addr}'"
        )));
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| MirageError::Config(format!("invalid port in {field}: '{addr}'")))?;
    let _ = port;
    Ok(())
}

impl TailscaleConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(raw_url) = &self.control_url {
            let trimmed = raw_url.trim();
            let rest = trimmed
                .strip_prefix("https://")
                .or_else(|| trimmed.strip_prefix("http://"))
                .ok_or_else(|| {
                    MirageError::Config(format!(
                        "tailscale.control_url must use http:// or https://, got '{raw_url}'"
                    ))
                })?;
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(MirageError::Config(format!(
                    "tailscale.control_url has empty or invalid host: '{raw_url}'"
                )));
            }
        }
        for cidr in &self.advertise_routes {
            let t = cidr.trim();
            if parse_ipv4_cidr(t).is_err() && parse_ipv6_cidr(t).is_err() {
                return Err(MirageError::Config(format!(
                    "invalid tailscale.advertise_routes CIDR: '{cidr}'"
                )));
            }
        }
        for (idx, fw) in self.inbound_forwards.iter().enumerate() {
            let net = fw.network.trim().to_ascii_lowercase();
            if net != "tcp" && net != "udp" {
                return Err(MirageError::Config(format!(
                    "tailscale.inbound_forwards[{idx}].network must be tcp or udp, got '{}'",
                    fw.network
                )));
            }
            validate_host_port_allow_empty_host(
                &fw.listen,
                &format!("tailscale.inbound_forwards[{idx}].listen"),
            )?;
            validate_host_port_allow_empty_host(
                &fw.target,
                &format!("tailscale.inbound_forwards[{idx}].target"),
            )?;
        }
        for &p in &self.inbound_allow_ports {
            if p == 0 {
                return Err(MirageError::Config(
                    "tailscale.inbound_allow_ports entries must be in [1, 65535]".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    pub enabled: bool,
    pub name: Option<String>,
    pub address: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub auto_route: bool,
    pub outbound_interface: Option<String>,
    pub dns_override: Option<SocketAddr>,
    pub bypass_cidrs: Vec<String>,
    pub tcp_window_bytes: u32,
    pub offload: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            name: None,
            address: Ipv4Addr::new(10, 88, 0, 2),
            peer: Ipv4Addr::new(10, 88, 0, 1),
            prefix_len: 24,
            mtu: 1400,
            auto_route: false,
            outbound_interface: None,
            dns_override: None,
            bypass_cidrs: Vec::new(),
            tcp_window_bytes: 1_048_576,
            offload: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolConfig {
    /// Minimum warm 1-to-1 `FLAG_POOLED_TCP` sessions (0 disables pooling).
    pub min_idle: usize,
    pub idle_ttl_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_idle: 0,
            idle_ttl_secs: 35,
        }
    }
}

impl PoolConfig {
    pub fn validate(&self) -> Result<()> {
        if self.min_idle > 8 {
            return Err(MirageError::Config("pool.min_idle must be <= 8".into()));
        }
        if !(5..=300).contains(&self.idle_ttl_secs) {
            return Err(MirageError::Config(
                "pool.idle_ttl_secs must be in [5, 300]".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MuxConfig {
    /// Number of rotating FLAG_MUX connections (0 disables multiplexing).
    pub max_conns: usize,
    /// Maximum concurrent streams per mux connection.
    pub max_streams: usize,
    /// Maximum lifetime (seconds) of a mux connection before rotating.
    pub max_lifetime_secs: u64,
    /// Idle timeout (seconds) for a mux connection with zero active streams.
    pub idle_timeout_secs: u64,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_conns: 0,
            max_streams: 32,
            max_lifetime_secs: 600,
            idle_timeout_secs: 180,
        }
    }
}

impl MuxConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_conns > 8 {
            return Err(MirageError::Config("mux.max_conns must be <= 8".into()));
        }
        if !(1..=128).contains(&self.max_streams) {
            return Err(MirageError::Config(
                "mux.max_streams must be in [1, 128]".into(),
            ));
        }
        if !(30..=3600).contains(&self.max_lifetime_secs) {
            return Err(MirageError::Config(
                "mux.max_lifetime_secs must be in [30, 3600]".into(),
            ));
        }
        if !(15..=600).contains(&self.idle_timeout_secs) {
            return Err(MirageError::Config(
                "mux.idle_timeout_secs must be in [15, 600]".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

pub fn parse_port_ranges(spec: &str) -> Result<Vec<PortRange>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(MirageError::Config("ports specification cannot be empty".into()));
    }
    let mut ranges = Vec::new();
    for raw_tok in trimmed.split(',') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            return Err(MirageError::Config(format!(
                "empty token in ports specification '{spec}'"
            )));
        }
        let (start, end) = match tok.split_once('-') {
            Some((a, b)) => {
                let s = a.trim().parse::<u16>().map_err(|_| {
                    MirageError::Config(format!("invalid start port in '{tok}'"))
                })?;
                let e = b.trim().parse::<u16>().map_err(|_| {
                    MirageError::Config(format!("invalid end port in '{tok}'"))
                })?;
                (s, e)
            }
            None => {
                let p = tok.parse::<u16>().map_err(|_| {
                    MirageError::Config(format!("invalid port '{tok}'"))
                })?;
                (p, p)
            }
        };
        if start == 0 || end == 0 || start > end {
            return Err(MirageError::Config(format!(
                "invalid port range '{tok}' (must satisfy 1 <= start <= end <= 65535)"
            )));
        }
        ranges.push(PortRange { start, end });
        if ranges.len() > 64 {
            return Err(MirageError::Config(
                "ports specification supports at most 64 ranges".into(),
            ));
        }
    }
    Ok(ranges)
}

pub fn pick_port(ranges: &[PortRange], fallback: u16) -> Result<u16> {
    let total: u64 = ranges
        .iter()
        .map(|r| u64::from(r.end - r.start) + 1)
        .sum();
    if total == 0 {
        return Ok(fallback);
    }
    let mut idx = random_range_u64(0, total - 1)?;
    for r in ranges {
        let span = u64::from(r.end - r.start) + 1;
        if idx < span {
            return Ok(r.start + idx as u16);
        }
        idx -= span;
    }
    Ok(fallback)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_tcp: String,
    #[serde(default)]
    pub server_udp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_port: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_interval_secs: Option<u64>,
    pub psk: String,
    #[serde(default)]
    pub camouflage: CamouflageMode,
    #[serde(default = "default_tls_sni")]
    pub tls_sni: String,
    #[serde(default)]
    pub udp_mode: UdpMode,
    #[serde(default)]
    pub transport: TransportMode,
    #[serde(default = "default_up_mbps")]
    pub up_mbps: u32,
    #[serde(default = "default_down_mbps")]
    pub down_mbps: u32,
    #[serde(default)]
    pub fec: FecMode,
    #[serde(default = "default_max_clock_skew")]
    pub max_clock_skew_secs: u64,
    #[serde(default)]
    pub cipher: CipherPreference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shaping_profile: Option<ShapingProfile>,
    #[serde(default)]
    pub shaping: ShapingConfig,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub pool: PoolConfig,
    #[serde(default)]
    pub mux: MuxConfig,
    #[serde(default)]
    pub tailscale: TailscaleConfig,
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)
            .map_err(|e| MirageError::Config(format!("failed to parse client config: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn effective_server_udp(&self) -> &str {
        self.server_udp.as_deref().unwrap_or(&self.server_tcp)
    }

    pub fn effective_shaping(&self) -> ShapingConfig {
        match self.shaping_profile {
            Some(profile) => profile.shaping_config(),
            None => self.shaping.clone(),
        }
    }

    pub fn multi_port_enabled(&self) -> bool {
        self.multi_port.unwrap_or_else(|| {
            self.ports
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        })
    }

    pub fn effective_port_ranges(&self) -> Result<Vec<PortRange>> {
        if !self.multi_port_enabled() {
            return Ok(Vec::new());
        }
        match self.ports.as_deref() {
            Some(spec) if !spec.trim().is_empty() => parse_port_ranges(spec),
            _ => Err(MirageError::Config(
                "multi_port is true but 'ports' is not configured".into(),
            )),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let _ = decode_psk(&self.psk)?;
        let _ = crate::uri::split_endpoint(&self.server_tcp)?;
        if let Some(udp) = &self.server_udp {
            let _ = crate::uri::split_endpoint(udp)?;
        }
        if let Some(spec) = &self.ports {
            let _ = parse_port_ranges(spec)?;
        }
        if self.multi_port == Some(true)
            && self.ports.as_deref().is_none_or(|s| s.trim().is_empty())
        {
            return Err(MirageError::Config(
                "multi_port is true but 'ports' is not configured".into(),
            ));
        }
        if let Some(sec) = self.hop_interval_secs
            && !(5..=3600).contains(&sec)
        {
            return Err(MirageError::Config(
                "hop_interval_secs must be in [5, 3600]".into(),
            ));
        }
        validate_sni(&self.tls_sni)?;
        if self.max_clock_skew_secs == 0 || self.max_clock_skew_secs > 600 {
            return Err(MirageError::Config(
                "max_clock_skew_secs must be in [1, 600]".into(),
            ));
        }
        if self.tun.mtu < 576 || self.tun.mtu > 9000 {
            return Err(MirageError::Config("tun.mtu must be in [576, 9000]".into()));
        }
        if self.tun.prefix_len == 0 || self.tun.prefix_len > 32 {
            return Err(MirageError::Config(
                "tun.prefix_len must be in [1, 32]".into(),
            ));
        }
        if !(65_536..=8_388_608).contains(&self.tun.tcp_window_bytes) {
            return Err(MirageError::Config(
                "tun.tcp_window_bytes must be in [65536, 8388608]".into(),
            ));
        }
        for cidr in &self.tun.bypass_cidrs {
            let _ = parse_ipv4_cidr(cidr)?;
        }
        self.pool.validate()?;
        self.mux.validate()?;
        if self.up_mbps == 0 || self.up_mbps > 10_000 || self.down_mbps == 0 || self.down_mbps > 10_000
        {
            return Err(MirageError::Config(
                "up_mbps and down_mbps must be in [1, 10000]".into(),
            ));
        }
        self.shaping.validate()?;
        self.effective_shaping().validate()?;
        self.tailscale.validate()?;
        Ok(())
    }
}

fn default_tls_sni() -> String {
    "www.example.com".to_string()
}

fn default_max_clock_skew() -> u64 {
    60
}

fn default_max_probe_tasks() -> usize {
    256
}

fn default_max_idle_pool_sessions() -> usize {
    128
}

fn default_pool_idle_timeout_secs() -> u64 {
    60
}

fn default_max_mux_sessions() -> usize {
    64
}

fn default_max_rudp_sessions() -> usize {
    32
}

fn default_rudp_max_down_mbps() -> u32 {
    200
}

fn default_rudp_max_up_mbps() -> u32 {
    100
}

fn default_up_mbps() -> u32 {
    20
}

fn default_down_mbps() -> u32 {
    50
}

pub fn validate_sni(sni: &str) -> Result<()> {
    if sni.is_empty() || sni.len() > 253 || !sni.is_ascii() {
        return Err(MirageError::Config(
            "tls_sni must be non-empty ASCII domain <= 253 bytes".into(),
        ));
    }
    for label in sni.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(MirageError::Config(format!(
                "tls_sni contains invalid label in '{sni}'"
            )));
        }
    }
    Ok(())
}

pub fn generate_psk() -> Result<String> {
    let key: [u8; 32] = random_bytes()?;
    Ok(URL_SAFE_NO_PAD.encode(key))
}

pub fn decode_psk(encoded: &str) -> Result<SecretKey> {
    let trimmed = encoded.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| MirageError::Config(format!("invalid base64 PSK: {e}")))?;
    if bytes.len() != 32 {
        return Err(MirageError::Config(format!(
            "PSK must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SecretKey::from_bytes(arr))
}

pub fn parse_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| MirageError::Config(format!("invalid CIDR: {cidr}")))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|e| MirageError::Config(format!("invalid CIDR IP '{cidr}': {e}")))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| MirageError::Config(format!("invalid CIDR prefix '{cidr}': {e}")))?;
    if prefix > 32 {
        return Err(MirageError::Config(format!(
            "invalid IPv4 prefix length in '{cidr}'"
        )));
    }
    Ok((ip, prefix))
}

pub fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

pub fn parse_ipv6_cidr(cidr: &str) -> Result<(Ipv6Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| MirageError::Config(format!("invalid IPv6 CIDR: {cidr}")))?;
    let ip: Ipv6Addr = ip_str
        .parse()
        .map_err(|e| MirageError::Config(format!("invalid IPv6 CIDR IP '{cidr}': {e}")))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|e| MirageError::Config(format!("invalid IPv6 CIDR prefix '{cidr}': {e}")))?;
    if prefix > 128 {
        return Err(MirageError::Config(format!(
            "invalid IPv6 prefix length in '{cidr}'"
        )));
    }
    Ok((ip, prefix))
}

pub fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// Returns true for Tailscale CGNAT (`100.64.0.0/10`) and IPv6 ULA (`fd7a:115c:a1e0::/48`).
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_tailnet_ip(IpAddr::V4(mapped));
            }
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

/// Returns true for loopback, link-local (including cloud metadata `169.254.169.254`),
/// and unspecified addresses (including IPv4-mapped IPv6 equivalents).
pub fn is_loopback_or_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_loopback_or_link_local_ip(IpAddr::V4(mapped));
            }
            let s = v6.segments();
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || is_link_local
        }
    }
}

/// Blocks loopback, link-local, RFC1918, CGNAT, multicast, broadcast,
/// documentation, and IPv6 ULA / IPv4-mapped private addresses unless allowed.
pub fn is_target_ip_allowed(ip: IpAddr, allow_private: bool) -> bool {
    if allow_private {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    let is_benchmark = octets[0] == 198 && (18..=19).contains(&octets[1]);
    let is_doc = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
    let is_reserved = octets[0] >= 240;

    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || octets[0] == 0
        || is_cgnat
        || is_benchmark
        || is_doc
        || is_reserved)
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    let is_ipv4_compat = segs[..6] == [0; 6];
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_discard = segs[0] == 0x0100 && segs[1..4] == [0; 3];
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_non_public_nat64 = segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2..6] == [0; 4]
        && !is_public_ipv4(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ipv4_compat
        || is_ula
        || is_link_local
        || is_site_local
        || is_discard
        || is_doc
        || is_non_public_nat64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_round_trip_and_validation() {
        let psk = generate_psk().unwrap();
        assert_eq!(psk.len(), 43);
        let k1 = decode_psk(&psk).unwrap();
        let std_b64 = STANDARD.encode(k1.as_bytes());
        let k2 = decode_psk(&std_b64).unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());

        assert!(decode_psk("not-valid-base64!!!").is_err());
        assert!(decode_psk(&URL_SAFE_NO_PAD.encode([1u8; 16])).is_err());
    }

    #[test]
    fn ssrf_target_ip_guard() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::127.0.0.1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "100::1",
            "64:ff9b::10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_target_ip_allowed(ip, false), "should block {s}");
            assert!(is_target_ip_allowed(ip, true), "should allow {s} when opt-in");
        }
        let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_target_ip_allowed(ip, false), "should allow {s}");
        }
    }

    #[test]
    fn cidr_matching() {
        let (net, prefix) = parse_ipv4_cidr("10.88.0.0/24").unwrap();
        assert!(ipv4_in_cidr(Ipv4Addr::new(10, 88, 0, 5), net, prefix));
        assert!(!ipv4_in_cidr(Ipv4Addr::new(10, 89, 0, 5), net, prefix));
    }

    #[test]
    fn sni_and_client_endpoints_validation() {
        assert!(validate_sni("cdn.example-1.com").is_ok());
        assert!(validate_sni("evil.com\"\n  injected: true").is_err());
        assert!(validate_sni("bad..example.com").is_err());
        assert!(validate_sni(".example.com").is_err());
        assert!(validate_sni(&format!("{}.com", "a".repeat(64))).is_err());

        let base = ClientConfig {
            server_tcp: "203.0.113.10:443".into(),
            server_udp: None,
            multi_port: None,
            ports: None,
            hop_interval_secs: None,
            psk: generate_psk().unwrap(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            udp_mode: UdpMode::Auto,
            transport: TransportMode::Tcp,
            up_mbps: 20,
            down_mbps: 50,
            fec: FecMode::Auto,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
            tailscale: TailscaleConfig::default(),
        };
        assert!(base.validate().is_ok());

        let mut bad_tcp = base.clone();
        bad_tcp.server_tcp = "not-an-endpoint".into();
        assert!(bad_tcp.validate().is_err());

        let mut bad_udp = base.clone();
        bad_udp.server_udp = Some("2001:db8::1:443".into());
        assert!(bad_udp.validate().is_err());

        let mut bad_win = base.clone();
        bad_win.tun.tcp_window_bytes = 32_768;
        assert!(bad_win.validate().is_err());

        let mut bad_pool = base;
        bad_pool.pool.min_idle = 9;
        assert!(bad_pool.validate().is_err());
    }

    #[test]
    fn shaping_profiles_and_mux_bounds() {
        let balanced = ShapingProfile::Balanced.shaping_config();
        assert_eq!(balanced, ShapingConfig::default());
        assert_eq!(
            (balanced.early_frames_min, balanced.early_frames_max),
            (4, 10)
        );
        assert_eq!(
            (balanced.early_chunk_min, balanced.early_chunk_max),
            (128, 1400)
        );
        assert_eq!(
            (balanced.bulk_chunk_min, balanced.bulk_chunk_max),
            (4096, 16384)
        );
        assert_eq!((balanced.early_pad_min, balanced.early_pad_max), (48, 512));
        assert_eq!(balanced.bulk_pad_max, 48);
        assert_eq!(balanced.jitter_max_ms, 12);
        assert_eq!(balanced.chaff_prob, 0.15);
        assert_eq!(balanced.udp_max_wire_size, 1280);
        assert_eq!(balanced.udp_pad_max, 96);

        let fast = ShapingProfile::Fast.shaping_config();
        assert_eq!((fast.early_frames_min, fast.early_frames_max), (2, 4));
        assert_eq!((fast.early_chunk_min, fast.early_chunk_max), (256, 1400));
        assert_eq!((fast.bulk_chunk_min, fast.bulk_chunk_max), (8192, 16384));
        assert_eq!((fast.early_pad_min, fast.early_pad_max), (16, 160));
        assert_eq!(fast.bulk_pad_max, 16);
        assert_eq!(fast.jitter_max_ms, 0);
        assert_eq!(fast.chaff_prob, 0.0);
        assert_eq!(fast.udp_max_wire_size, 1280);
        assert_eq!(fast.udp_pad_max, 32);

        let stealth = ShapingProfile::Stealth.shaping_config();
        assert_eq!(
            (stealth.early_frames_min, stealth.early_frames_max),
            (6, 14)
        );
        assert_eq!(
            (stealth.early_chunk_min, stealth.early_chunk_max),
            (128, 1200)
        );
        assert_eq!(
            (stealth.bulk_chunk_min, stealth.bulk_chunk_max),
            (4096, 16384)
        );
        assert_eq!((stealth.early_pad_min, stealth.early_pad_max), (64, 512));
        assert_eq!(stealth.bulk_pad_max, 96);
        assert_eq!(stealth.jitter_max_ms, 20);
        assert_eq!(stealth.chaff_prob, 0.25);
        assert_eq!(stealth.udp_max_wire_size, 1280);
        assert_eq!(stealth.udp_pad_max, 128);

        for p in [
            ShapingProfile::Balanced,
            ShapingProfile::Fast,
            ShapingProfile::Stealth,
        ] {
            assert_eq!(ShapingProfile::parse_str(p.as_str()).unwrap(), p);
            p.shaping_config().validate().unwrap();
        }
        assert!(ShapingProfile::parse_str("turbo").is_err());

        let psk = generate_psk().unwrap();
        let legacy_toml = format!(
            "server_tcp = \"203.0.113.10:443\"\npsk = \"{psk}\"\n[shaping]\njitter_max_ms = 3\n"
        );
        let parsed_legacy: ClientConfig = toml::from_str(&legacy_toml).unwrap();
        assert_eq!(parsed_legacy.shaping_profile, None);
        assert_eq!(parsed_legacy.effective_shaping().jitter_max_ms, 3);
        assert_eq!(parsed_legacy.mux.max_conns, 0);
        assert_eq!(parsed_legacy.mux.max_streams, 32);
        assert_eq!(parsed_legacy.mux.max_lifetime_secs, 600);
        assert_eq!(parsed_legacy.mux.idle_timeout_secs, 180);
        parsed_legacy.validate().unwrap();

        let modern_toml = format!(
            "server_tcp = \"203.0.113.10:443\"\npsk = \"{psk}\"\nshaping_profile = \"fast\"\n\
             [pool]\nmin_idle = 4\nidle_ttl_secs = 25\n\
             [mux]\nmax_conns = 4\nmax_streams = 64\nmax_lifetime_secs = 180\nidle_timeout_secs = 60\n"
        );
        let parsed_modern: ClientConfig = toml::from_str(&modern_toml).unwrap();
        assert_eq!(parsed_modern.shaping_profile, Some(ShapingProfile::Fast));
        assert_eq!(parsed_modern.effective_shaping(), fast);
        assert_eq!(parsed_modern.pool.min_idle, 4);
        assert_eq!(parsed_modern.pool.idle_ttl_secs, 25);
        assert_eq!(parsed_modern.mux.max_conns, 4);
        assert_eq!(parsed_modern.mux.max_streams, 64);
        assert_eq!(parsed_modern.mux.max_lifetime_secs, 180);
        assert_eq!(parsed_modern.mux.idle_timeout_secs, 60);
        parsed_modern.validate().unwrap();

        let srv_toml = format!(
            "tcp_listen = \"0.0.0.0:30443\"\npsk = \"{psk}\"\nshaping_profile = \"stealth\"\n"
        );
        let parsed_srv: ServerConfig = toml::from_str(&srv_toml).unwrap();
        assert_eq!(parsed_srv.max_mux_sessions, 64);
        assert_eq!(parsed_srv.effective_shaping(), stealth);
        parsed_srv.validate().unwrap();

        let mut bad_mux = MuxConfig { max_conns: 9, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { max_streams: 0, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { max_streams: 129, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { max_lifetime_secs: 29, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { max_lifetime_secs: 3601, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { idle_timeout_secs: 14, ..Default::default() };
        assert!(bad_mux.validate().is_err());
        bad_mux = MuxConfig { idle_timeout_secs: 601, ..Default::default() };
        assert!(bad_mux.validate().is_err());
    }

    #[test]
    fn port_ranges_parse_and_pick() {
        let single = parse_port_ranges("30443").unwrap();
        assert_eq!(single, vec![PortRange { start: 30443, end: 30443 }]);
        assert_eq!(pick_port(&single, 1).unwrap(), 30443);

        let multi = parse_port_ranges("30000-30002, 31000, 35000-35000").unwrap();
        assert_eq!(multi.len(), 3);
        for _ in 0..32 {
            let p = pick_port(&multi, 1).unwrap();
            assert!((30000..=30002).contains(&p) || p == 31000 || p == 35000);
        }

        assert_eq!(pick_port(&[], 30443).unwrap(), 30443);
        for bad in ["", "   ", "0", "0-10", "35000-30000", "30000,,30001", "abc", "70000"] {
            assert!(parse_port_ranges(bad).is_err(), "expected error for {bad:?}");
        }

        let mut cfg = ClientConfig {
            server_tcp: "203.0.113.10:30443".into(),
            server_udp: None,
            multi_port: Some(false),
            ports: Some("30000-35000".into()),
            hop_interval_secs: Some(30),
            psk: generate_psk().unwrap(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            udp_mode: UdpMode::Auto,
            transport: TransportMode::Tcp,
            up_mbps: 20,
            down_mbps: 50,
            fec: FecMode::Auto,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
            tailscale: TailscaleConfig::default(),
        };
        assert!(cfg.validate().is_ok());
        assert!(!cfg.multi_port_enabled());
        assert!(cfg.effective_port_ranges().unwrap().is_empty());

        cfg.multi_port = Some(true);
        assert!(cfg.validate().is_ok());
        assert!(cfg.multi_port_enabled());
        assert_eq!(cfg.effective_port_ranges().unwrap().len(), 1);

        cfg.multi_port = None;
        assert!(cfg.multi_port_enabled());
        assert_eq!(cfg.effective_port_ranges().unwrap().len(), 1);

        cfg.ports = None;
        cfg.multi_port = Some(true);
        assert!(cfg.validate().is_err());
        assert!(cfg.effective_port_ranges().is_err());

        cfg.multi_port = Some(false);
        assert!(cfg.validate().is_ok());
        assert!(!cfg.multi_port_enabled());
        assert_eq!(TransportMode::default(), TransportMode::Auto);
        assert_eq!(TransportMode::parse_str("").unwrap(), TransportMode::Auto);
        assert_eq!(TransportMode::parse_str("tcp").unwrap(), TransportMode::Tcp);
    }

    #[test]
    fn tailscale_config_validation_redaction_and_ip_helpers() {
        assert!(is_tailnet_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet_ip("100.100.100.100".parse().unwrap()));
        assert!(is_tailnet_ip("fd7a:115c:a1e0::42".parse().unwrap()));
        assert!(is_tailnet_ip("::ffff:100.64.0.9".parse().unwrap()));
        assert!(!is_tailnet_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_tailnet_ip("127.0.0.1".parse().unwrap()));

        assert!(is_loopback_or_link_local_ip("127.0.0.1".parse().unwrap()));
        assert!(is_loopback_or_link_local_ip("169.254.169.254".parse().unwrap()));
        assert!(is_loopback_or_link_local_ip("0.0.0.0".parse().unwrap()));
        assert!(is_loopback_or_link_local_ip("::1".parse().unwrap()));
        assert!(is_loopback_or_link_local_ip("fe80::1".parse().unwrap()));
        assert!(is_loopback_or_link_local_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback_or_link_local_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_loopback_or_link_local_ip("192.168.1.1".parse().unwrap()));

        let (v6_zero, p0) = parse_ipv6_cidr("::/0").unwrap();
        assert!(ipv6_in_cidr("2001:db8::1".parse().unwrap(), v6_zero, p0));
        let (v6_ula, p48) = parse_ipv6_cidr("fd7a:115c:a1e0::/48").unwrap();
        assert!(ipv6_in_cidr("fd7a:115c:a1e0:1::5".parse().unwrap(), v6_ula, p48));
        assert!(!ipv6_in_cidr("fd7a:115c:a1e1::5".parse().unwrap(), v6_ula, p48));
        let (v6_host, p128) = parse_ipv6_cidr("fd7a:115c:a1e0::7/128").unwrap();
        assert!(ipv6_in_cidr("fd7a:115c:a1e0::7".parse().unwrap(), v6_host, p128));
        assert!(!ipv6_in_cidr("fd7a:115c:a1e0::8".parse().unwrap(), v6_host, p128));
        assert!(parse_ipv6_cidr("fd7a::/129").is_err());

        let ts = TailscaleConfig {
            enabled: true,
            auth_key: Some("tskey-auth-top-secret".into()),
            control_url: Some("https://headscale.example.com".into()),
            advertise_routes: vec!["192.168.10.0/24".into(), "fd00:1234::/48".into()],
            inbound_forwards: vec![TailscaleInboundForward {
                network: "tcp".into(),
                listen: ":2222".into(),
                target: "127.0.0.1:22".into(),
            }],
            inbound_allow_ports: vec![8080],
            ..Default::default()
        };
        ts.validate().unwrap();
        let dbg = format!("{ts:?}");
        assert!(!dbg.contains("top-secret"), "auth_key leaked in Debug: {dbg}");
        assert!(dbg.contains("<redacted>"));

        let mut bad = ts.clone();
        bad.control_url = Some("ftp://bad.example.com".into());
        assert!(bad.validate().is_err());
        bad = ts.clone();
        bad.advertise_routes = vec!["invalid-cidr".into()];
        assert!(bad.validate().is_err());
        bad = ts.clone();
        bad.inbound_forwards[0].network = "icmp".into();
        assert!(bad.validate().is_err());
        bad = ts.clone();
        bad.inbound_forwards[0].listen = ":0".into();
        assert!(bad.validate().is_err());
        bad = ts;
        bad.inbound_allow_ports = vec![0];
        assert!(bad.validate().is_err());

        let psk = generate_psk().unwrap();
        let toml_cfg = format!("server_tcp = \"203.0.113.10:443\"\npsk = \"{psk}\"\n");
        let parsed: ClientConfig = toml::from_str(&toml_cfg).unwrap();
        assert!(!parsed.tailscale.enabled);
        assert!(parsed.tailscale.magic_dns);
        assert_eq!(parsed.tailscale.hostname, "mirage");
    }
}
