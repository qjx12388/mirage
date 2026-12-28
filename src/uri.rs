use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::config::{
    CamouflageMode, CipherPreference, ClientConfig, FecMode, MuxConfig, PoolConfig, ShapingConfig,
    TransportMode, TunConfig, UdpMode, decode_psk, parse_port_ranges, validate_sni,
};
use crate::{MirageError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirageUri {
    pub psk: String,
    pub host: String,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub multi_port: Option<bool>,
    pub ports: Option<String>,
    pub hop_interval_secs: Option<u64>,
    pub camouflage: CamouflageMode,
    pub tls_sni: String,
    pub udp_mode: UdpMode,
    pub transport: Option<TransportMode>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub fec: Option<FecMode>,
    pub tag: Option<String>,
}

impl MirageUri {
    pub fn from_client_config(cfg: &ClientConfig, tag: Option<String>) -> Result<Self> {
        cfg.validate()?;
        let psk_bytes = decode_psk(&cfg.psk)?;
        let psk = URL_SAFE_NO_PAD.encode(psk_bytes.as_bytes());
        let (host, tcp_port) = split_endpoint(&cfg.server_tcp)?;
        let (udp_host, udp_port) = split_endpoint(cfg.effective_server_udp())?;
        if udp_host != host {
            return Err(MirageError::Config(format!(
                "mirage:// URI requires server_udp host '{udp_host}' to match server_tcp host '{host}'"
            )));
        }
        let is_default_auto = cfg.transport == TransportMode::Auto
            && cfg.up_mbps == 20
            && cfg.down_mbps == 50
            && cfg.fec == FecMode::Auto;
        let (transport, up_mbps, down_mbps, fec) = if is_default_auto {
            (None, None, None, None)
        } else if cfg.transport == TransportMode::Tcp {
            (Some(TransportMode::Tcp), None, None, None)
        } else {
            (
                Some(cfg.transport),
                Some(cfg.up_mbps),
                Some(cfg.down_mbps),
                Some(cfg.fec),
            )
        };
        Ok(Self {
            psk,
            host,
            tcp_port,
            udp_port,
            multi_port: cfg.multi_port,
            ports: cfg.ports.clone(),
            hop_interval_secs: cfg.hop_interval_secs,
            camouflage: cfg.camouflage,
            tls_sni: cfg.tls_sni.clone(),
            udp_mode: cfg.udp_mode,
            transport,
            up_mbps,
            down_mbps,
            fec,
            tag,
        })
    }

    pub fn to_uri_string(&self) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let udp_mode_str = match self.udp_mode {
            UdpMode::Auto => "auto",
            UdpMode::Native => "native",
            UdpMode::OverTcp => "over_tcp",
        };
        let mut s = format!(
            "mirage://{}@{}:{}?camo={}&sni={}&udp={}",
            self.psk,
            host_part,
            self.tcp_port,
            self.camouflage.as_str(),
            percent_encode(&self.tls_sni),
            udp_mode_str
        );
        if self.udp_port != self.tcp_port {
            s.push_str(&format!("&udp_port={}", self.udp_port));
        }
        if let Some(mp) = self.multi_port {
            s.push_str(if mp { "&multi_port=1" } else { "&multi_port=0" });
        }
        if let Some(ports) = &self.ports
            && !ports.is_empty()
        {
            s.push_str(&format!("&ports={}", percent_encode(ports)));
        }
        if let Some(hop) = self.hop_interval_secs {
            s.push_str(&format!("&hop_interval={hop}"));
        }
        if let Some(t) = self.transport {
            s.push_str(&format!("&transport={}", t.as_str()));
            if t != TransportMode::Tcp {
                if let Some(up) = self.up_mbps {
                    s.push_str(&format!("&up={up}"));
                }
                if let Some(down) = self.down_mbps {
                    s.push_str(&format!("&down={down}"));
                }
                if let Some(fec) = self.fec {
                    s.push_str(&format!("&fec={}", fec.as_str()));
                }
            }
        }
        if let Some(tag) = &self.tag
            && !tag.is_empty()
        {
            s.push('#');
            s.push_str(&percent_encode(tag));
        }
        s
    }

    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let rest = trimmed
            .strip_prefix("mirage://")
            .ok_or_else(|| MirageError::Config("URI must start with 'mirage://'".into()))?;

        let (without_frag, tag) = match rest.split_once('#') {
            Some((before, frag)) => (before, Some(percent_decode(frag)?)),
            None => (rest, None),
        };
        let (authority, query) = match without_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (without_frag, ""),
        };
        let (psk_raw, host_port) = authority
            .split_once('@')
            .ok_or_else(|| MirageError::Config("URI missing '<psk>@<host>:<port>'".into()))?;
        let psk = URL_SAFE_NO_PAD.encode(decode_psk(&percent_decode(psk_raw)?)?.as_bytes());

        let (host, tcp_port) = split_endpoint(host_port)?;
        let mut udp_port = tcp_port;
        let mut multi_port: Option<bool> = None;
        let mut ports: Option<String> = None;
        let mut hop_interval_secs: Option<u64> = None;
        let mut camouflage = CamouflageMode::Tls;
        let mut tls_sni = "www.example.com".to_string();
        let mut udp_mode = UdpMode::Auto;
        let mut transport: Option<TransportMode> = None;
        let mut up_mbps: Option<u32> = None;
        let mut down_mbps: Option<u32> = None;
        let mut fec: Option<FecMode> = None;

        if !query.is_empty() {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| MirageError::Config(format!("invalid query param '{pair}'")))?;
                let val = percent_decode(v)?;
                match k {
                    "camo" => camouflage = CamouflageMode::parse_str(&val)?,
                    "sni" => tls_sni = val,
                    "udp" => {
                        udp_mode = match val.trim().to_ascii_lowercase().as_str() {
                            "auto" => UdpMode::Auto,
                            "native" => UdpMode::Native,
                            "over_tcp" => UdpMode::OverTcp,
                            other => {
                                return Err(MirageError::Config(format!(
                                    "invalid udp mode '{other}'"
                                )));
                            }
                        };
                    }
                    "udp_port" => {
                        udp_port = val
                            .parse::<u16>()
                            .ok()
                            .filter(|&p| p > 0)
                            .ok_or_else(|| MirageError::Config(format!("invalid udp_port '{val}'")))?;
                    }
                    "multi_port" => {
                        multi_port = Some(match val.trim().to_ascii_lowercase().as_str() {
                            "1" | "true" | "on" => true,
                            "0" | "false" | "off" => false,
                            other => {
                                return Err(MirageError::Config(format!(
                                    "invalid multi_port '{other}' (expected 1/0/true/false/on/off)"
                                )));
                            }
                        });
                    }
                    "ports" => {
                        let _ = parse_port_ranges(&val)?;
                        ports = Some(val);
                    }
                    "hop_interval" => {
                        let sec = val
                            .parse::<u64>()
                            .ok()
                            .filter(|s| (5..=3600).contains(s))
                            .ok_or_else(|| {
                                MirageError::Config(format!(
                                    "invalid hop_interval '{val}' (must be in [5, 3600])"
                                ))
                            })?;
                        hop_interval_secs = Some(sec);
                    }
                    "transport" => transport = Some(TransportMode::parse_str(&val)?),
                    "up" => {
                        let v = val
                            .parse::<u32>()
                            .ok()
                            .filter(|x| (1..=10_000).contains(x))
                            .ok_or_else(|| MirageError::Config(format!("invalid up '{val}'")))?;
                        up_mbps = Some(v);
                    }
                    "down" => {
                        let v = val
                            .parse::<u32>()
                            .ok()
                            .filter(|x| (1..=10_000).contains(x))
                            .ok_or_else(|| MirageError::Config(format!("invalid down '{val}'")))?;
                        down_mbps = Some(v);
                    }
                    "fec" => fec = Some(FecMode::parse_str(&val)?),
                    _ => {} // Ignore unknown forward-compatible query params.
                }
            }
        }
        if multi_port == Some(true) && ports.is_none() {
            return Err(MirageError::Config(
                "multi_port is true but 'ports' query parameter is missing".into(),
            ));
        }
        validate_sni(&tls_sni)?;

        Ok(Self {
            psk,
            host,
            tcp_port,
            udp_port,
            multi_port,
            ports,
            hop_interval_secs,
            camouflage,
            tls_sni,
            udp_mode,
            transport,
            up_mbps,
            down_mbps,
            fec,
            tag,
        })
    }

    pub fn format_tcp_endpoint(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.tcp_port)
        } else {
            format!("{}:{}", self.host, self.tcp_port)
        }
    }

    pub fn format_udp_endpoint(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.udp_port)
        } else {
            format!("{}:{}", self.host, self.udp_port)
        }
    }

    pub fn into_client_config(&self) -> ClientConfig {
        let server_tcp = self.format_tcp_endpoint();
        let server_udp = if self.udp_port != self.tcp_port {
            Some(self.format_udp_endpoint())
        } else {
            None
        };
        ClientConfig {
            server_tcp,
            server_udp,
            multi_port: self.multi_port,
            ports: self.ports.clone(),
            hop_interval_secs: self.hop_interval_secs,
            psk: self.psk.clone(),
            camouflage: self.camouflage,
            tls_sni: self.tls_sni.clone(),
            udp_mode: self.udp_mode,
            transport: self.transport.unwrap_or_default(),
            up_mbps: self.up_mbps.unwrap_or(20),
            down_mbps: self.down_mbps.unwrap_or(50),
            fec: self.fec.unwrap_or_default(),
            max_clock_skew_secs: 60,
            cipher: CipherPreference::default(),
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
            tailscale: crate::config::TailscaleConfig::default(),
        }
    }
}

pub fn split_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| MirageError::Config(format!("invalid IPv6 endpoint '{trimmed}'")))?;
        validate_endpoint_host(host, trimmed)?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| MirageError::Config(format!("missing port in '{trimmed}'")))?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| MirageError::Config(format!("invalid port in '{trimmed}'")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| MirageError::Config(format!("missing port in '{trimmed}'")))?;
    if host.contains(':') {
        return Err(MirageError::Config(format!(
            "IPv6 host must be bracketed in '{trimmed}'"
        )));
    }
    validate_endpoint_host(host, trimmed)?;
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| MirageError::Config(format!("invalid port in '{trimmed}'")))?;
    Ok((host.to_string(), port))
}

fn validate_endpoint_host(host: &str, endpoint: &str) -> Result<()> {
    if host.is_empty() {
        return Err(MirageError::Config(format!("empty host in '{endpoint}'")));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(MirageError::Config(format!(
            "invalid host characters in '{endpoint}'"
        )));
    }
    Ok(())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MirageError::Config("truncated percent-encoding in URI".into()));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| MirageError::Config("invalid percent-encoding in URI".into()))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| MirageError::Config("invalid hex in percent-encoding".into()))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MirageError::Config("non-UTF8 URI component".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_psk;

    #[test]
    fn uri_round_trip_ipv4_ipv6_domain_and_custom_udp_port() {
        let psk = generate_psk().unwrap();
        let cases = [
            MirageUri {
                psk: psk.clone(),
                host: "203.0.113.10".into(),
                tcp_port: 443,
                udp_port: 443,
                multi_port: Some(true),
                ports: Some("30000-35000".into()),
                hop_interval_secs: Some(30),
                camouflage: CamouflageMode::Tls,
                tls_sni: "cdn.example.com".into(),
                udp_mode: UdpMode::Auto,
                transport: Some(TransportMode::Rudp),
                up_mbps: Some(25),
                down_mbps: Some(80),
                fec: Some(FecMode::Auto),
                tag: Some("US West".into()),
            },
            MirageUri {
                psk: psk.clone(),
                host: "2001:db8::1".into(),
                tcp_port: 8443,
                udp_port: 9443,
                multi_port: Some(false),
                ports: Some("30000-35000".into()),
                hop_interval_secs: None,
                camouflage: CamouflageMode::Printable,
                tls_sni: "www.example.org".into(),
                udp_mode: UdpMode::OverTcp,
                transport: Some(TransportMode::Tcp),
                up_mbps: None,
                down_mbps: None,
                fec: None,
                tag: None,
            },
            MirageUri {
                psk: psk.clone(),
                host: "edge.example.net".into(),
                tcp_port: 443,
                udp_port: 443,
                multi_port: None,
                ports: None,
                hop_interval_secs: None,
                camouflage: CamouflageMode::None,
                tls_sni: "www.example.com".into(),
                udp_mode: UdpMode::Native,
                transport: None,
                up_mbps: None,
                down_mbps: None,
                fec: None,
                tag: Some("Fast-Node".into()),
            },
        ];

        for original in cases {
            let encoded = original.to_uri_string();
            let decoded = MirageUri::parse(&encoded).unwrap();
            assert_eq!(decoded, original);
            let cfg = decoded.into_client_config();
            cfg.validate().unwrap();
        }
    }

    #[test]
    fn uri_rejects_bad_scheme_and_psk() {
        assert!(MirageUri::parse("http://example.com").is_err());
        assert!(MirageUri::parse("mirage://badpsk@1.2.3.4:443").is_err());
        let psk = generate_psk().unwrap();
        assert!(MirageUri::parse(&format!("mirage://{psk}@1.2.3.4:443?camo=bogus")).is_err());
        assert!(MirageUri::parse(&format!("mirage://{psk}@1.2.3.4:443?multi_port=1")).is_err());
        assert!(MirageUri::parse(&format!("mirage://{psk}@1.2.3.4:443?multi_port=maybe")).is_err());
        assert_eq!(
            MirageUri::parse(&format!("mirage://{psk}@1.2.3.4:443?multi_port=off"))
                .unwrap()
                .multi_port,
            Some(false)
        );
    }

    #[test]
    fn uri_canonicalizes_standard_base64_psk() {
        let mut raw = [0u8; 32];
        raw[0] = 0xfb;
        raw[1] = 0xff;
        raw[2] = 0xfe;
        let std_psk = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(std_psk.contains('+') && std_psk.contains('/') && std_psk.contains('='));

        let cfg = ClientConfig {
            server_tcp: "203.0.113.10:443".into(),
            server_udp: None,
            multi_port: None,
            ports: None,
            hop_interval_secs: None,
            psk: std_psk,
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            udp_mode: UdpMode::Auto,
            transport: TransportMode::Tcp,
            up_mbps: 20,
            down_mbps: 50,
            fec: FecMode::Auto,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::default(),
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
            tailscale: crate::config::TailscaleConfig::default(),
        };
        let uri = MirageUri::from_client_config(&cfg, None)
            .unwrap()
            .to_uri_string();
        let authority = uri
            .strip_prefix("mirage://")
            .unwrap()
            .split_once('@')
            .unwrap()
            .0;
        assert!(
            !authority.contains('+') && !authority.contains('/') && !authority.contains('='),
            "non-canonical PSK in URI authority: {authority}"
        );
        let parsed = MirageUri::parse(&uri).unwrap();
        assert_eq!(decode_psk(&parsed.psk).unwrap().as_bytes(), &raw);
    }

    #[test]
    fn uri_rejects_mismatched_udp_host_and_unbracketed_ipv6() {
        let psk = generate_psk().unwrap();
        let cfg = ClientConfig {
            server_tcp: "203.0.113.10:443".into(),
            server_udp: Some("198.51.100.20:443".into()),
            multi_port: None,
            ports: None,
            hop_interval_secs: None,
            psk: psk.clone(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "www.example.com".into(),
            udp_mode: UdpMode::Auto,
            transport: TransportMode::Tcp,
            up_mbps: 20,
            down_mbps: 50,
            fec: FecMode::Auto,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::default(),
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
            tailscale: crate::config::TailscaleConfig::default(),
        };
        assert!(MirageUri::from_client_config(&cfg, None).is_err());
        assert!(split_endpoint("2001:db8::1:443").is_err());
        assert!(split_endpoint("[]:443").is_err());
        assert!(split_endpoint("example.com\n:443").is_err());

        let mut raw = [0u8; 32];
        raw[0] = 0xfb;
        raw[1] = 0xff;
        raw[2] = 0xfe;
        let std_psk = base64::engine::general_purpose::STANDARD.encode(raw);
        let parsed = MirageUri::parse(&format!(
            "mirage://{}@203.0.113.10:443?udp=OVER_TCP",
            percent_encode(&std_psk)
        ))
        .unwrap();
        assert_eq!(parsed.udp_mode, UdpMode::OverTcp);
        assert_eq!(parsed.psk, URL_SAFE_NO_PAD.encode(raw));
    }
}
