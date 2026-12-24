use serde_json::json;

use crate::Result;
use crate::config::{ClientConfig, UdpMode};
use crate::uri::MirageUri;

pub fn export_uri(cfg: &ClientConfig) -> Result<String> {
    Ok(MirageUri::from_client_config(cfg, Some("Mirage-v2".into()))?.to_uri_string())
}

pub fn export_sing_box(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    let doc = json!({
        "outbounds": [
            {
                "type": "mirage",
                "tag": "mirage-out",
                "server": u.host,
                "server_port": u.tcp_port,
                "udp_port": u.udp_port,
                "psk": u.psk,
                "camouflage": u.camouflage.as_str(),
                "tls_sni": u.tls_sni,
                "udp_mode": udp_mode
            }
        ]
    });
    Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"))
}

pub fn export_mihomo(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    Ok(format!(
        "# Native Mihomo (Clash.Meta) outbound using sdk/go/adapters/mihomo\n\
         proxies:\n\
         \x20 - name: mirage-node\n\
         \x20   type: mirage\n\
         \x20   server: \"{}\"\n\
         \x20   port: {}\n\
         \x20   udp-port: {}\n\
         \x20   psk: \"{}\"\n\
         \x20   camouflage: {}\n\
         \x20   sni: \"{}\"\n\
         \x20   udp-mode: {}\n\
         \x20   udp: true\n",
        u.host,
        u.tcp_port,
        u.udp_port,
        u.psk,
        u.camouflage.as_str(),
        u.tls_sni,
        udp_mode
    ))
}

pub fn export_xray(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    let doc = json!({
        "outbounds": [
            {
                "tag": "mirage-out",
                "protocol": "mirage",
                "settings": {
                    "address": u.host,
                    "port": u.tcp_port,
                    "udpPort": u.udp_port,
                    "psk": u.psk,
                    "camouflage": u.camouflage.as_str(),
                    "sni": u.tls_sni,
                    "udpMode": udp_mode
                }
            }
        ]
    });
    Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"))
}

fn udp_mode_str(mode: UdpMode) -> &'static str {
    match mode {
        UdpMode::Auto => "auto",
        UdpMode::Native => "native",
        UdpMode::OverTcp => "over_tcp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CamouflageMode, CipherPreference, PoolConfig, ShapingConfig, TunConfig};

    #[test]
    fn export_xray_valid_json_and_round_trip_fields() {
        let psk = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
        let cfg = ClientConfig {
            server_tcp: "203.0.113.42:30443".into(),
            server_udp: Some("203.0.113.42:31443".into()),
            psk: psk.into(),
            camouflage: CamouflageMode::Printable,
            tls_sni: "cdn.example.org".into(),
            udp_mode: UdpMode::OverTcp,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::Auto,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
        };

        let raw = export_xray(&cfg).expect("export_xray should succeed");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        let outbounds = parsed["outbounds"].as_array().expect("outbounds array");
        assert_eq!(outbounds.len(), 1);
        let ob = &outbounds[0];
        assert_eq!(ob["tag"], "mirage-out");
        assert_eq!(ob["protocol"], "mirage");
        let s = &ob["settings"];
        assert_eq!(s["address"], "203.0.113.42");
        assert_eq!(s["port"], 30443);
        assert_eq!(s["udpPort"], 31443);
        assert_eq!(s["psk"], psk);
        assert_eq!(s["camouflage"], "printable");
        assert_eq!(s["sni"], "cdn.example.org");
        assert_eq!(s["udpMode"], "over_tcp");
    }
}
