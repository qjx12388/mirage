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

fn udp_mode_str(mode: UdpMode) -> &'static str {
    match mode {
        UdpMode::Auto => "auto",
        UdpMode::Native => "native",
        UdpMode::OverTcp => "over_tcp",
    }
}
