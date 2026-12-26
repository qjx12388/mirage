use serde_json::json;

use crate::Result;
use crate::config::{ClientConfig, TransportMode, UdpMode};
use crate::uri::MirageUri;

pub fn export_uri(cfg: &ClientConfig) -> Result<String> {
    Ok(MirageUri::from_client_config(cfg, Some("Mirage-v2".into()))?.to_uri_string())
}

pub fn export_sing_box(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    let mut ob = serde_json::Map::new();
    ob.insert("type".into(), json!("mirage"));
    ob.insert("tag".into(), json!("mirage-out"));
    ob.insert("server".into(), json!(u.host));
    ob.insert("server_port".into(), json!(u.tcp_port));
    ob.insert("udp_port".into(), json!(u.udp_port));
    if let Some(mp) = u.multi_port {
        ob.insert("multi_port".into(), json!(mp));
    }
    if let Some(ports) = &u.ports {
        ob.insert("ports".into(), json!(ports));
    }
    if let Some(hop) = u.hop_interval_secs {
        ob.insert("hop_interval".into(), json!(hop));
    }
    ob.insert("psk".into(), json!(u.psk));
    ob.insert("camouflage".into(), json!(u.camouflage.as_str()));
    ob.insert("tls_sni".into(), json!(u.tls_sni));
    ob.insert("udp_mode".into(), json!(udp_mode));
    if let Some(profile) = cfg.shaping_profile {
        ob.insert("shaping".into(), json!(profile.as_str()));
    }
    if cfg.pool.min_idle > 0 {
        ob.insert("pool_min_idle".into(), json!(cfg.pool.min_idle));
        ob.insert("pool_idle_ttl".into(), json!(cfg.pool.idle_ttl_secs));
    }
    if cfg.mux.max_conns > 0 {
        ob.insert("mux_conns".into(), json!(cfg.mux.max_conns));
        ob.insert("mux_max_streams".into(), json!(cfg.mux.max_streams));
        ob.insert("mux_max_lifetime".into(), json!(cfg.mux.max_lifetime_secs));
    }
    if cfg.transport == TransportMode::Tcp {
        ob.insert("transport".into(), json!("tcp"));
    } else if cfg.transport == TransportMode::Rudp
        || cfg.up_mbps != 20
        || cfg.down_mbps != 50
        || cfg.fec != crate::config::FecMode::Auto
    {
        ob.insert("transport".into(), json!(cfg.transport.as_str()));
        ob.insert("up_mbps".into(), json!(cfg.up_mbps));
        ob.insert("down_mbps".into(), json!(cfg.down_mbps));
        ob.insert("fec".into(), json!(cfg.fec.as_str()));
    }
    let doc = json!({ "outbounds": [ob] });
    Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"))
}

pub fn export_mihomo(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    let mut extra = String::new();
    if let Some(mp) = u.multi_port {
        extra.push_str(&format!("    multi-port: {mp}\n"));
    }
    if let Some(ports) = &u.ports {
        extra.push_str(&format!("    ports: \"{ports}\"\n"));
    }
    if let Some(hop) = u.hop_interval_secs {
        extra.push_str(&format!("    hop-interval: {hop}\n"));
    }
    if let Some(profile) = cfg.shaping_profile {
        extra.push_str(&format!("    shaping: {}\n", profile.as_str()));
    }
    if cfg.pool.min_idle > 0 {
        extra.push_str(&format!("    pool-min-idle: {}\n", cfg.pool.min_idle));
        extra.push_str(&format!("    pool-idle-ttl: {}\n", cfg.pool.idle_ttl_secs));
    }
    if cfg.mux.max_conns > 0 {
        extra.push_str(&format!("    mux-conns: {}\n", cfg.mux.max_conns));
        extra.push_str(&format!("    mux-max-streams: {}\n", cfg.mux.max_streams));
        extra.push_str(&format!(
            "    mux-max-lifetime: {}\n",
            cfg.mux.max_lifetime_secs
        ));
    }
    if cfg.transport == TransportMode::Tcp {
        extra.push_str("    transport: tcp\n");
    } else if cfg.transport == TransportMode::Rudp
        || cfg.up_mbps != 20
        || cfg.down_mbps != 50
        || cfg.fec != crate::config::FecMode::Auto
    {
        extra.push_str(&format!("    transport: {}\n", cfg.transport.as_str()));
        extra.push_str(&format!("    up-mbps: {}\n", cfg.up_mbps));
        extra.push_str(&format!("    down-mbps: {}\n", cfg.down_mbps));
        extra.push_str(&format!("    fec: {}\n", cfg.fec.as_str()));
    }
    Ok(format!(
        "# Native Mihomo (Clash.Meta) outbound using sdk/go/adapters/mihomo\n\
         proxies:\n\
         \x20 - name: mirage-node\n\
         \x20   type: mirage\n\
         \x20   server: \"{}\"\n\
         \x20   port: {}\n\
         \x20   udp-port: {}\n\
         {}\
         \x20   psk: \"{}\"\n\
         \x20   camouflage: {}\n\
         \x20   sni: \"{}\"\n\
         \x20   udp-mode: {}\n\
         \x20   udp: true\n",
        u.host,
        u.tcp_port,
        u.udp_port,
        extra,
        u.psk,
        u.camouflage.as_str(),
        u.tls_sni,
        udp_mode
    ))
}

pub fn export_xray(cfg: &ClientConfig) -> Result<String> {
    let u = MirageUri::from_client_config(cfg, None)?;
    let udp_mode = udp_mode_str(u.udp_mode);
    let mut settings = serde_json::Map::new();
    settings.insert("address".into(), json!(u.host));
    settings.insert("port".into(), json!(u.tcp_port));
    settings.insert("udpPort".into(), json!(u.udp_port));
    if let Some(mp) = u.multi_port {
        settings.insert("multiPort".into(), json!(mp));
    }
    if let Some(ports) = &u.ports {
        settings.insert("ports".into(), json!(ports));
    }
    if let Some(hop) = u.hop_interval_secs {
        settings.insert("hopInterval".into(), json!(hop));
    }
    settings.insert("psk".into(), json!(u.psk));
    settings.insert("camouflage".into(), json!(u.camouflage.as_str()));
    settings.insert("sni".into(), json!(u.tls_sni));
    settings.insert("udpMode".into(), json!(udp_mode));
    if let Some(profile) = cfg.shaping_profile {
        settings.insert("shaping".into(), json!(profile.as_str()));
    }
    if cfg.pool.min_idle > 0 {
        settings.insert("poolMinIdle".into(), json!(cfg.pool.min_idle));
        settings.insert("poolIdleTtl".into(), json!(cfg.pool.idle_ttl_secs));
    }
    if cfg.mux.max_conns > 0 {
        settings.insert("muxConns".into(), json!(cfg.mux.max_conns));
        settings.insert("muxMaxStreams".into(), json!(cfg.mux.max_streams));
        settings.insert("muxMaxLifetime".into(), json!(cfg.mux.max_lifetime_secs));
    }
    if cfg.transport == TransportMode::Tcp {
        settings.insert("transport".into(), json!("tcp"));
    } else if cfg.transport == TransportMode::Rudp
        || cfg.up_mbps != 20
        || cfg.down_mbps != 50
        || cfg.fec != crate::config::FecMode::Auto
    {
        settings.insert("transport".into(), json!(cfg.transport.as_str()));
        settings.insert("upMbps".into(), json!(cfg.up_mbps));
        settings.insert("downMbps".into(), json!(cfg.down_mbps));
        settings.insert("fec".into(), json!(cfg.fec.as_str()));
    }
    let doc = json!({
        "outbounds": [
            {
                "tag": "mirage-out",
                "protocol": "mirage",
                "settings": settings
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
    use crate::config::{
        CamouflageMode, CipherPreference, MuxConfig, PoolConfig, ShapingConfig, ShapingProfile,
        TunConfig,
    };

    #[test]
    fn export_xray_valid_json_and_round_trip_fields() {
        let psk = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
        let cfg = ClientConfig {
            server_tcp: "203.0.113.42:30443".into(),
            server_udp: Some("203.0.113.42:31443".into()),
            multi_port: None,
            ports: None,
            hop_interval_secs: None,
            psk: psk.into(),
            camouflage: CamouflageMode::Printable,
            tls_sni: "cdn.example.org".into(),
            udp_mode: UdpMode::OverTcp,
            transport: TransportMode::Auto,
            up_mbps: 20,
            down_mbps: 50,
            fec: crate::config::FecMode::Auto,
            max_clock_skew_secs: 60,
            cipher: CipherPreference::Auto,
            shaping_profile: None,
            shaping: ShapingConfig::default(),
            tun: TunConfig::default(),
            pool: PoolConfig::default(),
            mux: MuxConfig::default(),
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
        assert!(s.get("multiPort").is_none());
        assert!(s.get("ports").is_none());
        assert!(s.get("hopInterval").is_none());
        assert!(s.get("shaping").is_none());
        assert!(s.get("muxConns").is_none());
        assert!(s.get("transport").is_none());

        let mut tcp_only = cfg.clone();
        tcp_only.transport = TransportMode::Tcp;
        let xr_tcp: serde_json::Value = serde_json::from_str(&export_xray(&tcp_only).unwrap()).unwrap();
        assert_eq!(xr_tcp["outbounds"][0]["settings"]["transport"], "tcp");
        assert!(xr_tcp["outbounds"][0]["settings"].get("upMbps").is_none());

        let mut hopping = cfg;
        hopping.multi_port = Some(false);
        hopping.ports = Some("30000-35000".into());
        hopping.hop_interval_secs = Some(30);
        hopping.shaping_profile = Some(ShapingProfile::Fast);
        hopping.pool = PoolConfig {
            min_idle: 4,
            idle_ttl_secs: 25,
        };
        hopping.mux = MuxConfig {
            max_conns: 4,
            max_streams: 32,
            max_lifetime_secs: 240,
            idle_timeout_secs: 90,
        };

        let sb: serde_json::Value = serde_json::from_str(&export_sing_box(&hopping).unwrap()).unwrap();
        assert_eq!(sb["outbounds"][0]["multi_port"], false);
        assert_eq!(sb["outbounds"][0]["ports"], "30000-35000");
        assert_eq!(sb["outbounds"][0]["hop_interval"], 30);
        assert_eq!(sb["outbounds"][0]["shaping"], "fast");
        assert_eq!(sb["outbounds"][0]["pool_min_idle"], 4);
        assert_eq!(sb["outbounds"][0]["pool_idle_ttl"], 25);
        assert_eq!(sb["outbounds"][0]["mux_conns"], 4);
        assert_eq!(sb["outbounds"][0]["mux_max_streams"], 32);
        assert_eq!(sb["outbounds"][0]["mux_max_lifetime"], 240);

        let mh = export_mihomo(&hopping).unwrap();
        assert!(mh.contains("multi-port: false"));
        assert!(mh.contains("ports: \"30000-35000\""));
        assert!(mh.contains("hop-interval: 30"));
        assert!(mh.contains("shaping: fast"));
        assert!(mh.contains("pool-min-idle: 4"));
        assert!(mh.contains("pool-idle-ttl: 25"));
        assert!(mh.contains("mux-conns: 4"));
        assert!(mh.contains("mux-max-streams: 32"));
        assert!(mh.contains("mux-max-lifetime: 240"));

        let xr: serde_json::Value = serde_json::from_str(&export_xray(&hopping).unwrap()).unwrap();
        assert_eq!(xr["outbounds"][0]["settings"]["multiPort"], false);
        assert_eq!(xr["outbounds"][0]["settings"]["ports"], "30000-35000");
        assert_eq!(xr["outbounds"][0]["settings"]["hopInterval"], 30);
        assert_eq!(xr["outbounds"][0]["settings"]["shaping"], "fast");
        assert_eq!(xr["outbounds"][0]["settings"]["poolMinIdle"], 4);
        assert_eq!(xr["outbounds"][0]["settings"]["poolIdleTtl"], 25);
        assert_eq!(xr["outbounds"][0]["settings"]["muxConns"], 4);
        assert_eq!(xr["outbounds"][0]["settings"]["muxMaxStreams"], 32);
        assert_eq!(xr["outbounds"][0]["settings"]["muxMaxLifetime"], 240);
    }
}
