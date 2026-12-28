use serde_json::json;

use crate::Result;
use crate::config::{ClientConfig, TailscaleConfig, TransportMode, UdpMode};
use crate::uri::MirageUri;

const REDACTED_TAILSCALE_AUTH_KEY: &str = "<REDACTED_TAILSCALE_AUTH_KEY>";

pub fn export_uri(cfg: &ClientConfig) -> Result<String> {
    Ok(MirageUri::from_client_config(cfg, Some("Mirage-v2".into()))?.to_uri_string())
}

pub fn export_sing_box(cfg: &ClientConfig) -> Result<String> {
    export_sing_box_with_options(cfg, false)
}

pub fn export_sing_box_with_options(cfg: &ClientConfig, include_secrets: bool) -> Result<String> {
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
    if !cfg.tailscale.enabled {
        let doc = json!({ "outbounds": [ob] });
        return Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"));
    }

    let ts = &cfg.tailscale;
    let mut ep = serde_json::Map::new();
    ep.insert("type".into(), json!("tailscale"));
    ep.insert("tag".into(), json!("ts-ep"));
    if let Some(auth_key) = effective_auth_key(ts, include_secrets) {
        ep.insert("auth_key".into(), json!(auth_key));
    }
    if let Some(url) = &ts.control_url {
        ep.insert("control_url".into(), json!(url));
    }
    if let Some(dir) = &ts.state_dir {
        ep.insert("state_directory".into(), json!(dir));
    }
    ep.insert("hostname".into(), json!(ts.hostname));
    if ts.ephemeral {
        ep.insert("ephemeral".into(), json!(true));
    }
    if ts.accept_routes {
        ep.insert("accept_routes".into(), json!(true));
    }
    if !ts.advertise_routes.is_empty() {
        ep.insert("advertise_routes".into(), json!(ts.advertise_routes));
    }
    if let Some(en) = &ts.exit_node {
        ep.insert("exit_node".into(), json!(en));
        ep.insert(
            "exit_node_allow_lan_access".into(),
            json!(ts.exit_node_allow_lan_access),
        );
    }
    if ts.advertise_exit_node {
        ep.insert("advertise_exit_node".into(), json!(true));
    }
    if !ts.advertise_tags.is_empty() {
        ep.insert("advertise_tags".into(), json!(ts.advertise_tags));
    }

    let suffixes = tailscale_dns_suffixes(ts);
    let doc = json!({
        "endpoints": [ep],
        "outbounds": [ob],
        "dns": {
            "servers": [
                { "type": "tailscale", "tag": "ts-dns", "endpoint": "ts-ep" }
            ],
            "rules": [
                { "domain_suffix": suffixes, "server": "ts-dns" }
            ]
        },
        "route": {
            "rules": [
                {
                    "ip_cidr": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
                    "outbound": "ts-ep"
                },
                {
                    "domain_suffix": suffixes,
                    "outbound": "ts-ep"
                }
            ],
            "final": "mirage-out"
        }
    });
    Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"))
}

pub fn export_mihomo(cfg: &ClientConfig) -> Result<String> {
    export_mihomo_with_options(cfg, false)
}

pub fn export_mihomo_with_options(cfg: &ClientConfig, include_secrets: bool) -> Result<String> {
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
    let mut out = format!(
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
    );
    if !cfg.tailscale.enabled {
        return Ok(out);
    }

    let ts = &cfg.tailscale;
    out.push_str("  - name: tailscale-node\n");
    out.push_str("    type: tailscale\n");
    if let Some(auth_key) = effective_auth_key(ts, include_secrets) {
        out.push_str(&format!("    auth-key: {}\n", yaml_q(&auth_key)));
    }
    if let Some(url) = &ts.control_url {
        out.push_str(&format!("    control-url: {}\n", yaml_q(url)));
    }
    if let Some(dir) = &ts.state_dir {
        out.push_str(&format!("    state-dir: {}\n", yaml_q(dir)));
    }
    out.push_str(&format!("    hostname: {}\n", yaml_q(&ts.hostname)));
    if ts.ephemeral {
        out.push_str("    ephemeral: true\n");
    }
    if ts.accept_routes {
        out.push_str("    accept-routes: true\n");
    }
    if !ts.advertise_routes.is_empty() {
        out.push_str("    advertise-routes:\n");
        for r in &ts.advertise_routes {
            out.push_str(&format!("      - {}\n", yaml_q(r)));
        }
    }
    if let Some(en) = &ts.exit_node {
        out.push_str(&format!("    exit-node: {}\n", yaml_q(en)));
        out.push_str(&format!(
            "    exit-node-allow-lan-access: {}\n",
            ts.exit_node_allow_lan_access
        ));
    }
    if ts.advertise_exit_node {
        out.push_str("    advertise-exit-node: true\n");
    }
    if !ts.inbound_forwards.is_empty() {
        out.push_str("    inbound-forwards:\n");
        for fw in &ts.inbound_forwards {
            out.push_str(&format!("      - network: {}\n", yaml_q(&fw.network)));
            out.push_str(&format!("        listen: {}\n", yaml_q(&fw.listen)));
            out.push_str(&format!("        target: {}\n", yaml_q(&fw.target)));
        }
    }
    out.push_str("    udp: true\n");

    out.push_str("proxy-providers:\n");
    out.push_str("  tailscale-peers:\n");
    out.push_str("    type: tailscale\n");
    out.push_str("    proxy: tailscale-node\n");
    out.push_str("    interval: 30\n");
    out.push_str("proxy-groups:\n");
    out.push_str("  - name: Tailscale Peers\n");
    out.push_str("    type: select\n");
    out.push_str("    use:\n");
    out.push_str("      - tailscale-peers\n");
    out.push_str("    proxies:\n");
    out.push_str("      - tailscale-node\n");

    let suffixes = tailscale_dns_suffixes(ts);
    if ts.magic_dns {
        out.push_str("dns:\n  nameserver-policy:\n");
        for s in &suffixes {
            out.push_str(&format!("    \"+.{s}\": \"100.100.100.100\"\n"));
        }
    }
    out.push_str("rules:\n");
    out.push_str("  - IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve\n");
    out.push_str("  - IP-CIDR6,fd7a:115c:a1e0::/48,tailscale-node,no-resolve\n");
    for s in &suffixes {
        out.push_str(&format!("  - DOMAIN-SUFFIX,{s},tailscale-node\n"));
    }
    out.push_str("  - MATCH,mirage-node\n");
    Ok(out)
}

pub fn export_xray(cfg: &ClientConfig) -> Result<String> {
    export_xray_with_options(cfg, false)
}

pub fn export_xray_with_options(cfg: &ClientConfig, include_secrets: bool) -> Result<String> {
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
    if !cfg.tailscale.enabled {
        let doc = json!({
            "outbounds": [
                {
                    "tag": "mirage-out",
                    "protocol": "mirage",
                    "settings": settings
                }
            ]
        });
        return Ok(serde_json::to_string_pretty(&doc).expect("valid JSON"));
    }

    let ts = &cfg.tailscale;
    let mut ts_settings = serde_json::Map::new();
    ts_settings.insert("hostname".into(), json!(ts.hostname));
    if let Some(auth_key) = effective_auth_key(ts, include_secrets) {
        ts_settings.insert("authKey".into(), json!(auth_key));
    }
    if let Some(url) = &ts.control_url {
        ts_settings.insert("controlUrl".into(), json!(url));
    }
    if let Some(dir) = &ts.state_dir {
        ts_settings.insert("stateDir".into(), json!(dir));
    }
    if ts.ephemeral {
        ts_settings.insert("ephemeral".into(), json!(true));
    }
    if ts.accept_routes {
        ts_settings.insert("acceptRoutes".into(), json!(true));
    }
    if !ts.advertise_routes.is_empty() {
        ts_settings.insert("advertiseRoutes".into(), json!(ts.advertise_routes));
    }
    if let Some(en) = &ts.exit_node {
        ts_settings.insert("exitNode".into(), json!(en));
        ts_settings.insert(
            "exitNodeAllowLanAccess".into(),
            json!(ts.exit_node_allow_lan_access),
        );
    }
    if ts.advertise_exit_node {
        ts_settings.insert("advertiseExitNode".into(), json!(true));
    }
    ts_settings.insert("magicDns".into(), json!(ts.magic_dns));

    let suffixes = tailscale_dns_suffixes(ts);
    let domains: Vec<String> = suffixes.iter().map(|s| format!("domain:{s}")).collect();
    let mut doc = serde_json::Map::new();
    if !ts.inbound_forwards.is_empty() || !ts.inbound_allow_ports.is_empty() {
        let mut in_settings = serde_json::Map::new();
        in_settings.insert("hostname".into(), json!(ts.hostname));
        if let Some(auth_key) = effective_auth_key(ts, include_secrets) {
            in_settings.insert("authKey".into(), json!(auth_key));
        }
        if let Some(url) = &ts.control_url {
            in_settings.insert("controlUrl".into(), json!(url));
        }
        if let Some(dir) = &ts.state_dir {
            in_settings.insert("stateDir".into(), json!(dir));
        }
        if ts.ephemeral {
            in_settings.insert("ephemeral".into(), json!(true));
        }
        if ts.accept_routes {
            in_settings.insert("acceptRoutes".into(), json!(true));
        }
        if !ts.advertise_routes.is_empty() {
            in_settings.insert("advertiseRoutes".into(), json!(ts.advertise_routes));
        }
        if ts.advertise_exit_node {
            in_settings.insert("advertiseExitNode".into(), json!(true));
        }
        if !ts.advertise_tags.is_empty() {
            in_settings.insert("advertiseTags".into(), json!(ts.advertise_tags));
        }
        if !ts.inbound_forwards.is_empty() {
            in_settings.insert("inboundForwards".into(), json!(ts.inbound_forwards));
        }
        if !ts.inbound_allow_ports.is_empty() {
            in_settings.insert("inboundAllowPorts".into(), json!(ts.inbound_allow_ports));
        }
        doc.insert(
            "inbounds".into(),
            json!([
                {
                    "tag": "tailscale-in",
                    "protocol": "tailscale",
                    "settings": in_settings
                }
            ]),
        );
    }
    doc.insert(
        "outbounds".into(),
        json!([
            {
                "tag": "mirage-out",
                "protocol": "mirage",
                "settings": settings
            },
            {
                "tag": "tailscale-out",
                "protocol": "tailscale",
                "settings": ts_settings
            }
        ]),
    );
    doc.insert(
        "routing".into(),
        json!({
            "rules": [
                {
                    "type": "field",
                    "ip": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
                    "outboundTag": "tailscale-out"
                },
                {
                    "type": "field",
                    "domain": domains,
                    "outboundTag": "tailscale-out"
                }
            ]
        }),
    );
    Ok(serde_json::to_string_pretty(&serde_json::Value::Object(doc)).expect("valid JSON"))
}

fn effective_auth_key(ts: &TailscaleConfig, include_secrets: bool) -> Option<String> {
    ts.auth_key.as_deref().filter(|s| !s.is_empty()).map(|s| {
        if include_secrets {
            s.to_string()
        } else {
            REDACTED_TAILSCALE_AUTH_KEY.to_string()
        }
    })
}

fn tailscale_dns_suffixes(ts: &TailscaleConfig) -> Vec<String> {
    let mut out = vec!["ts.net".to_string()];
    for raw in &ts.dns_domains {
        let d = raw
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

fn yaml_q(s: &str) -> String {
    serde_json::to_string(s).expect("valid JSON string scalar")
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
            tailscale: crate::config::TailscaleConfig::default(),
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

    #[test]
    fn export_coexisting_tailscale_redacts_auth_key_by_default() {
        let secret = "tskey-auth-very-secret-token";
        let cfg = ClientConfig {
            server_tcp: "203.0.113.42:30443".into(),
            server_udp: None,
            multi_port: None,
            ports: None,
            hop_interval_secs: None,
            psk: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into(),
            camouflage: CamouflageMode::Tls,
            tls_sni: "cdn.example.org".into(),
            udp_mode: UdpMode::Auto,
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
            tailscale: TailscaleConfig {
                enabled: true,
                hostname: "laptop".into(),
                auth_key: Some(secret.into()),
                control_url: Some("https://headscale.example.org".into()),
                accept_routes: true,
                advertise_routes: vec!["192.168.10.0/24".into()],
                exit_node: Some("exit-us".into()),
                dns_domains: vec!["corp.example.org".into()],
                inbound_forwards: vec![crate::config::TailscaleInboundForward {
                    network: "tcp".into(),
                    listen: ":2222".into(),
                    target: "127.0.0.1:22".into(),
                }],
                ..Default::default()
            },
        };

        let sb_redacted = export_sing_box(&cfg).unwrap();
        assert!(!sb_redacted.contains(secret));
        assert!(sb_redacted.contains(REDACTED_TAILSCALE_AUTH_KEY));
        let sb_val: serde_json::Value = serde_json::from_str(&sb_redacted).unwrap();
        assert_eq!(sb_val["endpoints"][0]["type"], "tailscale");
        assert_eq!(sb_val["dns"]["servers"][0]["type"], "tailscale");
        assert_eq!(sb_val["dns"]["servers"][0]["endpoint"], "ts-ep");
        assert_eq!(sb_val["route"]["final"], "mirage-out");
        assert!(export_sing_box_with_options(&cfg, true).unwrap().contains(secret));

        let mh_redacted = export_mihomo(&cfg).unwrap();
        assert!(!mh_redacted.contains(secret));
        assert!(mh_redacted.contains(REDACTED_TAILSCALE_AUTH_KEY));
        assert!(mh_redacted.contains("type: tailscale"));
        assert!(mh_redacted.contains("proxy-providers:"));
        assert!(mh_redacted.contains("name: Tailscale Peers"));
        assert!(mh_redacted.contains("IP-CIDR,100.64.0.0/10,tailscale-node,no-resolve"));
        assert!(mh_redacted.contains("+.corp.example.org"));
        assert!(export_mihomo_with_options(&cfg, true).unwrap().contains(secret));

        let xr_redacted = export_xray(&cfg).unwrap();
        assert!(!xr_redacted.contains(secret));
        assert!(xr_redacted.contains(REDACTED_TAILSCALE_AUTH_KEY));
        let xr_val: serde_json::Value = serde_json::from_str(&xr_redacted).unwrap();
        assert_eq!(xr_val["outbounds"][1]["protocol"], "tailscale");
        assert_eq!(xr_val["inbounds"][0]["protocol"], "tailscale");
        assert_eq!(xr_val["inbounds"][0]["settings"]["controlUrl"], "https://headscale.example.org");
        assert_eq!(xr_val["inbounds"][0]["settings"]["authKey"], REDACTED_TAILSCALE_AUTH_KEY);
        assert_eq!(xr_val["inbounds"][0]["settings"]["acceptRoutes"], true);
        assert_eq!(xr_val["inbounds"][0]["settings"]["advertiseRoutes"][0], "192.168.10.0/24");
        let xr_full: serde_json::Value = serde_json::from_str(&export_xray_with_options(&cfg, true).unwrap()).unwrap();
        assert_eq!(xr_full["inbounds"][0]["settings"]["authKey"], secret);
        assert_eq!(xr_full["outbounds"][1]["settings"]["authKey"], secret);
    }
}
