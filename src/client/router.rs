//! Flow routing decision between Mirage anti-DPI proxy and Tailscale/Headscale tailnet.

use std::net::{IpAddr, SocketAddr};

use crate::client::dns::extract_dns_qname;
use crate::config::QUAD100_IPV4;
use crate::tailscale::TailscaleBridge;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDestination {
    Mirage,
    Tailscale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsDestination {
    Mirage,
    TailscaleMagicDns,
}

/// Decides whether a TCP/UDP flow to `remote` should traverse Mirage or Tailscale.
pub fn route_flow(ts: Option<&TailscaleBridge>, remote: SocketAddr) -> FlowDestination {
    match ts {
        Some(bridge) if bridge.should_route_ip(remote.ip()) => FlowDestination::Tailscale,
        _ => FlowDestination::Mirage,
    }
}

/// Decides whether a port-53 DNS query should be answered by Tailscale MagicDNS (`100.100.100.100`).
pub fn route_dns(
    ts: Option<&TailscaleBridge>,
    remote: SocketAddr,
    wire_query: &[u8],
) -> DnsDestination {
    let Some(bridge) = ts else {
        return DnsDestination::Mirage;
    };
    if !bridge.magic_dns_enabled() || remote.port() != 53 {
        return DnsDestination::Mirage;
    }
    if remote.ip() == IpAddr::V4(QUAD100_IPV4) {
        return DnsDestination::TailscaleMagicDns;
    }
    if let Some(qname) = extract_dns_qname(wire_query)
        && bridge.should_route_dns_name(&qname)
    {
        return DnsDestination::TailscaleMagicDns;
    }
    DnsDestination::Mirage
}
