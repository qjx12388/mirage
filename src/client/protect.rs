use std::net::{Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::{MirageError, Result};

pub fn apply_tcp_keepalive(socket: &Socket) -> std::io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

pub fn apply_tcp_keepalive_stream(stream: &TcpStream) -> std::io::Result<()> {
    let sock_ref = socket2::SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(3);
    sock_ref.set_tcp_keepalive(&keepalive)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: String,
    pub gateway: Ipv4Addr,
}

/// Parses `route -n get default` output on macOS, skipping virtual `utun`/`lo` interfaces.
pub fn parse_macos_route_get(stdout: &str) -> Option<DefaultRoute> {
    let mut iface = None;
    let mut gw = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            iface = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("gateway:") {
            gw = rest.trim().parse::<Ipv4Addr>().ok();
        }
    }
    match (iface, gw) {
        (Some(interface), Some(gateway))
            if !interface.starts_with("utun") && !interface.starts_with("lo") =>
        {
            Some(DefaultRoute { interface, gateway })
        }
        _ => None,
    }
}

/// Parses `netstat -rn -f inet` output on macOS to find the underlying physical
/// default gateway even when a VPN/TUN interface currently owns the primary default route.
pub fn parse_macos_netstat_rn(stdout: &str) -> Option<DefaultRoute> {
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            let iface = cols[3];
            if iface.starts_with("utun") || iface.starts_with("lo") || iface.starts_with("bridge") {
                continue;
            }
            if let Ok(gateway) = cols[1].parse::<Ipv4Addr>() {
                return Some(DefaultRoute {
                    interface: iface.to_string(),
                    gateway,
                });
            }
        }
    }
    None
}

/// Parses `ip route show default` output on Linux line-by-line, skipping
/// virtual `tun`/`utun`/`lo` interfaces and requiring `via` and `dev` on one line.
pub fn parse_linux_ip_route_default(stdout: &str) -> Option<DefaultRoute> {
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut iface = None;
        let mut gw = None;
        let mut i = 0;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "via" if gw.is_none() => gw = tokens[i + 1].parse::<Ipv4Addr>().ok(),
                "dev" if iface.is_none() => iface = Some(tokens[i + 1]),
                _ => {}
            }
            i += 1;
        }
        if let (Some(interface), Some(gateway)) = (iface, gw)
            && !interface.starts_with("tun")
            && !interface.starts_with("utun")
            && !interface.starts_with("lo")
        {
            return Some(DefaultRoute {
                interface: interface.to_string(),
                gateway,
            });
        }
    }
    None
}

/// Auto-detects the host's primary physical outbound interface and IPv4 gateway.
pub fn detect_default_route() -> Result<DefaultRoute> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("route").args(["-n", "get", "default"]).output()
            && output.status.success()
            && let Some(r) = parse_macos_route_get(&String::from_utf8_lossy(&output.stdout))
        {
            return Ok(r);
        }
        let output = Command::new("netstat")
            .args(["-rn", "-f", "inet"])
            .output()
            .map_err(|e| MirageError::Routing(format!("failed to run netstat: {e}")))?;
        if !output.status.success() {
            return Err(MirageError::Routing(
                "netstat -rn -f inet exited with error".into(),
            ));
        }
        parse_macos_netstat_rn(&String::from_utf8_lossy(&output.stdout)).ok_or_else(|| {
            MirageError::Routing(
                "could not find physical IPv4 default interface/gateway".into(),
            )
        })
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .map_err(|e| MirageError::Routing(format!("failed to run ip route: {e}")))?;
        if !output.status.success() {
            return Err(MirageError::Routing(
                "ip route show default exited with error".into(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_linux_ip_route_default(&stdout).ok_or_else(|| {
            MirageError::Routing(
                "could not parse default interface/gateway from ip route output".into(),
            )
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(MirageError::Routing(
            "default route auto-detection unsupported on this OS".into(),
        ))
    }
}

fn bind_socket_to_interface(socket: &Socket, iface: &str, is_v6: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let c_name = CString::new(iface)
            .map_err(|_| MirageError::Routing(format!("invalid interface name: {iface}")))?;
        // SAFETY: `c_name` is a valid NUL-terminated string.
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if idx == 0 {
            return Err(MirageError::Routing(format!(
                "interface '{iface}' not found"
            )));
        }
        let (level, opt) = if is_v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        };
        // SAFETY: `idx` is a valid `c_uint` matching the expected optlen for IP_BOUND_IF/IPV6_BOUND_IF.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                opt,
                (&idx as *const libc::c_uint).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(MirageError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = is_v6;
        socket.bind_device(Some(iface.as_bytes()))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (socket, iface, is_v6);
        Ok(())
    }
}

pub async fn connect_protected_tcp(
    addr: SocketAddr,
    outbound_iface: Option<&str>,
) -> Result<TcpStream> {
    let is_v6 = addr.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    // Do not bind loopback connections to a physical NIC (fails with ENETUNREACH on macOS).
    if !addr.ip().is_loopback()
        && let Some(iface) = outbound_iface
        && !iface.is_empty()
    {
        bind_socket_to_interface(&socket, iface, is_v6)?;
    }
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    let _ = apply_tcp_keepalive(&socket);
    socket.set_nonblocking(true)?;

    let std_stream: std::net::TcpStream = socket.into();
    let tokio_sock = TcpSocket::from_std_stream(std_stream);
    let stream = tokio_sock.connect(addr).await?;
    Ok(stream)
}

pub fn bind_protected_udp(
    target_addr: SocketAddr,
    outbound_iface: Option<&str>,
) -> Result<UdpSocket> {
    let is_v6 = target_addr.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if !target_addr.ip().is_loopback()
        && let Some(iface) = outbound_iface
        && !iface.is_empty()
    {
        bind_socket_to_interface(&socket, iface, is_v6)?;
    }
    let bind_addr: SocketAddr = if is_v6 {
        "[::]:0".parse().expect("valid v6")
    } else {
        "0.0.0.0:0".parse().expect("valid v4")
    };
    socket.bind(&bind_addr.into())?;
    set_udp_dont_fragment(&socket, is_v6);
    // Connect to the peer so macOS/Linux avoid per-packet route lookups and enforce stable path state.
    socket.connect(&target_addr.into())?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn set_udp_dont_fragment(socket: &Socket, is_v6: bool) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        #[cfg(target_os = "macos")]
        if !is_v6 {
            let val: libc::c_int = 1;
            // SAFETY: `val` is a valid c_int matching IP_DONTFRAG.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_DONTFRAG,
                    (&val as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        #[cfg(target_os = "linux")]
        unsafe {
            if is_v6 {
                let val: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_DONTFRAG,
                    (&val as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let val: libc::c_int = libc::IP_PMTUDISC_DO;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    (&val as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (socket, is_v6);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_route_parsers_skip_utun_and_find_physical_en0() {
        let utun_route = "\
   route to: default
destination: default
       mask: default
  interface: utun4
      flags: <UP,DONE,CLONING,STATIC,GLOBAL>
";
        assert_eq!(parse_macos_route_get(utun_route), None);

        let phys_route = "\
   route to: default
    gateway: 192.168.10.1
  interface: en0
";
        assert_eq!(
            parse_macos_route_get(phys_route),
            Some(DefaultRoute {
                interface: "en0".into(),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
            })
        );

        let netstat_sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#23            UCSg                utun4
default            192.168.10.1       UGScIg                en0
default            link#26            UCSIg           bridge100      !
127.0.0.1          127.0.0.1          UH                    lo0
";
        assert_eq!(
            parse_macos_netstat_rn(netstat_sample),
            Some(DefaultRoute {
                interface: "en0".into(),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
            })
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_detect_default_route_avoids_utun() {
        if let Ok(route) = detect_default_route() {
            assert!(!route.interface.starts_with("utun"));
            assert!(!route.interface.starts_with("lo"));
        }
    }

    #[test]
    fn linux_ip_route_parser_skips_virtual_and_keeps_line_scope() {
        let sample = "\
default dev tun0 scope link metric 50
default via 192.168.1.1 dev eth0 proto dhcp metric 100
";
        assert_eq!(
            parse_linux_ip_route_default(sample),
            Some(DefaultRoute {
                interface: "eth0".into(),
                gateway: Ipv4Addr::new(192, 168, 1, 1),
            })
        );
        // Must not pair `dev` from line 1 with `via` from line 2.
        let split_fields = "\
default dev wg0
default via 10.0.0.1
";
        assert_eq!(parse_linux_ip_route_default(split_fields), None);
    }
}
