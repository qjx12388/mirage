use std::net::Ipv4Addr;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
use tracing::warn;
use tracing::info;

use crate::Result;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::MirageError;

/// RAII route manager. Installs `<server_ip>/32 -> orig_gw` BEFORE adding
/// split-default routes (`0.0.0.0/1` and `128.0.0.0/1`) via the TUN interface.
/// Removes the exact installed routes on `cleanup()` and in `Drop`.
pub struct RouteGuard {
    installed_server_ips: Vec<Ipv4Addr>,
    orig_gateway: Ipv4Addr,
    tun_name: String,
    installed_split_routes: bool,
}

impl RouteGuard {
    pub fn install(
        server_ips: Vec<Ipv4Addr>,
        orig_gateway: Ipv4Addr,
        tun_name: &str,
    ) -> Result<Self> {
        let mut guard = Self {
            installed_server_ips: Vec::new(),
            orig_gateway,
            tun_name: tun_name.to_string(),
            installed_split_routes: false,
        };

        // 1. Pin every non-loopback server endpoint to the original physical gateway first.
        for ip in server_ips {
            if ip.is_loopback() || guard.installed_server_ips.contains(&ip) {
                continue;
            }
            if let Err(e) = run_server_route_cmd("add", ip, orig_gateway) {
                guard.cleanup();
                return Err(e);
            }
            guard.installed_server_ips.push(ip);
        }

        // 2. Split-default routes override default route cleanly without deleting it.
        if let Err(e) = run_split_route_cmd("add", "0.0.0.0/1", tun_name) {
            guard.cleanup();
            return Err(e);
        }
        if let Err(e) = run_split_route_cmd("add", "128.0.0.0/1", tun_name) {
            let _ = run_split_route_cmd("delete", "0.0.0.0/1", tun_name);
            guard.cleanup();
            return Err(e);
        }
        guard.installed_split_routes = true;

        info!(
            "installed split-default routes via {tun_name} (bypass {:?} via {orig_gateway})",
            guard.installed_server_ips
        );
        Ok(guard)
    }

    pub fn cleanup(&mut self) {
        if self.installed_split_routes {
            let _ = run_split_route_cmd("delete", "0.0.0.0/1", &self.tun_name);
            let _ = run_split_route_cmd("delete", "128.0.0.0/1", &self.tun_name);
            self.installed_split_routes = false;
        }
        for ip in self.installed_server_ips.drain(..) {
            let _ = run_server_route_cmd("delete", ip, self.orig_gateway);
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn run_server_route_cmd(op: &str, server_ip: Ipv4Addr, gw: Ipv4Addr) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("route")
            .args([
                "-n",
                op,
                "-host",
                &server_ip.to_string(),
                &gw.to_string(),
            ])
            .status()
            .map_err(|e| MirageError::Routing(format!("route command failed: {e}")))?;
        if !status.success() && op == "add" {
            return Err(MirageError::Routing(format!(
                "failed to {op} host route {server_ip} -> {gw}"
            )));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let ip_op = if op == "delete" { "del" } else { op };
        let status = Command::new("ip")
            .args([
                "route",
                ip_op,
                &format!("{server_ip}/32"),
                "via",
                &gw.to_string(),
            ])
            .status()
            .map_err(|e| MirageError::Routing(format!("ip route command failed: {e}")))?;
        if !status.success() && op == "add" {
            return Err(MirageError::Routing(format!(
                "failed to {op} host route {server_ip}/32 via {gw}"
            )));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        warn!("auto-route unsupported on this OS ({op} {server_ip} -> {gw})");
        Ok(())
    }
}

fn run_split_route_cmd(op: &str, net: &str, tun_name: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("route")
            .args(["-n", op, "-net", net, "-interface", tun_name])
            .status()
            .map_err(|e| MirageError::Routing(format!("route command failed: {e}")))?;
        if !status.success() && op == "add" {
            return Err(MirageError::Routing(format!(
                "failed to {op} route {net} via {tun_name}"
            )));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let ip_op = if op == "delete" { "del" } else { op };
        let status = Command::new("ip")
            .args(["route", ip_op, net, "dev", tun_name])
            .status()
            .map_err(|e| MirageError::Routing(format!("ip route command failed: {e}")))?;
        if !status.success() && op == "add" {
            return Err(MirageError::Routing(format!(
                "failed to {op} route {net} dev {tun_name}"
            )));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        warn!("auto-route unsupported on this OS ({op} {net} -> {tun_name})");
        Ok(())
    }
}
