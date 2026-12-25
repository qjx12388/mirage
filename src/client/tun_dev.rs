use std::sync::Arc;

#[cfg(target_os = "linux")]
use tracing::warn;
use tun_rs::AsyncDevice;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use tun_rs::DeviceBuilder;

use crate::Result;
use crate::config::TunConfig;

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn create_tun_device(cfg: &TunConfig) -> Result<(Arc<AsyncDevice>, String, bool)> {
    let build = |offload: bool| {
        let mut builder = DeviceBuilder::new()
            .ipv4(cfg.address, cfg.prefix_len, Some(cfg.peer))
            .mtu(cfg.mtu);
        if let Some(name) = cfg.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            builder = builder.name(name);
        }
        #[cfg(target_os = "linux")]
        if offload {
            builder = builder.offload(true);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = offload;
        builder.build_async()
    };

    #[cfg(target_os = "linux")]
    let (dev, offload_active) = if cfg.offload {
        match build(true) {
            Ok(d) => (d, true),
            Err(e) => {
                warn!("Linux TUN offload unavailable ({e}); falling back to standard mode");
                (build(false)?, false)
            }
        }
    } else {
        (build(false)?, false)
    };

    #[cfg(not(target_os = "linux"))]
    let (dev, offload_active) = (build(false)?, false);

    let actual_name = dev.name()?;
    Ok((Arc::new(dev), actual_name, offload_active))
}

#[cfg(any(target_os = "ios", target_os = "android"))]
pub fn create_tun_device(_cfg: &TunConfig) -> Result<(Arc<AsyncDevice>, String, bool)> {
    Err(crate::MirageError::Tun(
        "direct TUN device creation is unsupported on iOS/Android; pass TUN fd via platform VPN API or use libmirage FFI".into(),
    ))
}
