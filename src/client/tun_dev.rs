use std::sync::Arc;

use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::Result;
use crate::config::TunConfig;

pub fn create_tun_device(cfg: &TunConfig) -> Result<(Arc<AsyncDevice>, String)> {
    let mut builder = DeviceBuilder::new()
        .ipv4(cfg.address, cfg.prefix_len, Some(cfg.peer))
        .mtu(cfg.mtu);

    if let Some(name) = cfg.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        builder = builder.name(name);
    }

    let dev = builder.build_async()?;
    let actual_name = dev.name()?;
    Ok((Arc::new(dev), actual_name))
}
