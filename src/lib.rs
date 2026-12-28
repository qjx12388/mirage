pub mod client;
pub mod config;
pub mod crypto;
pub mod export;
pub mod ffi;
pub mod obfs;
pub mod protocol;
pub mod replay;
pub mod rudp;
pub mod server;
pub mod tailscale;
pub mod uri;

use std::net::IpAddr;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, MirageError>;

#[derive(Debug, Error)]
pub enum MirageError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("authentication failed")]
    AuthFailed,
    #[error("replayed packet or handshake")]
    Replay,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("target address denied by policy: {0}")]
    TargetDenied(IpAddr),
    #[error("TUN error: {0}")]
    Tun(String),
    #[error("routing error: {0}")]
    Routing(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
