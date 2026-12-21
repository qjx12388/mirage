use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio_util::sync::CancellationToken;

use crate::Result;
use crate::client::protect::connect_protected_tcp;
use crate::config::{CamouflageMode, ShapingConfig};
use crate::crypto::SecretKey;
use crate::protocol::{
    FLAG_TCP_STREAM, MirageReader, MirageWriter, TargetAddr, build_client_init,
    pump_mirage_stream, read_server_init,
};

pub struct MirageTcpClient {
    server_addr: SocketAddr,
    psk: Arc<SecretKey>,
    camouflage: CamouflageMode,
    tls_sni: String,
    shaping: ShapingConfig,
    outbound_iface: Option<String>,
}

impl MirageTcpClient {
    pub fn new(
        server_addr: SocketAddr,
        psk: Arc<SecretKey>,
        camouflage: CamouflageMode,
        tls_sni: String,
        shaping: ShapingConfig,
        outbound_iface: Option<String>,
    ) -> Self {
        Self {
            server_addr,
            psk,
            camouflage,
            tls_sni,
            shaping,
            outbound_iface,
        }
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub async fn open_stream(
        &self,
        flags: u8,
        target: TargetAddr,
    ) -> Result<(MirageReader<OwnedReadHalf>, MirageWriter<OwnedWriteHalf>)> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            connect_protected_tcp(self.server_addr, self.outbound_iface.as_deref()),
        )
        .await
        .map_err(|_| crate::MirageError::Protocol("connect timeout".into()))??;

        let (wire, c_state) =
            build_client_init(&self.psk, flags, &target, self.camouflage, &self.tls_sni)?;
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let (mut r, w) = stream.into_split();
        let keys = tokio::time::timeout(
            Duration::from_secs(10),
            read_server_init(&mut r, c_state, &self.psk, self.camouflage),
        )
        .await
        .map_err(|_| crate::MirageError::Protocol("ServerInit timeout".into()))??;

        let reader = MirageReader::new(r, keys.s2c_data, keys.s2c_len, self.camouflage);
        let writer = MirageWriter::new(
            w,
            keys.c2s_data,
            keys.c2s_len,
            self.camouflage,
            &self.shaping,
        )?;
        Ok((reader, writer))
    }

    pub async fn proxy_bidirectional<S>(&self, local: S, target: TargetAddr) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.proxy_bidirectional_with_shutdown(local, target, None)
            .await
    }

    pub async fn proxy_bidirectional_with_shutdown<S>(
        &self,
        local: S,
        target: TargetAddr,
        shutdown: Option<CancellationToken>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (m_reader, m_writer) = self.open_stream(FLAG_TCP_STREAM, target).await?;
        pump_mirage_stream(local, m_reader, m_writer, shutdown).await
    }
}
