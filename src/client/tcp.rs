use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::Result;
use crate::client::protect::connect_protected_tcp;
use crate::config::{
    CamouflageMode, CipherPreference, PoolConfig, PortRange, ShapingConfig, pick_port,
};
use crate::crypto::{SecretKey, random_range_u64};
use crate::protocol::{
    FLAG_POOLED_TCP, FLAG_TCP_STREAM, MirageReader, MirageWriter, TargetAddr, build_client_init,
    pump_mirage_stream, read_server_init,
};

type MirageStreamPair = (MirageReader<OwnedReadHalf>, MirageWriter<OwnedWriteHalf>);

struct IdleSession {
    pair: MirageStreamPair,
    created_at: Instant,
}

struct TcpPoolInner {
    idle: Vec<IdleSession>,
    backoff_ms: u64,
    next_attempt: Instant,
}

struct TcpPool {
    cfg: PoolConfig,
    inner: Mutex<TcpPoolInner>,
    refilling: AtomicBool,
    shutdown: CancellationToken,
}

pub struct MirageTcpClient {
    server_addr: SocketAddr,
    port_ranges: Vec<PortRange>,
    psk: Arc<SecretKey>,
    camouflage: CamouflageMode,
    tls_sni: String,
    cipher: CipherPreference,
    shaping: ShapingConfig,
    outbound_iface: Option<String>,
    pool: Option<Arc<TcpPool>>,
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
            port_ranges: Vec::new(),
            psk,
            camouflage,
            tls_sni,
            cipher: CipherPreference::Auto,
            shaping,
            outbound_iface,
            pool: None,
        }
    }

    pub fn with_cipher(mut self, cipher: CipherPreference) -> Self {
        self.cipher = cipher;
        self
    }

    pub fn with_port_ranges(mut self, ranges: Vec<PortRange>) -> Self {
        self.port_ranges = ranges;
        self
    }

    fn next_server_addr(&self) -> SocketAddr {
        let port = pick_port(&self.port_ranges, self.server_addr.port())
            .unwrap_or_else(|_| self.server_addr.port());
        SocketAddr::new(self.server_addr.ip(), port)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_pool(
        server_addr: SocketAddr,
        psk: Arc<SecretKey>,
        camouflage: CamouflageMode,
        tls_sni: String,
        shaping: ShapingConfig,
        outbound_iface: Option<String>,
        pool_cfg: PoolConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::with_pool_and_cipher(
            server_addr,
            psk,
            camouflage,
            tls_sni,
            CipherPreference::Auto,
            shaping,
            outbound_iface,
            pool_cfg,
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_pool_and_cipher(
        server_addr: SocketAddr,
        psk: Arc<SecretKey>,
        camouflage: CamouflageMode,
        tls_sni: String,
        cipher: CipherPreference,
        shaping: ShapingConfig,
        outbound_iface: Option<String>,
        pool_cfg: PoolConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::with_pool_cipher_and_ports(
            server_addr,
            Vec::new(),
            psk,
            camouflage,
            tls_sni,
            cipher,
            shaping,
            outbound_iface,
            pool_cfg,
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_pool_cipher_and_ports(
        server_addr: SocketAddr,
        port_ranges: Vec<PortRange>,
        psk: Arc<SecretKey>,
        camouflage: CamouflageMode,
        tls_sni: String,
        cipher: CipherPreference,
        shaping: ShapingConfig,
        outbound_iface: Option<String>,
        pool_cfg: PoolConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let pool = if pool_cfg.min_idle > 0 {
            Some(Arc::new(TcpPool {
                cfg: pool_cfg,
                inner: Mutex::new(TcpPoolInner {
                    idle: Vec::new(),
                    backoff_ms: 0,
                    next_attempt: Instant::now(),
                }),
                refilling: AtomicBool::new(false),
                shutdown,
            }))
        } else {
            None
        };
        Arc::new(Self {
            server_addr,
            port_ranges,
            psk,
            camouflage,
            tls_sni,
            cipher,
            shaping,
            outbound_iface,
            pool,
        })
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub async fn pool_idle_len(&self) -> usize {
        match &self.pool {
            Some(p) => p.inner.lock().await.idle.len(),
            None => 0,
        }
    }

    async fn open_direct_stream(&self, flags: u8, target: TargetAddr) -> Result<MirageStreamPair> {
        let dest = self.next_server_addr();
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            connect_protected_tcp(dest, self.outbound_iface.as_deref()),
        )
        .await
        .map_err(|_| crate::MirageError::Protocol("connect timeout".into()))??;

        let (wire, c_state) = build_client_init(
            &self.psk,
            flags,
            &target,
            self.camouflage,
            &self.tls_sni,
            self.cipher,
        )?;
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let (mut r, w) = stream.into_split();
        let keys = tokio::time::timeout(
            Duration::from_secs(10),
            read_server_init(&mut r, c_state, &self.psk, self.camouflage),
        )
        .await
        .map_err(|_| crate::MirageError::Protocol("ServerInit timeout".into()))??;

        let reader = MirageReader::new(r, keys.cipher, keys.s2c_data, keys.s2c_len, self.camouflage);
        let writer = MirageWriter::new(
            w,
            keys.cipher,
            keys.c2s_data,
            keys.c2s_len,
            self.camouflage,
            &self.shaping,
        )?;
        Ok((reader, writer))
    }

    fn schedule_refill(&self) {
        let Some(pool) = &self.pool else { return };
        if pool.shutdown.is_cancelled() {
            return;
        }
        if pool
            .refilling
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let pool = Arc::clone(pool);
        let server_addr = self.server_addr;
        let port_ranges = self.port_ranges.clone();
        let psk = Arc::clone(&self.psk);
        let camouflage = self.camouflage;
        let tls_sni = self.tls_sni.clone();
        let cipher = self.cipher;
        let shaping = self.shaping.clone();
        let outbound_iface = self.outbound_iface.clone();
        tokio::spawn(async move {
            let jitter_ms = random_range_u64(100, 600).unwrap_or(250);
            let wait_until = {
                let st = pool.inner.lock().await;
                let now = Instant::now();
                st.next_attempt.max(now + Duration::from_millis(jitter_ms))
            };
            let sleep_dur = wait_until.saturating_duration_since(Instant::now());
            if !sleep_dur.is_zero() {
                tokio::select! {
                    _ = pool.shutdown.cancelled() => {
                        pool.refilling.store(false, Ordering::Release);
                        return;
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }

            let ttl = Duration::from_secs(pool.cfg.idle_ttl_secs);
            let mut needed = {
                let mut st = pool.inner.lock().await;
                let now = Instant::now();
                st.idle.retain(|e| now.duration_since(e.created_at) < ttl);
                pool.cfg.min_idle.saturating_sub(st.idle.len())
            };

            let helper = MirageTcpClient::new(
                server_addr,
                psk,
                camouflage,
                tls_sni,
                shaping,
                outbound_iface,
            )
            .with_cipher(cipher)
            .with_port_ranges(port_ranges);
            while needed > 0 && !pool.shutdown.is_cancelled() {
                match helper
                    .open_direct_stream(FLAG_POOLED_TCP, TargetAddr::None)
                    .await
                {
                    Ok(pair) => {
                        let mut st = pool.inner.lock().await;
                        st.backoff_ms = 0;
                        st.next_attempt = Instant::now();
                        if st.idle.len() < pool.cfg.min_idle {
                            st.idle.push(IdleSession {
                                pair,
                                created_at: Instant::now(),
                            });
                            needed = needed.saturating_sub(1);
                        } else {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("pooled TCP pre-warm failed: {e}");
                        let mut st = pool.inner.lock().await;
                        let next_backoff = if st.backoff_ms == 0 {
                            1_000
                        } else {
                            (st.backoff_ms * 2).min(30_000)
                        };
                        st.backoff_ms = next_backoff;
                        st.next_attempt = Instant::now() + Duration::from_millis(next_backoff);
                        break;
                    }
                }
            }
            pool.refilling.store(false, Ordering::Release);
        });
    }

    pub async fn open_stream(&self, flags: u8, target: TargetAddr) -> Result<MirageStreamPair> {
        if flags == FLAG_TCP_STREAM
            && let Some(pool) = &self.pool
        {
            let ttl = Duration::from_secs(pool.cfg.idle_ttl_secs);
            loop {
                let candidate = {
                    let mut st = pool.inner.lock().await;
                    let now = Instant::now();
                    let mut picked = None;
                    while let Some(entry) = st.idle.pop() {
                        if now.duration_since(entry.created_at) < ttl {
                            picked = Some(entry.pair);
                            break;
                        }
                    }
                    picked
                };
                let Some((reader, mut writer)) = candidate else {
                    break;
                };
                // Server sends zero bytes while idle; anything other than WouldBlock means stale/closed.
                let mut probe = [0u8; 1];
                match reader.inner_ref().try_read(&mut probe) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    _ => continue,
                }
                if writer.write_connect(&target).await.is_ok() {
                    self.schedule_refill();
                    return Ok((reader, writer));
                }
            }
            self.schedule_refill();
        }
        self.open_direct_stream(flags, target).await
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
