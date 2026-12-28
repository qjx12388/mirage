use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::{MirageError, Result};
use crate::client::mux::MirageMuxPool;
use crate::client::protect::connect_protected_tcp;
use crate::config::{
    CamouflageMode, CipherPreference, MuxConfig, PoolConfig, PortRange, ShapingConfig,
    TransportMode, pick_port,
};
use crate::crypto::{SecretKey, random_range_u64};
use crate::protocol::{
    FLAG_MUX, FLAG_POOLED_TCP, FLAG_TCP_STREAM, MirageReader, MirageWriter, MuxStream, TargetAddr,
    build_client_init, pump_mirage_stream, pump_mux_stream, read_server_init,
};
use crate::rudp::{AutoTransport, MirageRudpClient, StutterTrackingIo, spawn_rudp_prewarm};

const HEDGE_DELAY: Duration = Duration::from_millis(1_200);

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
    hedge_delay: Duration,
    pool: Option<Arc<TcpPool>>,
    mux: Option<Arc<MirageMuxPool>>,
    rudp: Option<(Arc<MirageRudpClient>, TransportMode)>,
    auto_transport: Option<Arc<AutoTransport>>,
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
            hedge_delay: HEDGE_DELAY,
            pool: None,
            mux: None,
            rudp: None,
            auto_transport: None,
        }
    }

    pub fn with_rudp(mut self, client: Arc<MirageRudpClient>, mode: TransportMode) -> Self {
        if mode == TransportMode::Auto && self.auto_transport.is_none() {
            self.auto_transport = Some(Arc::new(AutoTransport::new(Default::default())));
        }
        self.rudp = Some((client, mode));
        self
    }

    pub fn with_auto_transport(mut self, auto: Arc<AutoTransport>) -> Self {
        self.auto_transport = Some(auto);
        self
    }

    pub fn with_cipher(mut self, cipher: CipherPreference) -> Self {
        self.cipher = cipher;
        self
    }

    pub fn with_port_ranges(mut self, ranges: Vec<PortRange>) -> Self {
        self.port_ranges = ranges;
        self
    }

    pub fn with_mux_config(
        mut self,
        mux_cfg: MuxConfig,
        shutdown: CancellationToken,
    ) -> Self {
        self.mux = if mux_cfg.max_conns > 0 {
            Some(Arc::new(MirageMuxPool::new(mux_cfg, shutdown)))
        } else {
            None
        };
        self
    }

    pub fn with_hedge_delay(mut self, delay: Duration) -> Self {
        self.hedge_delay = delay;
        self
    }

    fn next_server_addr(&self) -> SocketAddr {
        let port = pick_port(&self.port_ranges, self.server_addr.port())
            .unwrap_or_else(|_| self.server_addr.port());
        SocketAddr::new(self.server_addr.ip(), port)
    }

    fn next_server_addr_excluding(&self, exclude: Option<SocketAddr>) -> SocketAddr {
        let mut addr = self.next_server_addr();
        if let Some(ex) = exclude {
            let total_ports: u64 = self
                .port_ranges
                .iter()
                .map(|r| u64::from(r.end - r.start) + 1)
                .sum();
            if total_ports > 1 {
                for _ in 0..8 {
                    if addr != ex {
                        break;
                    }
                    addr = self.next_server_addr();
                }
            }
        }
        addr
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
        Self::with_pool_mux_cipher_and_ports(
            server_addr,
            port_ranges,
            psk,
            camouflage,
            tls_sni,
            cipher,
            shaping,
            outbound_iface,
            pool_cfg,
            MuxConfig::default(),
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_pool_mux_cipher_and_ports(
        server_addr: SocketAddr,
        port_ranges: Vec<PortRange>,
        psk: Arc<SecretKey>,
        camouflage: CamouflageMode,
        tls_sni: String,
        cipher: CipherPreference,
        shaping: ShapingConfig,
        outbound_iface: Option<String>,
        pool_cfg: PoolConfig,
        mux_cfg: MuxConfig,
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
                shutdown: shutdown.clone(),
            }))
        } else {
            None
        };
        let mux = if mux_cfg.max_conns > 0 {
            Some(Arc::new(MirageMuxPool::new(mux_cfg, shutdown)))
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
            hedge_delay: HEDGE_DELAY,
            pool,
            mux,
            rudp: None,
            auto_transport: None,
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

    pub async fn mux_conn_count(&self) -> usize {
        match &self.mux {
            Some(m) => m.active_conn_count().await,
            None => 0,
        }
    }

    /// Asynchronously pre-warms 1 mux session and/or triggers pooled TCP refill.
    pub fn warmup(&self) {
        if self.mux.is_some() {
            self.spawn_mux_bg_dial();
        }
        if self.pool.is_some() {
            self.schedule_refill();
        }
    }

    fn spawn_mux_bg_dial(&self) {
        let Some(mux) = &self.mux else { return };
        let mux = Arc::clone(mux);
        let helper = MirageTcpClient::new(
            self.server_addr,
            Arc::clone(&self.psk),
            self.camouflage,
            self.tls_sni.clone(),
            self.shaping.clone(),
            self.outbound_iface.clone(),
        )
        .with_cipher(self.cipher)
        .with_port_ranges(self.port_ranges.clone())
        .with_hedge_delay(self.hedge_delay);
        tokio::spawn(async move {
            if !mux.try_reserve_bg_dial().await {
                return;
            }
            let res = helper.open_direct_stream(FLAG_MUX, TargetAddr::None).await;
            mux.finish_bg_dial(res).await;
        });
    }

    pub async fn open_mux_stream(&self, target: TargetAddr) -> Result<MuxStream> {
        let Some(mux) = &self.mux else {
            return Err(MirageError::Config("mux is disabled".into()));
        };
        let stream = mux
            .open_stream(&target, |flags, t| self.open_direct_stream(flags, t))
            .await?;
        self.spawn_mux_bg_dial();
        Ok(stream)
    }

    async fn open_direct_stream_to(
        &self,
        dest: SocketAddr,
        flags: u8,
        target: TargetAddr,
    ) -> Result<MirageStreamPair> {
        let start = Instant::now();
        let res = self.open_direct_stream_to_inner(dest, flags, target).await;
        if let (Some(auto), Some((rudp, TransportMode::Auto))) = (&self.auto_transport, &self.rudp)
            && auto.record_dial(start.elapsed(), res.is_err(), Instant::now())
        {
            spawn_rudp_prewarm(Arc::clone(auto), Arc::clone(rudp));
        }
        res
    }

    async fn open_direct_stream_to_inner(
        &self,
        dest: SocketAddr,
        flags: u8,
        target: TargetAddr,
    ) -> Result<MirageStreamPair> {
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

    pub(crate) async fn open_direct_stream(
        &self,
        flags: u8,
        target: TargetAddr,
    ) -> Result<MirageStreamPair> {
        let dest1 = self.next_server_addr();
        if flags != FLAG_TCP_STREAM && flags != FLAG_MUX {
            return self.open_direct_stream_to(dest1, flags, target).await;
        }
        let dest2 = self.next_server_addr_excluding(Some(dest1));
        let fut1 = self.open_direct_stream_to(dest1, flags, target.clone());
        tokio::pin!(fut1);
        tokio::select! {
            res1 = &mut fut1 => {
                match res1 {
                    Ok(pair) => Ok(pair),
                    Err(_) => {
                        // Retry once on a fresh random port when multi-port is active.
                        self.open_direct_stream_to(dest2, flags, target).await
                    }
                }
            }
            _ = tokio::time::sleep(self.hedge_delay) => {
                let fut2 = self.open_direct_stream_to(dest2, flags, target);
                tokio::pin!(fut2);
                let mut fut1_done = false;
                let mut fut2_done = false;
                let mut last_err: Option<MirageError> = None;
                loop {
                    tokio::select! {
                        res1 = &mut fut1, if !fut1_done => {
                            fut1_done = true;
                            match res1 {
                                Ok(pair) => return Ok(pair),
                                Err(e) => {
                                    let _ = last_err.insert(e);
                                }
                            }
                        }
                        res2 = &mut fut2, if !fut2_done => {
                            fut2_done = true;
                            match res2 {
                                Ok(pair) => return Ok(pair),
                                Err(e) => {
                                    let _ = last_err.insert(e);
                                }
                            }
                        }
                    }
                    if fut1_done && fut2_done {
                        return Err(last_err.expect("both hedged dials failed"));
                    }
                }
            }
        }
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
        mut local: S,
        target: TargetAddr,
        shutdown: Option<CancellationToken>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Some((rudp, mode)) = &self.rudp {
            let use_rudp = match mode {
                TransportMode::Rudp => true,
                TransportMode::Auto => self.auto_transport.as_ref().is_some_and(|auto| {
                    let cur = rudp.current_session();
                    auto.use_rudp(Instant::now(), cur.as_deref())
                }),
                TransportMode::Tcp => false,
            };
            if use_rudp {
                match rudp.open_stream(target.clone()).await {
                    Ok(mut rstream) => {
                        let res = match shutdown {
                            Some(tok) => {
                                tokio::select! {
                                    _ = tok.cancelled() => Ok(()),
                                    r = tokio::io::copy_bidirectional(&mut local, &mut rstream) => {
                                        r.map(|_| ()).map_err(MirageError::Io)
                                    }
                                }
                            }
                            None => tokio::io::copy_bidirectional(&mut local, &mut rstream)
                                .await
                                .map(|_| ())
                                .map_err(MirageError::Io),
                        };
                        return res;
                    }
                    Err(e) if *mode == TransportMode::Rudp => return Err(e),
                    Err(e) => {
                        if let Some(auto) = &self.auto_transport {
                            auto.record_rudp_failure(Instant::now(), auto.udp_backoff());
                        }
                        debug!("RUDP open failed ({e}); falling back to TCP");
                    }
                }
            }
        }
        if let (Some(auto), Some((rudp, TransportMode::Auto))) = (&self.auto_transport, &self.rudp)
        {
            let tracked = StutterTrackingIo::new(local, Arc::clone(auto), Arc::clone(rudp));
            if let Some(mux) = &self.mux {
                match mux
                    .open_stream(&target, |flags, t| self.open_direct_stream(flags, t))
                    .await
                {
                    Ok(stream) => {
                        self.spawn_mux_bg_dial();
                        return pump_mux_stream(tracked, stream, shutdown).await;
                    }
                    Err(e) => debug!("mux open failed ({e}); falling back to pooled/direct TCP"),
                }
            }
            let (m_reader, m_writer) = self.open_stream(FLAG_TCP_STREAM, target).await?;
            return pump_mirage_stream(tracked, m_reader, m_writer, shutdown).await;
        }
        if let Some(mux) = &self.mux {
            match mux
                .open_stream(&target, |flags, t| self.open_direct_stream(flags, t))
                .await
            {
                Ok(stream) => {
                    self.spawn_mux_bg_dial();
                    return pump_mux_stream(local, stream, shutdown).await;
                }
                Err(e) => debug!("mux open failed ({e}); falling back to pooled/direct TCP"),
            }
        }
        let (m_reader, m_writer) = self.open_stream(FLAG_TCP_STREAM, target).await?;
        pump_mirage_stream(local, m_reader, m_writer, shutdown).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ServerConfig, ShapingProfile, decode_psk, generate_psk};
    use crate::server::start_server;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hedged_dial_wins_on_second_attempt_and_drops_loser() {
        let psk = generate_psk().unwrap();
        let psk_key = Arc::new(decode_psk(&psk).unwrap());
        let srv = start_server(
            ServerConfig {
                tcp_listen: "127.0.0.1:0".parse().unwrap(),
                udp_listen: Some("127.0.0.1:0".parse().unwrap()),
                psk: psk.clone(),
                camouflage: CamouflageMode::Tls,
                tls_sni: "www.example.com".into(),
                fallback_addr: None,
                max_clock_skew_secs: 60,
                allow_private_targets: true,
                max_probe_tasks: 8,
                max_idle_pool_sessions: 8,
                pool_idle_timeout_secs: 60,
                max_mux_sessions: 16,
                max_rudp_sessions: 32,
                rudp_max_down_mbps: 200,
                rudp_max_up_mbps: 100,
                cipher: CipherPreference::Auto,
                shaping_profile: Some(ShapingProfile::Fast),
                shaping: ShapingConfig::default(),
                tailscale: crate::config::TailscaleConfig::default(),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (loser_closed_tx, loser_closed_rx) = tokio::sync::oneshot::channel::<()>();
        let real_srv_addr = srv.tcp_addr;

        // First dial stalls after ClientInit; hedged second dial proxies to real Mirage server.
        let proxy_task = tokio::spawn(async move {
            let (mut s1, _) = proxy_listener.accept().await.unwrap();
            let stall_task = tokio::spawn(async move {
                let mut drain = [0u8; 2048];
                loop {
                    match s1.read(&mut drain).await {
                        Ok(0) | Err(_) => {
                            let _ = loser_closed_tx.send(());
                            break;
                        }
                        Ok(_) => continue,
                    }
                }
            });
            let (mut s2, _) = proxy_listener.accept().await.unwrap();
            let mut upstream = tokio::net::TcpStream::connect(real_srv_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s2, &mut upstream).await;
            let _ = stall_task.await;
        });

        let client = MirageTcpClient::new(
            proxy_addr,
            psk_key,
            CamouflageMode::Tls,
            "www.example.com".into(),
            ShapingProfile::Fast.shaping_config(),
            None,
        )
        .with_hedge_delay(Duration::from_millis(120));

        // Verify FLAG_MUX hedged dial succeeds via attempt #2 and cancels attempt #1.
        let (r, mut w) = tokio::time::timeout(
            Duration::from_secs(2),
            client.open_direct_stream(FLAG_MUX, TargetAddr::None),
        )
        .await
        .expect("hedged dial should not hang")
        .expect("hedged dial should succeed on second attempt");
        tokio::time::timeout(Duration::from_secs(1), loser_closed_rx)
            .await
            .expect("losing dial socket must be closed cleanly")
            .unwrap();
        w.write_close().await.unwrap();
        drop(r);
        drop(w);
        proxy_task.abort();
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn hedged_dial_returns_error_when_both_attempts_fail() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_ref = Arc::clone(&accept_count);
        let dead_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = dead_listener.accept().await else {
                    break;
                };
                count_ref.fetch_add(1, Ordering::Relaxed);
                drop(s);
            }
        });

        let psk = Arc::new(decode_psk(&generate_psk().unwrap()).unwrap());
        let client = MirageTcpClient::new(
            dead_addr,
            psk,
            CamouflageMode::Tls,
            "www.example.com".into(),
            ShapingProfile::Fast.shaping_config(),
            None,
        )
        .with_hedge_delay(Duration::from_millis(100));

        let res = client
            .open_direct_stream(FLAG_TCP_STREAM, TargetAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1), 80))
            .await;
        assert!(res.is_err());
        assert_eq!(accept_count.load(Ordering::Relaxed), 2);
        dead_task.abort();
    }
}
