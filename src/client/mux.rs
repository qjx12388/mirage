use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::MuxConfig;
use crate::protocol::{
    FLAG_MUX, FrameType, MUX_MAX_STREAMS_PER_CONN, MirageReader, MirageWriter, MuxRegistry,
    MuxStream, TargetAddr, decode_mux_data, decode_mux_stream_id, decode_mux_window_update,
    encode_mux_open, recycle_mux_chunk,
};
use crate::{MirageError, Result};

const MUX_DATA_QUEUE_CAPACITY: usize = 256;
const MUX_BATCH_BYTES: usize = 64 * 1024;

pub(crate) struct MuxConn {
    registry: Arc<MuxRegistry>,
    next_stream_id: AtomicU32,
    max_streams: usize,
    max_lifetime: Duration,
}

impl MuxConn {
    pub(crate) fn spawn(
        mut m_reader: MirageReader<OwnedReadHalf>,
        mut m_writer: MirageWriter<OwnedWriteHalf>,
        cfg: &MuxConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let stop = shutdown.child_token();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<(FrameType, Vec<u8>)>();
        let (data_tx, mut data_rx) = mpsc::channel::<(FrameType, Vec<u8>)>(MUX_DATA_QUEUE_CAPACITY);
        let registry = MuxRegistry::new(ctrl_tx, data_tx, stop.clone());
        registry.touch_stream_activity();
        registry.touch_wire_tx();

        let idle_timeout = Duration::from_secs(cfg.idle_timeout_secs);
        let keepalive_secs = 25u64.min((cfg.idle_timeout_secs / 2).max(5));
        let keepalive_interval = Duration::from_secs(keepalive_secs);

        let writer_reg = Arc::clone(&registry);
        let writer_stop = stop.clone();
        tokio::spawn(async move {
            let mut batch: Vec<(FrameType, Vec<u8>)> = Vec::with_capacity(16);
            let mut keepalive = tokio::time::interval(keepalive_interval);
            keepalive.tick().await;
            loop {
                batch.clear();
                tokio::select! {
                    biased;
                    _ = writer_stop.cancelled() => {
                        let _ = m_writer.write_close().await;
                        break;
                    }
                    item = ctrl_rx.recv() => {
                        let Some(frame) = item else { break; };
                        batch.push(frame);
                    }
                    item = data_rx.recv() => {
                        let Some(frame) = item else { break; };
                        batch.push(frame);
                    }
                    _ = keepalive.tick() => {
                        if writer_reg.active_streams() == 0
                            && writer_reg.stream_idle_elapsed() >= idle_timeout
                        {
                            writer_reg.close_gracefully();
                            let _ = m_writer.write_close().await;
                            break;
                        }
                        if writer_reg.wire_tx_idle_elapsed() >= keepalive_interval {
                            let len = m_writer.next_chaff_len();
                            let chaff = vec![0u8; len];
                            if m_writer.write_frame(FrameType::Chaff, &chaff).await.is_err() {
                                break;
                            }
                            writer_reg.touch_wire_tx();
                        }
                        continue;
                    }
                }
                let mut close_after = batch[0].0 == FrameType::Close;
                let mut est_bytes = batch[0].1.len();
                if !close_after && !m_writer.shaper_is_early() {
                    while est_bytes < MUX_BATCH_BYTES {
                        if let Ok(f) = ctrl_rx.try_recv() {
                            est_bytes += f.1.len();
                            close_after |= f.0 == FrameType::Close;
                            batch.push(f);
                            if close_after {
                                break;
                            }
                        } else if let Ok(f) = data_rx.try_recv() {
                            est_bytes += f.1.len();
                            batch.push(f);
                        } else {
                            break;
                        }
                    }
                }
                let write_res = m_writer.write_frames_batched(&batch).await;
                for (ft, payload) in batch.drain(..) {
                    if ft == FrameType::MuxData {
                        recycle_mux_chunk(payload);
                    }
                }
                if write_res.is_err() {
                    break;
                }
                writer_reg.touch_wire_tx();
                if close_after {
                    break;
                }
            }
            writer_reg.close_all();
        });

        let reader_reg = Arc::clone(&registry);
        let reader_stop = stop.clone();
        tokio::spawn(async move {
            let mut payload = Vec::new();
            loop {
                tokio::select! {
                    _ = reader_stop.cancelled() => break,
                    res = m_reader.read_frame_including_chaff(&mut payload) => {
                        match res {
                            Ok(None) => break,
                            Ok(Some(FrameType::Chaff)) => {}
                            Ok(Some(FrameType::MuxData)) => {
                                if let Ok((stream_id, data)) = decode_mux_data(&payload) {
                                    reader_reg.on_mux_data(stream_id, data);
                                }
                            }
                            Ok(Some(FrameType::MuxFin)) => {
                                if let Ok(stream_id) = decode_mux_stream_id(&payload) {
                                    reader_reg.on_mux_fin(stream_id);
                                }
                            }
                            Ok(Some(FrameType::MuxReset)) => {
                                if let Ok(stream_id) = decode_mux_stream_id(&payload) {
                                    reader_reg.on_mux_reset(stream_id);
                                }
                            }
                            Ok(Some(FrameType::MuxWindowUpdate)) => {
                                if let Ok((stream_id, inc)) = decode_mux_window_update(&payload) {
                                    reader_reg.on_mux_window_update(stream_id, inc);
                                }
                            }
                            Ok(Some(_)) => {}
                            Err(e) => {
                                debug!("client mux reader error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
            reader_reg.close_all();
        });

        Arc::new(Self {
            registry,
            next_stream_id: AtomicU32::new(1),
            max_streams: cfg.max_streams.min(MUX_MAX_STREAMS_PER_CONN),
            max_lifetime: Duration::from_secs(cfg.max_lifetime_secs),
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.registry.is_closed()
    }

    pub(crate) fn is_retiring(&self) -> bool {
        self.registry.is_retiring()
    }

    pub(crate) fn active_streams(&self) -> usize {
        self.registry.active_streams()
    }

    pub(crate) fn check_lifetime(&self) -> bool {
        if self.registry.age() >= self.max_lifetime {
            self.registry.mark_retiring();
            true
        } else {
            false
        }
    }

    pub(crate) fn try_open_stream(&self, target: &TargetAddr) -> Option<MuxStream> {
        if self.is_closed() || self.is_retiring() || self.check_lifetime() {
            return None;
        }
        let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 || id >= u32::MAX - 16 {
            self.registry.mark_retiring();
            return None;
        }
        let Ok(payload) = encode_mux_open(id, target) else {
            return None;
        };
        let inner = self
            .registry
            .try_insert_client_stream(id, self.max_streams, payload)?;
        Some(MuxStream::new(inner))
    }

    #[allow(dead_code)]
    pub(crate) fn close_gracefully(&self) {
        self.registry.close_gracefully();
    }
}

struct MuxPoolState {
    conns: Vec<Arc<MuxConn>>,
    in_flight_dials: usize,
    rr_cursor: usize,
    bg_backoff_ms: u64,
    next_bg_attempt: Instant,
}

pub(crate) struct MirageMuxPool {
    cfg: MuxConfig,
    state: Mutex<MuxPoolState>,
    notify: Notify,
    shutdown: CancellationToken,
}

impl MirageMuxPool {
    pub(crate) fn new(cfg: MuxConfig, shutdown: CancellationToken) -> Self {
        Self {
            cfg,
            state: Mutex::new(MuxPoolState {
                conns: Vec::new(),
                in_flight_dials: 0,
                rr_cursor: 0,
                bg_backoff_ms: 0,
                next_bg_attempt: Instant::now(),
            }),
            notify: Notify::new(),
            shutdown,
        }
    }

    pub(crate) async fn try_reserve_bg_dial(&self) -> bool {
        if self.shutdown.is_cancelled() {
            return false;
        }
        let mut st = self.state.lock().await;
        st.conns.retain(|c| !c.is_closed());
        let mut non_retiring = 0usize;
        for c in &st.conns {
            c.check_lifetime();
            if !c.is_retiring() {
                non_retiring += 1;
            }
        }
        if non_retiring + st.in_flight_dials < self.cfg.max_conns
            && Instant::now() >= st.next_bg_attempt
        {
            st.in_flight_dials += 1;
            true
        } else {
            false
        }
    }

    pub(crate) async fn finish_bg_dial(
        &self,
        res: Result<(MirageReader<OwnedReadHalf>, MirageWriter<OwnedWriteHalf>)>,
    ) {
        let mut st = self.state.lock().await;
        st.in_flight_dials = st.in_flight_dials.saturating_sub(1);
        match res {
            Ok((reader, writer)) => {
                if !self.shutdown.is_cancelled() {
                    let conn = MuxConn::spawn(reader, writer, &self.cfg, self.shutdown.clone());
                    st.conns.push(conn);
                    st.bg_backoff_ms = 0;
                    st.next_bg_attempt = Instant::now();
                }
            }
            Err(_) => {
                st.bg_backoff_ms = if st.bg_backoff_ms == 0 {
                    1_000
                } else {
                    (st.bg_backoff_ms * 2).min(30_000)
                };
                st.next_bg_attempt = Instant::now() + Duration::from_millis(st.bg_backoff_ms);
            }
        }
        drop(st);
        self.notify.notify_waiters();
    }

    pub(crate) async fn active_conn_count(&self) -> usize {
        let mut st = self.state.lock().await;
        st.conns.retain(|c| !c.is_closed());
        st.conns.len()
    }

    fn pick_usable(st: &mut MuxPoolState, target: &TargetAddr) -> Option<MuxStream> {
        let len = st.conns.len();
        if len == 0 {
            return None;
        }
        let start = st.rr_cursor % len;
        let mut candidates: Vec<(usize, usize)> = Vec::with_capacity(len);
        for offset in 0..len {
            let idx = (start + offset) % len;
            let conn = &st.conns[idx];
            if conn.is_closed() {
                continue;
            }
            conn.check_lifetime();
            if conn.is_retiring() {
                continue;
            }
            let active = conn.active_streams();
            if active < conn.max_streams {
                candidates.push((active, idx));
            }
        }
        candidates.sort_by_key(|(active, _)| *active);
        for (_, idx) in candidates {
            if let Some(stream) = st.conns[idx].try_open_stream(target) {
                st.rr_cursor = (idx + 1) % len;
                return Some(stream);
            }
        }
        None
    }

    pub(crate) async fn open_stream<F, Fut>(
        &self,
        target: &TargetAddr,
        mut dial_mux: F,
    ) -> Result<MuxStream>
    where
        F: FnMut(u8, TargetAddr) -> Fut,
        Fut: std::future::Future<
            Output = Result<(MirageReader<OwnedReadHalf>, MirageWriter<OwnedWriteHalf>)>,
        >,
    {
        if self.shutdown.is_cancelled() {
            return Err(MirageError::Protocol("mux pool shutting down".into()));
        }
        loop {
            let mut st = self.state.lock().await;
            st.conns.retain(|c| !c.is_closed());
            let mut non_retiring = 0usize;
            for c in &st.conns {
                c.check_lifetime();
                if !c.is_retiring() {
                    non_retiring += 1;
                }
            }
            if let Some(stream) = Self::pick_usable(&mut st, target) {
                return Ok(stream);
            } else if non_retiring + st.in_flight_dials < self.cfg.max_conns {
                st.in_flight_dials += 1;
                drop(st);
                let dial_res = dial_mux(FLAG_MUX, TargetAddr::None).await;
                let mut st = self.state.lock().await;
                st.in_flight_dials = st.in_flight_dials.saturating_sub(1);
                match dial_res {
                    Ok((reader, writer)) => {
                        let conn = MuxConn::spawn(reader, writer, &self.cfg, self.shutdown.clone());
                        let stream = conn.try_open_stream(target);
                        st.conns.push(conn);
                        st.bg_backoff_ms = 0;
                        st.next_bg_attempt = Instant::now();
                        drop(st);
                        self.notify.notify_waiters();
                        if let Some(stream) = stream {
                            return Ok(stream);
                        }
                        continue;
                    }
                    Err(e) => {
                        drop(st);
                        self.notify.notify_waiters();
                        return Err(e);
                    }
                }
            } else if st.in_flight_dials > 0 {
                // Register notification before dropping the mutex to prevent lost wakeups.
                let notified = self.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                drop(st);
                tokio::select! {
                    _ = self.shutdown.cancelled() => {
                        return Err(MirageError::Protocol("mux pool shutting down".into()));
                    }
                    _ = notified => {}
                }
            } else {
                return Err(MirageError::Protocol(
                    "all mux connections at stream capacity".into(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CamouflageMode, ShapingProfile};
    use crate::crypto::{CipherSuite, SecretKey};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn warm_reuse_does_not_block_on_extra_cold_dials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let mut peers = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                peers.push(s);
            }
        });

        let shutdown = CancellationToken::new();
        let pool = MirageMuxPool::new(
            MuxConfig {
                max_conns: 4,
                max_streams: 32,
                max_lifetime_secs: 240,
                idle_timeout_secs: 90,
            },
            shutdown.clone(),
        );
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let make_dialer = |calls: Arc<AtomicUsize>| {
            move |_flags: u8, _t: TargetAddr| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let sock = TcpStream::connect(addr).await?;
                    let (r, w) = sock.into_split();
                    let reader = MirageReader::new(
                        r,
                        CipherSuite::ChaCha20Poly1305,
                        SecretKey::from_bytes([1u8; 32]),
                        SecretKey::from_bytes([2u8; 32]),
                        CamouflageMode::None,
                    );
                    let writer = MirageWriter::new(
                        w,
                        CipherSuite::ChaCha20Poly1305,
                        SecretKey::from_bytes([3u8; 32]),
                        SecretKey::from_bytes([4u8; 32]),
                        CamouflageMode::None,
                        &ShapingProfile::Fast.shaping_config(),
                    )?;
                    Ok((reader, writer))
                }
            }
        };

        let target = TargetAddr::Domain("example.com".into(), 443);
        let _s1 = pool
            .open_stream(&target, make_dialer(Arc::clone(&dial_calls)))
            .await
            .unwrap();
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        let _s2 = pool
            .open_stream(&target, make_dialer(Arc::clone(&dial_calls)))
            .await
            .unwrap();
        assert_eq!(
            dial_calls.load(Ordering::SeqCst),
            1,
            "second stream must reuse warm mux session without calling dial_mux synchronously"
        );
        assert!(pool.try_reserve_bg_dial().await);

        shutdown.cancel();
        accept_task.abort();
    }
}
