use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::ServerConfig;
use crate::crypto::SecretKey;
use crate::protocol::{
    FrameType, MUX_MAX_STREAMS_PER_CONN, MirageReader, MirageWriter, MuxRegistry, MuxStream,
    ParsedClientInit, PrefixedReader, TargetAddr, build_server_init, decode_mux_data,
    decode_mux_open, decode_mux_stream_id, decode_mux_window_update, encode_mux_stream_id,
    pump_mux_stream,
};
use crate::server::tcp::resolve_and_check_targets;
use crate::{MirageError, Result};

const MUX_DATA_QUEUE_CAPACITY: usize = 256;
const MUX_BATCH_BYTES: usize = 64 * 1024;
const MUX_SERVER_IDLE_MIN_SECS: u64 = 180;

pub async fn handle_mux(
    mut stream: TcpStream,
    leftover: Vec<u8>,
    parsed: ParsedClientInit,
    cfg: &ServerConfig,
    psk: &SecretKey,
    mux_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) -> Result<()> {
    if parsed.target != TargetAddr::None {
        return Err(MirageError::Protocol(
            "FLAG_MUX requires TargetAddr::None in ClientInit".into(),
        ));
    }
    let Ok(_permit) = mux_sem.try_acquire_owned() else {
        debug!("mux session semaphore saturated; dropping connection");
        return Ok(());
    };

    let (srv_wire, keys) = build_server_init(&parsed, psk, cfg.camouflage, cfg.cipher)?;
    stream.write_all(&srv_wire).await?;
    stream.flush().await?;

    let (c_read, c_write) = stream.into_split();
    let mut m_reader = MirageReader::new(
        PrefixedReader::new(leftover, c_read),
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        cfg.camouflage,
    );
    let shaping = cfg.effective_shaping();
    let mut m_writer = MirageWriter::new(
        c_write,
        keys.cipher,
        keys.s2c_data,
        keys.s2c_len,
        cfg.camouflage,
        &shaping,
    )?;

    let stop = shutdown.child_token();
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<(FrameType, Vec<u8>)>();
    let (data_tx, mut data_rx) = mpsc::channel::<(FrameType, Vec<u8>)>(MUX_DATA_QUEUE_CAPACITY);
    let registry = MuxRegistry::new(ctrl_tx, data_tx, stop.clone());
    registry.touch_stream_activity();
    registry.touch_wire_tx();

    let writer_reg = Arc::clone(&registry);
    let writer_stop = stop.clone();
    let writer_task = tokio::spawn(async move {
        let mut batch: Vec<(FrameType, Vec<u8>)> = Vec::with_capacity(16);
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
            if m_writer.write_frames_batched(&batch).await.is_err() {
                break;
            }
            writer_reg.touch_wire_tx();
            if close_after {
                break;
            }
        }
        writer_reg.close_all();
    });

    let server_idle_timeout = Duration::from_secs(cfg.pool_idle_timeout_secs.max(MUX_SERVER_IDLE_MIN_SECS));
    let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
    idle_tick.tick().await;
    let mut payload = Vec::new();
    let allow_private = cfg.allow_private_targets;

    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = idle_tick.tick() => {
                if registry.active_streams() == 0 && registry.stream_idle_elapsed() >= server_idle_timeout {
                    registry.close_gracefully();
                    break;
                }
            }
            frame = m_reader.read_frame_including_chaff(&mut payload) => {
                match frame {
                    Ok(None) => break,
                    Ok(Some(FrameType::Chaff)) => {
                        // Outer Chaff acts as an authenticated keepalive.
                        registry.touch_stream_activity();
                    }
                    Ok(Some(FrameType::MuxOpen)) => {
                        registry.touch_stream_activity();
                        let Ok((stream_id, target)) = decode_mux_open(&payload) else {
                            if payload.len() >= 4 {
                                let raw_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                                if raw_id > 0 {
                                    let _ = registry.send_ctrl(FrameType::MuxReset, encode_mux_stream_id(raw_id).to_vec());
                                }
                            }
                            continue;
                        };
                        let Some(inner) = registry.try_insert_stream(stream_id, MUX_MAX_STREAMS_PER_CONN) else {
                            let _ = registry.send_ctrl(FrameType::MuxReset, encode_mux_stream_id(stream_id).to_vec());
                            continue;
                        };
                        let mux_stream = MuxStream::new(inner);
                        let reg_clone = Arc::clone(&registry);
                        let stream_stop = stop.child_token();
                        tokio::spawn(async move {
                            let target_addrs = match resolve_and_check_targets(&target, allow_private).await {
                                Ok(addrs) => addrs,
                                Err(e) => {
                                    debug!("mux stream {stream_id} target denied/unresolved: {e}");
                                    reg_clone.reset_and_remove(stream_id);
                                    return;
                                }
                            };
                            let upstream = match tokio::time::timeout(
                                Duration::from_secs(10),
                                TcpStream::connect(target_addrs.as_slice()),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(e)) => {
                                    debug!("mux stream {stream_id} connect failed: {e}");
                                    reg_clone.reset_and_remove(stream_id);
                                    return;
                                }
                                Err(_) => {
                                    debug!("mux stream {stream_id} connect timed out");
                                    reg_clone.reset_and_remove(stream_id);
                                    return;
                                }
                            };
                            let _ = upstream.set_nodelay(true);
                            let _ = crate::client::protect::apply_tcp_keepalive_stream(&upstream);
                            let _ = pump_mux_stream(upstream, mux_stream, Some(stream_stop)).await;
                        });
                    }
                    Ok(Some(FrameType::MuxData)) => {
                        if let Ok((stream_id, data)) = decode_mux_data(&payload) {
                            registry.on_mux_data(stream_id, data);
                        }
                    }
                    Ok(Some(FrameType::MuxFin)) => {
                        if let Ok(stream_id) = decode_mux_stream_id(&payload) {
                            registry.on_mux_fin(stream_id);
                        }
                    }
                    Ok(Some(FrameType::MuxReset)) => {
                        if let Ok(stream_id) = decode_mux_stream_id(&payload) {
                            registry.on_mux_reset(stream_id);
                        }
                    }
                    Ok(Some(FrameType::MuxWindowUpdate)) => {
                        if let Ok((stream_id, inc)) = decode_mux_window_update(&payload) {
                            registry.on_mux_window_update(stream_id, inc);
                        }
                    }
                    Ok(Some(_)) => {}
                    Err(e) => {
                        debug!("mux reader error: {e}");
                        break;
                    }
                }
            }
        }
    }

    registry.close_all();
    let _ = writer_task.await;
    Ok(())
}
