use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace};

use crate::client::protect::bind_protected_udp;
use crate::config::{CipherPreference, FecMode, PortRange, ShapingConfig, pick_port};
use crate::crypto::{
    AEAD_TAG_LEN, CipherSuite, DataCipher, NONCE24_LEN, SALT16_LEN, SecretKey,
    UdpEpochCipherCache, client_cipher_offer, random_bytes, random_range_usize,
    select_server_cipher, seq_to_nonce, x25519_dh, x25519_keypair,
};
use crate::obfs::SessionRng;
use crate::protocol::{
    TargetAddr, UDP_DIR_RUDP_ACCEPT, UDP_DIR_RUDP_INIT, decode_udp_datagram_into,
    encode_udp_datagram_into,
};
use crate::replay::{SlidingWindow, unix_now};
use crate::server::tcp::resolve_and_check_targets;
use crate::{MirageError, Result};

// --- Wire protocol constants ---

pub const MAX_RUDP_WIRE: usize = 1280;
pub const RUDP_HDR_LEN: usize = 16; // conn_id(8) || pkt_num(8)
pub const RUDP_MAX_PT: usize = MAX_RUDP_WIRE - RUDP_HDR_LEN - AEAD_TAG_LEN; // 1248
pub const RUDP_MAX_FRAMES: usize = RUDP_MAX_PT - 1; // 1247
pub const RUDP_FEC_TAG_HDR: usize = 7; // flags(1) || group_id(4) || idx(1) || k(1)
pub const RUDP_FEC_PARITY_HDR: usize = 8; // flags(1) || group_id(4) || k(1) || xor_len(2)
pub const RUDP_MAX_FEC_FRAMES: usize = RUDP_MAX_PT - RUDP_FEC_PARITY_HDR - 2; // 1238 (len_be16 + frames)
pub const RUDP_MAX_STREAM_DATA: usize = 1200; // fits in FEC group with room for ACK/PING

pub const PKT_FLAG_NORMAL: u8 = 0x00;
pub const PKT_FLAG_FEC_PARITY: u8 = 0x01;
pub const PKT_FLAG_FEC_DATA: u8 = 0x02;

pub const FRAME_PAD: u8 = 0x00;
pub const FRAME_ACK: u8 = 0x01;
pub const FRAME_STREAM_OPEN: u8 = 0x02;
pub const FRAME_STREAM_DATA: u8 = 0x03;
pub const FRAME_STREAM_RESET: u8 = 0x04;
pub const FRAME_STREAM_WINDOW: u8 = 0x05;
pub const FRAME_PING: u8 = 0x06;
pub const FRAME_PONG: u8 = 0x07;
pub const FRAME_CONN_CLOSE: u8 = 0x08;
pub const FRAME_UDP_DATAGRAM: u8 = 0x09;

pub const RUDP_INIT_FLAG_FEC: u8 = 0x01;

pub const RUDP_CLIENT_INIT_WINDOW: u64 = 4 * 1024 * 1024; // 4 MiB S->C receive window
pub const RUDP_SERVER_INIT_WINDOW: u64 = 2 * 1024 * 1024; // 2 MiB C->S receive window
pub const RUDP_WINDOW_REPLENISH_STEP: u64 = 512 * 1024; // send STREAM_WINDOW every >=512 KiB consumed
pub const RUDP_MAX_STREAMS: usize = 256;
pub const RUDP_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
pub const RUDP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const RUDP_ACK_DELAY: Duration = Duration::from_millis(10);
pub const RUDP_HANDSHAKE_RETRY: Duration = Duration::from_millis(350);
pub const RUDP_HANDSHAKE_MAX_TRIES: usize = 6;
pub const RUDP_ACCEPT_CACHE_TTL: Duration = Duration::from_secs(10);
pub const RUDP_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

const MAX_ACK_RANGES: usize = 32;
const FEC_RECV_GROUPS: usize = 16;
const BRUTAL_BUCKETS: usize = 5;
const BRUTAL_MIN_SAMPLES: u64 = 20;
const BRUTAL_MIN_ACK_RATE: f64 = 0.60;
const BRUTAL_MAX_LOSS_COMP_ACK_RATE: f64 = 0.75;
const BRUTAL_INITIAL_CAP_BPS: f64 = 10_000_000.0; // 10 Mbps initial ramp cap
const MIN_RTT_WINDOW_SECS: u64 = 120;
const MAX_CWND_BYTES: usize = 1536 * 1024; // 1.5 MiB cap prevents ISP queue bloat
const INTERACTIVE_PENDING_THRESHOLD: usize = 4096;
const MAX_PENDING_PARITY: usize = 8;
const SMALL_TAIL_DUP_BYTES: usize = 512;
const REORDER_PKT_THRESHOLD: u64 = 3;
const PTO_COOLDOWN: Duration = Duration::from_millis(40);
const PTO_MAX_BATCH: usize = 6;
const MAX_RX_DRAIN_PER_ITER: usize = 8;
const MAX_TX_BURST_PER_ITER: usize = 8;
const MAX_CLOSED_STREAMS: usize = 1024;
const MAX_EARLY_STREAM_ENTRIES: usize = 64;
const MAX_EARLY_DATA_BYTES: usize = 1024 * 1024;

type ServerUdpSockMap = HashMap<u32, (Arc<UdpSocket>, tokio::task::JoinHandle<()>)>;
type ClientUdpWaiterMap = HashMap<u32, mpsc::Sender<(SocketAddr, Vec<u8>)>>;

// --- Handshake payload codecs & key derivation ---

#[derive(Debug, Clone)]
pub struct RudpInitPayload {
    pub conn_id: u64,
    pub timestamp: u64,
    pub c_eph_pub: [u8; 32],
    pub cipher_offer: u8,
    pub cipher_prefer: CipherSuite,
    pub down_kbps: u32,
    pub up_kbps: u32,
    pub flags: u8,
}

impl RudpInitPayload {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let pad_len = random_range_usize(16, 64)?;
        let mut out = Vec::with_capacity(61 + pad_len);
        out.extend_from_slice(&self.conn_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.c_eph_pub);
        out.push(self.cipher_offer);
        out.push(self.cipher_prefer as u8);
        out.extend_from_slice(&self.down_kbps.to_be_bytes());
        out.extend_from_slice(&self.up_kbps.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.resize(out.len() + pad_len, 0u8);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 61 {
            return Err(MirageError::AuthFailed);
        }
        let conn_id = u64::from_be_bytes(data[0..8].try_into().expect("8"));
        let timestamp = u64::from_be_bytes(data[8..16].try_into().expect("8"));
        let mut c_eph_pub = [0u8; 32];
        c_eph_pub.copy_from_slice(&data[16..48]);
        let cipher_offer = data[48];
        let cipher_prefer = CipherSuite::from_u8(data[49]).map_err(|_| MirageError::AuthFailed)?;
        let down_kbps = u32::from_be_bytes(data[50..54].try_into().expect("4"));
        let up_kbps = u32::from_be_bytes(data[54..58].try_into().expect("4"));
        let flags = data[58];
        let pad_len = u16::from_be_bytes(data[59..61].try_into().expect("2")) as usize;
        if 61 + pad_len != data.len() {
            return Err(MirageError::AuthFailed);
        }
        Ok(Self {
            conn_id,
            timestamp,
            c_eph_pub,
            cipher_offer,
            cipher_prefer,
            down_kbps,
            up_kbps,
            flags,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RudpAcceptPayload {
    pub conn_id: u64,
    pub server_salt: [u8; SALT16_LEN],
    pub s_eph_pub: [u8; 32],
    pub chosen_cipher: CipherSuite,
    pub granted_down_kbps: u32,
    pub granted_up_kbps: u32,
    pub flags: u8,
}

impl RudpAcceptPayload {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let pad_len = random_range_usize(16, 64)?;
        let mut out = Vec::with_capacity(68 + pad_len);
        out.extend_from_slice(&self.conn_id.to_be_bytes());
        out.extend_from_slice(&self.server_salt);
        out.extend_from_slice(&self.s_eph_pub);
        out.push(self.chosen_cipher as u8);
        out.extend_from_slice(&self.granted_down_kbps.to_be_bytes());
        out.extend_from_slice(&self.granted_up_kbps.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.resize(out.len() + pad_len, 0u8);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 68 {
            return Err(MirageError::AuthFailed);
        }
        let conn_id = u64::from_be_bytes(data[0..8].try_into().expect("8"));
        let mut server_salt = [0u8; SALT16_LEN];
        server_salt.copy_from_slice(&data[8..24]);
        let mut s_eph_pub = [0u8; 32];
        s_eph_pub.copy_from_slice(&data[24..56]);
        let chosen_cipher = CipherSuite::from_u8(data[56]).map_err(|_| MirageError::AuthFailed)?;
        let granted_down_kbps = u32::from_be_bytes(data[57..61].try_into().expect("4"));
        let granted_up_kbps = u32::from_be_bytes(data[61..65].try_into().expect("4"));
        let flags = data[65];
        let pad_len = u16::from_be_bytes(data[66..68].try_into().expect("2")) as usize;
        if 68 + pad_len != data.len() {
            return Err(MirageError::AuthFailed);
        }
        Ok(Self {
            conn_id,
            server_salt,
            s_eph_pub,
            chosen_cipher,
            granted_down_kbps,
            granted_up_kbps,
            flags,
        })
    }
}

pub struct RudpKeys {
    pub cipher: CipherSuite,
    pub c2s: SecretKey,
    pub s2c: SecretKey,
}

#[allow(clippy::too_many_arguments)]
pub fn derive_rudp_keys(
    psk: &SecretKey,
    shared_secret: &[u8; 32],
    conn_id: u64,
    c_nonce24: &[u8; NONCE24_LEN],
    server_salt: &[u8; SALT16_LEN],
    c_eph_pub: &[u8; 32],
    s_eph_pub: &[u8; 32],
    chosen_cipher: CipherSuite,
) -> RudpKeys {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&conn_id.to_be_bytes());
    hasher.update(c_nonce24);
    hasher.update(server_salt);
    hasher.update(c_eph_pub);
    hasher.update(s_eph_pub);
    hasher.update(&[chosen_cipher as u8]);
    let transcript = hasher.finalize();

    let mut ikm = zeroize::Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..64].copy_from_slice(shared_secret);
    ikm[64..96].copy_from_slice(transcript.as_bytes());
    let master = zeroize::Zeroizing::new(blake3::derive_key("mirage-v2-rudp-master", &*ikm));
    RudpKeys {
        cipher: chosen_cipher,
        c2s: SecretKey::from_bytes(blake3::derive_key("mirage-v2-rudp-c2s", &*master)),
        s2c: SecretKey::from_bytes(blake3::derive_key("mirage-v2-rudp-s2c", &*master)),
    }
}

pub fn seal_rudp_packet(
    cipher: &DataCipher,
    conn_id: u64,
    pkt_num: u64,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if plaintext.len() > RUDP_MAX_PT {
        return Err(MirageError::Protocol("RUDP plaintext exceeds MTU".into()));
    }
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&conn_id.to_be_bytes());
    aad[8..16].copy_from_slice(&pkt_num.to_be_bytes());
    let nonce = seq_to_nonce(pkt_num);
    out.clear();
    out.reserve(RUDP_HDR_LEN + plaintext.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&aad);
    out.extend_from_slice(plaintext);
    let tag = cipher.encrypt_in_place_detached(&nonce, &aad, &mut out[RUDP_HDR_LEN..])?;
    out.extend_from_slice(&tag);
    Ok(())
}

pub fn open_rudp_packet(
    cipher: &DataCipher,
    wire: &[u8],
    scratch: &mut Vec<u8>,
) -> Result<(u64, u64)> {
    if wire.len() < RUDP_HDR_LEN + 1 + AEAD_TAG_LEN || wire.len() > MAX_RUDP_WIRE {
        return Err(MirageError::AuthFailed);
    }
    let conn_id = u64::from_be_bytes(wire[0..8].try_into().expect("8"));
    let pkt_num = u64::from_be_bytes(wire[8..16].try_into().expect("8"));
    let aad = &wire[0..16];
    let body_end = wire.len() - AEAD_TAG_LEN;
    let tag: [u8; AEAD_TAG_LEN] = wire[body_end..].try_into().expect("16");
    let nonce = seq_to_nonce(pkt_num);
    scratch.clear();
    scratch.extend_from_slice(&wire[RUDP_HDR_LEN..body_end]);
    cipher.decrypt_in_place_detached(&nonce, aad, scratch, &tag)?;
    Ok((conn_id, pkt_num))
}

// --- Frame & SACK codec ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    pub largest_acked: u64,
    pub ack_delay_ms: u16,
    pub first_ack_range: u16,
    pub ranges: Vec<(u16, u16)>, // (gap, ack_len)
    pub recv_acked_total: u32,
    pub recv_lost_total: u32,
}

impl AckFrame {
    pub fn from_received(
        largest: u64,
        received: &BTreeMap<u64, ()>,
        ack_delay_ms: u16,
        recv_acked_total: u32,
        recv_lost_total: u32,
    ) -> Self {
        let iter = received.keys().rev().copied();
        let mut cur_hi = largest;
        let mut cur_lo = largest;
        let mut first_opt: Option<u16> = None;
        let mut ranges: Vec<(u16, u16)> = Vec::new();
        for pn in iter {
            if pn > largest {
                continue;
            }
            if first_opt.is_none() && pn == largest {
                cur_hi = pn;
                cur_lo = pn;
                first_opt = Some(0);
                continue;
            }
            if first_opt.is_none() {
                // largest wasn't in map (shouldn't happen)
                cur_hi = pn;
                cur_lo = pn;
                first_opt = Some(0);
                continue;
            }
            if pn + 1 == cur_lo {
                if ranges.is_empty() {
                    if let Some(f) = first_opt.as_mut() {
                        if *f < u16::MAX {
                            *f += 1;
                            cur_lo = pn;
                        } else {
                            break;
                        }
                    }
                } else {
                    let last = ranges.last_mut().expect("nonempty");
                    if last.1 < u16::MAX {
                        last.1 += 1;
                        cur_lo = pn;
                    } else {
                        break;
                    }
                }
            } else if pn < cur_lo {
                if ranges.len() >= MAX_ACK_RANGES {
                    break;
                }
                let gap = cur_lo - pn - 1;
                if gap > u16::MAX as u64 {
                    break;
                }
                ranges.push((gap as u16, 1));
                cur_hi = pn;
                cur_lo = pn;
            }
            let _ = cur_hi;
        }
        Self {
            largest_acked: largest,
            ack_delay_ms,
            first_ack_range: first_opt.unwrap_or(0),
            ranges,
            recv_acked_total,
            recv_lost_total,
        }
    }

    pub fn encoded_len(&self) -> usize {
        1 + 8 + 2 + 2 + 1 + self.ranges.len() * 4 + 4 + 4
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(FRAME_ACK);
        out.extend_from_slice(&self.largest_acked.to_be_bytes());
        out.extend_from_slice(&self.ack_delay_ms.to_be_bytes());
        out.extend_from_slice(&self.first_ack_range.to_be_bytes());
        let cnt = self.ranges.len().min(MAX_ACK_RANGES);
        out.push(cnt as u8);
        for &(gap, len) in &self.ranges[..cnt] {
            out.extend_from_slice(&gap.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
        out.extend_from_slice(&self.recv_acked_total.to_be_bytes());
        out.extend_from_slice(&self.recv_lost_total.to_be_bytes());
    }

    pub fn decode(data: &[u8]) -> Result<(Self, usize)> {
        if data.len() < 13 {
            return Err(MirageError::Protocol("truncated ACK header".into()));
        }
        let largest_acked = u64::from_be_bytes(data[0..8].try_into().expect("8"));
        let ack_delay_ms = u16::from_be_bytes(data[8..10].try_into().expect("2"));
        let first_ack_range = u16::from_be_bytes(data[10..12].try_into().expect("2"));
        let range_count = data[12] as usize;
        if range_count > MAX_ACK_RANGES {
            return Err(MirageError::Protocol("too many ACK ranges".into()));
        }
        let need = 13 + range_count * 4 + 8;
        if data.len() < need {
            return Err(MirageError::Protocol("truncated ACK ranges".into()));
        }
        let mut ranges = Vec::with_capacity(range_count);
        let mut off = 13;
        for _ in 0..range_count {
            let gap = u16::from_be_bytes(data[off..off + 2].try_into().expect("2"));
            let len = u16::from_be_bytes(data[off + 2..off + 4].try_into().expect("2"));
            if len == 0 {
                return Err(MirageError::Protocol("zero-length ACK range".into()));
            }
            ranges.push((gap, len));
            off += 4;
        }
        let recv_acked_total = u32::from_be_bytes(data[off..off + 4].try_into().expect("4"));
        let recv_lost_total = u32::from_be_bytes(data[off + 4..off + 8].try_into().expect("4"));
        Ok((
            Self {
                largest_acked,
                ack_delay_ms,
                first_ack_range,
                ranges,
                recv_acked_total,
                recv_lost_total,
            },
            off + 8,
        ))
    }

    /// Returns inclusive `(lo, hi)` packet number ranges from highest to lowest.
    pub fn ack_intervals(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::with_capacity(1 + self.ranges.len());
        let first_lo = self.largest_acked.saturating_sub(self.first_ack_range as u64);
        out.push((first_lo, self.largest_acked));
        let mut prev_lo = first_lo;
        for &(gap, len) in &self.ranges {
            let skip = (gap as u64).saturating_add(1);
            if prev_lo < skip {
                break;
            }
            let hi = prev_lo - skip;
            let lo = hi.saturating_sub((len - 1) as u64);
            out.push((lo, hi));
            prev_lo = lo;
        }
        out
    }

    pub fn contains(&self, pn: u64) -> bool {
        if pn > self.largest_acked {
            return false;
        }
        for (lo, hi) in self.ack_intervals() {
            if pn >= lo && pn <= hi {
                return true;
            }
            if pn > hi {
                return false;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub enum RudpFrame {
    Ack(AckFrame),
    StreamOpen {
        stream_id: u32,
        target: TargetAddr,
    },
    StreamData {
        stream_id: u32,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    },
    StreamReset {
        stream_id: u32,
    },
    StreamWindow {
        stream_id: u32,
        max_offset: u64,
    },
    Ping {
        ts_ms: u32,
    },
    Pong {
        ts_ms: u32,
    },
    ConnClose {
        reason: u8,
    },
    UdpDatagram {
        udp_sid: u32,
        target: TargetAddr,
        payload: Vec<u8>,
    },
}

impl RudpFrame {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            RudpFrame::Ack(ack) => ack.encode(out),
            RudpFrame::StreamOpen { stream_id, target } => {
                out.push(FRAME_STREAM_OPEN);
                out.extend_from_slice(&stream_id.to_be_bytes());
                target.encode(out)?;
            }
            RudpFrame::StreamData {
                stream_id,
                offset,
                fin,
                data,
            } => {
                if data.len() > RUDP_MAX_STREAM_DATA {
                    return Err(MirageError::Protocol("STREAM_DATA too large".into()));
                }
                out.push(FRAME_STREAM_DATA);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.push(u8::from(*fin));
                out.extend_from_slice(data);
            }
            RudpFrame::StreamReset { stream_id } => {
                out.push(FRAME_STREAM_RESET);
                out.extend_from_slice(&stream_id.to_be_bytes());
            }
            RudpFrame::StreamWindow {
                stream_id,
                max_offset,
            } => {
                out.push(FRAME_STREAM_WINDOW);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&max_offset.to_be_bytes());
            }
            RudpFrame::Ping { ts_ms } => {
                out.push(FRAME_PING);
                out.extend_from_slice(&ts_ms.to_be_bytes());
            }
            RudpFrame::Pong { ts_ms } => {
                out.push(FRAME_PONG);
                out.extend_from_slice(&ts_ms.to_be_bytes());
            }
            RudpFrame::ConnClose { reason } => {
                out.push(FRAME_CONN_CLOSE);
                out.push(*reason);
            }
            RudpFrame::UdpDatagram {
                udp_sid,
                target,
                payload,
            } => {
                if payload.len() > RUDP_MAX_STREAM_DATA {
                    return Err(MirageError::Protocol("UDP_DATAGRAM too large".into()));
                }
                out.push(FRAME_UDP_DATAGRAM);
                out.extend_from_slice(&udp_sid.to_be_bytes());
                target.encode(out)?;
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
        Ok(())
    }

    pub fn encoded_len_hint(&self) -> usize {
        match self {
            RudpFrame::Ack(ack) => ack.encoded_len(),
            RudpFrame::StreamOpen { target, .. } => {
                5 + match target {
                    TargetAddr::None => 1,
                    TargetAddr::V4(_, _) => 7,
                    TargetAddr::V6(_, _) => 19,
                    TargetAddr::Domain(d, _) => 4 + d.len(),
                }
            }
            RudpFrame::StreamData { data, .. } => 16 + data.len(),
            RudpFrame::StreamReset { .. } => 5,
            RudpFrame::StreamWindow { .. } => 13,
            RudpFrame::Ping { .. } | RudpFrame::Pong { .. } => 5,
            RudpFrame::ConnClose { .. } => 2,
            RudpFrame::UdpDatagram { target, payload, .. } => {
                7 + payload.len()
                    + match target {
                        TargetAddr::None => 1,
                        TargetAddr::V4(_, _) => 7,
                        TargetAddr::V6(_, _) => 19,
                        TargetAddr::Domain(d, _) => 4 + d.len(),
                    }
            }
        }
    }

    pub fn is_retransmittable(&self) -> bool {
        matches!(
            self,
            RudpFrame::StreamOpen { .. }
                | RudpFrame::StreamData { .. }
                | RudpFrame::StreamReset { .. }
                | RudpFrame::StreamWindow { .. }
                | RudpFrame::Ping { .. }
                | RudpFrame::ConnClose { .. }
        )
    }

    pub fn decode_all(mut data: &[u8]) -> Result<Vec<Self>> {
        let mut frames = Vec::new();
        while !data.is_empty() {
            let ftype = data[0];
            data = &data[1..];
            match ftype {
                FRAME_PAD => break,
                FRAME_ACK => {
                    let (ack, n) = AckFrame::decode(data)?;
                    frames.push(RudpFrame::Ack(ack));
                    data = &data[n..];
                }
                FRAME_STREAM_OPEN => {
                    if data.len() < 5 {
                        return Err(MirageError::Protocol("truncated STREAM_OPEN".into()));
                    }
                    let stream_id = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    let (target, n) = TargetAddr::decode(&data[4..])?;
                    frames.push(RudpFrame::StreamOpen { stream_id, target });
                    data = &data[4 + n..];
                }
                FRAME_STREAM_DATA => {
                    if data.len() < 15 {
                        return Err(MirageError::Protocol("truncated STREAM_DATA".into()));
                    }
                    let stream_id = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    let offset = u64::from_be_bytes(data[4..12].try_into().expect("8"));
                    let len = u16::from_be_bytes(data[12..14].try_into().expect("2")) as usize;
                    let fin = data[14] != 0;
                    if len > RUDP_MAX_STREAM_DATA || data.len() < 15 + len {
                        return Err(MirageError::Protocol("invalid STREAM_DATA length".into()));
                    }
                    let payload = data[15..15 + len].to_vec();
                    frames.push(RudpFrame::StreamData {
                        stream_id,
                        offset,
                        fin,
                        data: payload,
                    });
                    data = &data[15 + len..];
                }
                FRAME_STREAM_RESET => {
                    if data.len() < 4 {
                        return Err(MirageError::Protocol("truncated STREAM_RESET".into()));
                    }
                    let stream_id = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    frames.push(RudpFrame::StreamReset { stream_id });
                    data = &data[4..];
                }
                FRAME_STREAM_WINDOW => {
                    if data.len() < 12 {
                        return Err(MirageError::Protocol("truncated STREAM_WINDOW".into()));
                    }
                    let stream_id = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    let max_offset = u64::from_be_bytes(data[4..12].try_into().expect("8"));
                    frames.push(RudpFrame::StreamWindow {
                        stream_id,
                        max_offset,
                    });
                    data = &data[12..];
                }
                FRAME_PING => {
                    if data.len() < 4 {
                        return Err(MirageError::Protocol("truncated PING".into()));
                    }
                    let ts_ms = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    frames.push(RudpFrame::Ping { ts_ms });
                    data = &data[4..];
                }
                FRAME_PONG => {
                    if data.len() < 4 {
                        return Err(MirageError::Protocol("truncated PONG".into()));
                    }
                    let ts_ms = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    frames.push(RudpFrame::Pong { ts_ms });
                    data = &data[4..];
                }
                FRAME_CONN_CLOSE => {
                    if data.is_empty() {
                        return Err(MirageError::Protocol("truncated CONN_CLOSE".into()));
                    }
                    frames.push(RudpFrame::ConnClose { reason: data[0] });
                    data = &data[1..];
                }
                FRAME_UDP_DATAGRAM => {
                    if data.len() < 7 {
                        return Err(MirageError::Protocol("truncated UDP_DATAGRAM".into()));
                    }
                    let udp_sid = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                    let (target, n) = TargetAddr::decode(&data[4..])?;
                    let off = 4 + n;
                    if data.len() < off + 2 {
                        return Err(MirageError::Protocol("truncated UDP_DATAGRAM len".into()));
                    }
                    let len = u16::from_be_bytes(data[off..off + 2].try_into().expect("2")) as usize;
                    if data.len() < off + 2 + len {
                        return Err(MirageError::Protocol("truncated UDP_DATAGRAM payload".into()));
                    }
                    let payload = data[off + 2..off + 2 + len].to_vec();
                    frames.push(RudpFrame::UdpDatagram {
                        udp_sid,
                        target,
                        payload,
                    });
                    data = &data[off + 2 + len..];
                }
                other => {
                    return Err(MirageError::Protocol(format!(
                        "unknown RUDP frame type: {other:#x}"
                    )));
                }
            }
        }
        Ok(frames)
    }
}

// --- Delay-Guarded Brutal Congestion Controller + Token-Bucket Pacer ---

#[derive(Debug, Clone)]
pub struct BrutalController {
    target_bps: f64,
    srtt: Duration,
    min_rtt_cur: Duration,
    min_rtt_prev: Duration,
    min_rtt_win_start: Instant,
    rtt_samples: u32,
    buckets: [(u64, u64, u64); BRUTAL_BUCKETS], // (epoch_sec, acked, lost)
    tokens: f64,
    last_refill: Instant,
    started_at: Instant,
}

impl BrutalController {
    pub fn new(target_kbps: u32, now: Instant) -> Self {
        let target_bps = (target_kbps.max(500) as f64) * 1000.0;
        let init_burst = 2.0 * MAX_RUDP_WIRE as f64;
        Self {
            target_bps,
            srtt: Duration::from_millis(200),
            min_rtt_cur: Duration::from_millis(200),
            min_rtt_prev: Duration::from_millis(200),
            min_rtt_win_start: now,
            rtt_samples: 0,
            buckets: [(0, 0, 0); BRUTAL_BUCKETS],
            tokens: init_burst,
            last_refill: now,
            started_at: now,
        }
    }

    pub fn min_rtt(&self) -> Duration {
        self.min_rtt_cur.min(self.min_rtt_prev)
    }

    fn bucket_mut(&mut self, now: Instant) -> &mut (u64, u64, u64) {
        let sec = now.duration_since(self.started_at).as_secs();
        let idx = (sec as usize) % BRUTAL_BUCKETS;
        if self.buckets[idx].0 != sec {
            self.buckets[idx] = (sec, 0, 0);
        }
        &mut self.buckets[idx]
    }

    pub fn record_ack(&mut self, count: u64, now: Instant) {
        self.bucket_mut(now).1 += count;
    }

    pub fn record_loss(&mut self, count: u64, now: Instant) {
        self.bucket_mut(now).2 += count;
    }

    pub fn update_rtt(&mut self, sample: Duration, now: Instant) {
        let clamped = sample.clamp(Duration::from_millis(1), Duration::from_secs(5));
        if self.rtt_samples == 0 {
            self.srtt = clamped;
            self.min_rtt_cur = clamped;
            self.min_rtt_prev = clamped;
            self.min_rtt_win_start = now;
        } else {
            // Jacobson-style EWMA (alpha = 1/4 for responsive evening-peak tracking)
            let s = self.srtt.as_secs_f64();
            let r = clamped.as_secs_f64();
            self.srtt = Duration::from_secs_f64(0.75 * s + 0.25 * r);
            if now.duration_since(self.min_rtt_win_start).as_secs() >= MIN_RTT_WINDOW_SECS {
                self.min_rtt_prev = self.min_rtt_cur;
                self.min_rtt_cur = clamped;
                self.min_rtt_win_start = now;
            } else if clamped < self.min_rtt_cur {
                self.min_rtt_cur = clamped;
            }
        }
        self.rtt_samples = self.rtt_samples.saturating_add(1);
    }

    pub fn sample_count(&self, now: Instant) -> u64 {
        let cur_sec = now.duration_since(self.started_at).as_secs();
        let mut total = 0u64;
        for &(sec, a, l) in &self.buckets {
            if cur_sec.saturating_sub(sec) < BRUTAL_BUCKETS as u64 {
                total += a + l;
            }
        }
        total
    }

    pub fn ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = now.duration_since(self.started_at).as_secs();
        let mut acked = 0u64;
        let mut lost = 0u64;
        for &(sec, a, l) in &self.buckets {
            if cur_sec.saturating_sub(sec) < BRUTAL_BUCKETS as u64 {
                acked += a;
                lost += l;
            }
        }
        let total = acked + lost;
        if total < BRUTAL_MIN_SAMPLES {
            return 1.0;
        }
        (acked as f64 / total as f64).clamp(BRUTAL_MIN_ACK_RATE, 1.0)
    }

    pub fn loss_rate(&self, now: Instant) -> f64 {
        1.0 - self.ack_rate(now)
    }

    pub fn delay_scale(&self) -> f64 {
        if self.rtt_samples < 4 {
            return 1.0;
        }
        let srtt_ms = self.srtt.as_secs_f64() * 1000.0;
        let min_ms = self.min_rtt().as_secs_f64() * 1000.0;
        if srtt_ms > min_ms + 40.0 {
            ((min_ms + 25.0) / srtt_ms).clamp(0.25, 1.0)
        } else {
            1.0
        }
    }

    pub fn pace_bps(&self, now: Instant) -> f64 {
        let delay_scale = self.delay_scale();
        let full_bps = if delay_scale < 1.0 {
            // Do not amplify send rate into a bloated queue.
            self.target_bps * delay_scale
        } else {
            let comp_ack = self.ack_rate(now).max(BRUTAL_MAX_LOSS_COMP_ACK_RATE);
            self.target_bps / comp_ack
        };
        let ramp_dur = self.srtt.max(Duration::from_millis(80));
        let elapsed = now.duration_since(self.started_at);
        if elapsed < ramp_dur {
            let start = self.target_bps.min(BRUTAL_INITIAL_CAP_BPS);
            let frac = elapsed.as_secs_f64() / ramp_dur.as_secs_f64();
            start + (full_bps - start) * frac.clamp(0.0, 1.0)
        } else {
            full_bps
        }
    }

    pub fn cwnd_bytes(&self, now: Instant) -> usize {
        let bdp = (self.pace_bps(now) / 8.0)
            * self.min_rtt().max(Duration::from_millis(80)).as_secs_f64()
            * 1.5;
        (bdp as usize).clamp(64 * 1024, MAX_CWND_BYTES)
    }

    pub fn pto(&self) -> Duration {
        let raw = self.srtt.mul_f64(1.25) + Duration::from_millis(30);
        raw.clamp(Duration::from_millis(150), Duration::from_millis(1000))
    }

    pub fn refill(&mut self, now: Instant) {
        let dt = now.duration_since(self.last_refill).as_secs_f64().clamp(0.0, 0.25);
        self.last_refill = now;
        let bytes_per_sec = self.pace_bps(now) / 8.0;
        let burst = 2.0 * MAX_RUDP_WIRE as f64;
        self.tokens = (self.tokens + bytes_per_sec * dt).min(burst);
    }

    pub fn try_consume(&mut self, bytes: usize, now: Instant) -> Option<Duration> {
        self.refill(now);
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            None
        } else {
            let deficit = need - self.tokens;
            let bytes_per_sec = (self.pace_bps(now) / 8.0).max(1000.0);
            Some(Duration::from_secs_f64(deficit / bytes_per_sec).max(Duration::from_micros(250)))
        }
    }

    pub fn fec_k(&self, mode: FecMode, now: Instant) -> Option<u8> {
        match mode {
            FecMode::Off => None,
            FecMode::On => Some(6),
            FecMode::Auto => {
                let loss = self.loss_rate(now);
                if loss >= 0.10 {
                    Some(4)
                } else if loss >= 0.03 {
                    Some(8)
                } else {
                    None
                }
            }
        }
    }
}

// --- Adaptive XOR FEC encoder/decoder ---

pub struct FecEncoder {
    group_id: u32,
    k: u8,
    idx: u8,
    xor: Vec<u8>,
}

impl Default for FecEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecEncoder {
    pub fn new() -> Self {
        Self {
            group_id: 1,
            k: 0,
            idx: 0,
            xor: Vec::with_capacity(RUDP_MAX_FEC_FRAMES + 2),
        }
    }

    /// Tag a frames payload for FEC when `target_k` is active.
    /// Returns `(tagged_pt, optional_parity_pt)`.
    pub fn push_data(&mut self, frames: &[u8], target_k: Option<u8>) -> (Vec<u8>, Option<Vec<u8>>) {
        if frames.len() > RUDP_MAX_FEC_FRAMES {
            let mut pt = Vec::with_capacity(1 + frames.len());
            pt.push(PKT_FLAG_NORMAL);
            pt.extend_from_slice(frames);
            return (pt, None);
        }
        let k = if self.idx == 0 {
            match target_k {
                Some(k) if (2..=16).contains(&k) => {
                    self.k = k;
                    self.xor.clear();
                    k
                }
                _ => {
                    let mut pt = Vec::with_capacity(1 + frames.len());
                    pt.push(PKT_FLAG_NORMAL);
                    pt.extend_from_slice(frames);
                    return (pt, None);
                }
            }
        } else {
            self.k
        };

        let gid = self.group_id;
        let idx = self.idx;
        let need_len = 2 + frames.len();
        if self.xor.len() < need_len {
            self.xor.resize(need_len, 0u8);
        }
        let len_bytes = (frames.len() as u16).to_be_bytes();
        self.xor[0] ^= len_bytes[0];
        self.xor[1] ^= len_bytes[1];
        for (dst, &b) in self.xor[2..need_len].iter_mut().zip(frames.iter()) {
            *dst ^= b;
        }

        let mut tagged = Vec::with_capacity(RUDP_FEC_TAG_HDR + frames.len());
        tagged.push(PKT_FLAG_FEC_DATA);
        tagged.extend_from_slice(&gid.to_be_bytes());
        tagged.push(idx);
        tagged.push(k);
        tagged.extend_from_slice(frames);

        self.idx += 1;
        let parity = if self.idx >= k {
            let xor_len = self.xor.len();
            let mut p = Vec::with_capacity(RUDP_FEC_PARITY_HDR + xor_len);
            p.push(PKT_FLAG_FEC_PARITY);
            p.extend_from_slice(&gid.to_be_bytes());
            p.push(k);
            p.extend_from_slice(&(xor_len as u16).to_be_bytes());
            p.extend_from_slice(&self.xor);
            self.group_id = self.group_id.wrapping_add(1).max(1);
            self.idx = 0;
            self.k = 0;
            self.xor.clear();
            Some(p)
        } else {
            None
        };
        (tagged, parity)
    }
}

struct FecRecvGroup {
    k: u8,
    received: HashMap<u8, Vec<u8>>, // idx -> [len_be16 || frames]
    parity: Option<Vec<u8>>,        // xor of all [len_be16 || frames]
    recovered: bool,
}

pub struct FecDecoder {
    groups: BTreeMap<u32, FecRecvGroup>,
}

impl Default for FecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FecDecoder {
    pub fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
        }
    }

    fn trim(&mut self) {
        while self.groups.len() > FEC_RECV_GROUPS {
            if let Some(&oldest) = self.groups.keys().next() {
                self.groups.remove(&oldest);
            }
        }
    }

    fn try_recover(g: &mut FecRecvGroup) -> Option<Vec<u8>> {
        if g.recovered || g.k < 2 {
            return None;
        }
        if g.received.len() != (g.k as usize) - 1 {
            return None;
        }
        let parity = g.parity.as_ref()?;
        if parity.len() < 2 {
            return None;
        }
        let mut buf = parity.clone();
        for pkt in g.received.values() {
            if pkt.len() > buf.len() {
                buf.resize(pkt.len(), 0u8);
            }
            for (dst, &b) in buf.iter_mut().zip(pkt.iter()) {
                *dst ^= b;
            }
        }
        let frames_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if 2 + frames_len > buf.len() || frames_len > RUDP_MAX_FEC_FRAMES {
            return None;
        }
        g.recovered = true;
        Some(buf[2..2 + frames_len].to_vec())
    }

    pub fn insert_data(&mut self, gid: u32, idx: u8, k: u8, frames: &[u8]) -> Option<Vec<u8>> {
        if !(2..=16).contains(&k) || idx >= k || frames.len() > RUDP_MAX_FEC_FRAMES {
            return None;
        }
        let g = self.groups.entry(gid).or_insert_with(|| FecRecvGroup {
            k,
            received: HashMap::with_capacity(k as usize),
            parity: None,
            recovered: false,
        });
        if g.k != k || g.received.contains_key(&idx) {
            return None;
        }
        let mut entry = Vec::with_capacity(2 + frames.len());
        entry.extend_from_slice(&(frames.len() as u16).to_be_bytes());
        entry.extend_from_slice(frames);
        g.received.insert(idx, entry);
        let rec = Self::try_recover(g);
        self.trim();
        rec
    }

    pub fn insert_parity(&mut self, gid: u32, k: u8, xor_bytes: &[u8]) -> Option<Vec<u8>> {
        if !(2..=16).contains(&k) || xor_bytes.len() < 2 || xor_bytes.len() > RUDP_MAX_FEC_FRAMES + 2 {
            return None;
        }
        let g = self.groups.entry(gid).or_insert_with(|| FecRecvGroup {
            k,
            received: HashMap::with_capacity(k as usize),
            parity: None,
            recovered: false,
        });
        if g.k != k || g.parity.is_some() {
            return None;
        }
        g.parity = Some(xor_bytes.to_vec());
        let rec = Self::try_recover(g);
        self.trim();
        rec
    }
}

// --- Stream & Session Core ---

struct InFlightPacket {
    sent_at: Instant,
    size: usize,
    is_parity: bool,
    frames: Vec<RudpFrame>, // only retransmittable frames
}

struct SendStream {
    next_offset: u64,
    max_send_offset: u64,
    pending: VecDeque<u8>,
    fin_queued: bool,
    fin_sent: bool,
    reset: bool,
    space_notify: Arc<Notify>,
}

struct RecvStream {
    next_offset: u64,
    fin_offset: Option<u64>,
    ooo: BTreeMap<u64, Vec<u8>>,
    init_window: u64,
    last_max_sent: u64,
    consumed: u64,
    closed_reader: bool,
    tx: mpsc::Sender<Vec<u8>>,
    win_pending: bool,
}

pub enum IncomingEvent {
    NewStream {
        stream_id: u32,
        target: TargetAddr,
        rx: mpsc::Receiver<Vec<u8>>,
    },
    UdpDatagram {
        udp_sid: u32,
        target: TargetAddr,
        payload: Vec<u8>,
    },
}

struct SharedState {
    closed: bool,
    ctrl_q: VecDeque<RudpFrame>,
    retrans_q: VecDeque<RudpFrame>,
    udp_q: VecDeque<RudpFrame>,
    send_streams: HashMap<u32, SendStream>,
    send_rr: VecDeque<u32>,
    recv_streams: HashMap<u32, RecvStream>,
    closed_streams: HashSet<u32>,
    closed_stream_order: VecDeque<u32>,
    early_stream_data: HashMap<u32, Vec<(u64, bool, Vec<u8>)>>,
    early_data_bytes: usize,
    window_updates: VecDeque<(u32, u64)>,
    next_client_sid: u32,
    init_peer_window: u64,
    local_init_window: u64,
}

impl SharedState {
    fn new(init_peer_window: u64, local_init_window: u64) -> Self {
        Self {
            closed: false,
            ctrl_q: VecDeque::new(),
            retrans_q: VecDeque::new(),
            udp_q: VecDeque::new(),
            send_streams: HashMap::new(),
            send_rr: VecDeque::new(),
            recv_streams: HashMap::new(),
            closed_streams: HashSet::new(),
            closed_stream_order: VecDeque::new(),
            early_stream_data: HashMap::new(),
            early_data_bytes: 0,
            window_updates: VecDeque::new(),
            next_client_sid: 1,
            init_peer_window,
            local_init_window,
        }
    }

    fn enqueue_rr(&mut self, sid: u32) {
        if !self.send_rr.contains(&sid) {
            self.send_rr.push_back(sid);
        }
    }

    fn mark_stream_closed(&mut self, sid: u32) {
        if let Some(items) = self.early_stream_data.remove(&sid) {
            let bytes: usize = items.iter().map(|(_, _, d)| d.len()).sum();
            self.early_data_bytes = self.early_data_bytes.saturating_sub(bytes);
        }
        if self.closed_streams.insert(sid) {
            self.closed_stream_order.push_back(sid);
            while self.closed_stream_order.len() > MAX_CLOSED_STREAMS {
                if let Some(old) = self.closed_stream_order.pop_front() {
                    self.closed_streams.remove(&old);
                }
            }
        }
    }

    fn maybe_reap_stream(&mut self, sid: u32) {
        let send_done = self
            .send_streams
            .get(&sid)
            .is_some_and(|ss| ss.reset || (ss.fin_sent && ss.pending.is_empty()));
        let recv_done = match self.recv_streams.get(&sid) {
            None => true,
            Some(rs) => rs.closed_reader,
        };
        if send_done && recv_done {
            self.send_streams.remove(&sid);
            self.recv_streams.remove(&sid);
            self.mark_stream_closed(sid);
        }
    }
}

fn drain_recv_ooo(rs: &mut RecvStream) {
    while let Some((&off, _)) = rs.ooo.iter().next() {
        if off > rs.next_offset {
            break;
        }
        let chunk = rs.ooo.remove(&off).expect("present");
        let trim = (rs.next_offset.saturating_sub(off)) as usize;
        if trim < chunk.len() {
            let deliver = if trim == 0 {
                chunk
            } else {
                chunk[trim..].to_vec()
            };
            let dlen = deliver.len() as u64;
            match rs.tx.try_send(deliver) {
                Ok(()) => rs.next_offset += dlen,
                Err(mpsc::error::TrySendError::Full(back)) => {
                    rs.ooo.insert(rs.next_offset, back);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    rs.closed_reader = true;
                    break;
                }
            }
        }
    }
    if rs
        .fin_offset
        .is_some_and(|fo| rs.next_offset >= fo && !rs.closed_reader)
    {
        match rs.tx.try_send(Vec::new()) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                rs.closed_reader = true;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Leave closed_reader false so record_consumed retries EOF after reader drains.
            }
        }
    }
}

pub struct RudpSession {
    pub conn_id: u64,
    shared: Arc<StdMutex<SharedState>>,
    notify: Arc<Notify>,
    shutdown: CancellationToken,
    closed: Arc<AtomicBool>,
    hop_notify: Arc<Notify>,
    last_active: Arc<AtomicU64>,
    last_ack_rate_bits: Arc<AtomicU64>,
    has_ack_samples: Arc<AtomicBool>,
    pub fec_mode: FecMode,
}

type StdMutex<T> = std::sync::Mutex<T>;

impl RudpSession {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn last_active_secs(&self) -> u64 {
        self.last_active.load(Ordering::Relaxed)
    }

    pub fn recent_ack_rate(&self) -> (f64, bool) {
        (
            f64::from_bits(self.last_ack_rate_bits.load(Ordering::Relaxed)),
            self.has_ack_samples.load(Ordering::Relaxed),
        )
    }

    pub fn notify_port_hop(&self) {
        self.hop_notify.notify_one();
    }

    pub fn close(&self) {
        let mut g = self.shared.lock().expect("rudp lock");
        if !g.closed {
            g.closed = true;
            g.ctrl_q.push_back(RudpFrame::ConnClose { reason: 0 });
            for st in g.send_streams.values_mut() {
                st.reset = true;
                st.space_notify.notify_waiters();
            }
            g.send_streams.clear();
            g.recv_streams.clear();
        }
        drop(g);
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_one();
        self.shutdown.cancel();
    }

    pub fn send_udp_datagram(&self, udp_sid: u32, target: TargetAddr, payload: Vec<u8>) -> Result<()> {
        if payload.len() > RUDP_MAX_STREAM_DATA {
            return Err(MirageError::Protocol("UDP datagram exceeds RUDP limit".into()));
        }
        let mut g = self.shared.lock().expect("rudp lock");
        if g.closed {
            return Err(MirageError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RUDP session closed",
            )));
        }
        if g.udp_q.len() < 512 {
            g.udp_q.push_back(RudpFrame::UdpDatagram {
                udp_sid,
                target,
                payload,
            });
            drop(g);
            self.notify.notify_one();
        }
        Ok(())
    }

    pub fn open_stream(self: &Arc<Self>, target: TargetAddr) -> Result<RudpStream> {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(4096);
        let space_notify = Arc::new(Notify::new());
        let sid = {
            let mut g = self.shared.lock().expect("rudp lock");
            if g.closed {
                return Err(MirageError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "RUDP session closed",
                )));
            }
            if g.send_streams.len() >= RUDP_MAX_STREAMS {
                return Err(MirageError::Protocol("RUDP stream limit reached".into()));
            }
            let sid = g.next_client_sid;
            g.next_client_sid = g.next_client_sid.wrapping_add(2);
            if g.next_client_sid == 0 {
                g.next_client_sid = 1;
            }
            let max_send = g.init_peer_window;
            let local_win = g.local_init_window;
            g.send_streams.insert(
                sid,
                SendStream {
                    next_offset: 0,
                    max_send_offset: max_send,
                    pending: VecDeque::new(),
                    fin_queued: false,
                    fin_sent: false,
                    reset: false,
                    space_notify: Arc::clone(&space_notify),
                },
            );
            // Prioritize STREAM_OPEN in ctrl_q so new connections bypass bulk queues and cwnd.
            g.ctrl_q.push_back(RudpFrame::StreamOpen {
                stream_id: sid,
                target,
            });
            g.recv_streams.insert(
                sid,
                RecvStream {
                    next_offset: 0,
                    fin_offset: None,
                    ooo: BTreeMap::new(),
                    init_window: local_win,
                    last_max_sent: local_win,
                    consumed: 0,
                    closed_reader: false,
                    tx,
                    win_pending: false,
                },
            );
            sid
        };
        self.notify.notify_one();
        Ok(RudpStream {
            session: Arc::clone(self),
            stream_id: sid,
            rx,
            read_buf: Vec::new(),
            read_off: 0,
            eof: false,
            space_notify,
            send_waiter: None,
        })
    }

    fn attach_server_stream(&self, stream_id: u32, rx: mpsc::Receiver<Vec<u8>>) -> RudpStream {
        let space_notify = {
            let mut g = self.shared.lock().expect("rudp lock");
            let max_send = g.init_peer_window;
            let sn = Arc::new(Notify::new());
            g.send_streams.entry(stream_id).or_insert_with(|| SendStream {
                next_offset: 0,
                max_send_offset: max_send,
                pending: VecDeque::new(),
                fin_queued: false,
                fin_sent: false,
                reset: false,
                space_notify: Arc::clone(&sn),
            });
            sn
        };
        RudpStream {
            session: Arc::new(RudpSession {
                conn_id: self.conn_id,
                shared: Arc::clone(&self.shared),
                notify: Arc::clone(&self.notify),
                shutdown: self.shutdown.clone(),
                closed: Arc::clone(&self.closed),
                hop_notify: Arc::clone(&self.hop_notify),
                last_active: Arc::clone(&self.last_active),
                last_ack_rate_bits: Arc::clone(&self.last_ack_rate_bits),
                has_ack_samples: Arc::clone(&self.has_ack_samples),
                fec_mode: self.fec_mode,
            }),
            stream_id,
            rx,
            read_buf: Vec::new(),
            read_off: 0,
            eof: false,
            space_notify,
            send_waiter: None,
        }
    }

    fn record_consumed(&self, stream_id: u32, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut notify = false;
        {
            let mut g = self.shared.lock().expect("rudp lock");
            let mut closed_now = false;
            if let Some(rs) = g.recv_streams.get_mut(&stream_id) {
                rs.consumed = rs.consumed.saturating_add(bytes as u64);
                drain_recv_ooo(rs);
                closed_now = rs.closed_reader;
                let new_max = rs.consumed + rs.init_window;
                if new_max >= rs.last_max_sent + RUDP_WINDOW_REPLENISH_STEP && !rs.win_pending {
                    rs.last_max_sent = new_max;
                    rs.win_pending = true;
                    g.window_updates.push_back((stream_id, new_max));
                    notify = true;
                }
            }
            if closed_now {
                g.maybe_reap_stream(stream_id);
            }
        }
        if notify {
            self.notify.notify_one();
        }
    }

    fn reset_stream(&self, stream_id: u32) {
        let mut g = self.shared.lock().expect("rudp lock");
        g.send_streams.remove(&stream_id);
        g.recv_streams.remove(&stream_id);
        g.mark_stream_closed(stream_id);
        if !g.closed {
            g.ctrl_q.push_back(RudpFrame::StreamReset { stream_id });
        }
        drop(g);
        self.notify.notify_one();
    }
}

pub struct RudpStream {
    session: Arc<RudpSession>,
    pub stream_id: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_off: usize,
    eof: bool,
    send_waiter: Option<Pin<Box<tokio::sync::futures::Notified<'static>>>>,
    space_notify: Arc<Notify>,
}

impl Drop for RudpStream {
    fn drop(&mut self) {
        self.send_waiter.take();
        let mut g = self.session.shared.lock().expect("rudp lock");
        if let Some(rs) = g.recv_streams.get_mut(&self.stream_id) {
            rs.closed_reader = true;
        }
        if let Some(ss) = g.send_streams.get_mut(&self.stream_id)
            && !ss.fin_queued
            && !ss.reset
        {
            ss.fin_queued = true;
            g.enqueue_rr(self.stream_id);
            drop(g);
            self.session.notify.notify_one();
            return;
        }
        g.maybe_reap_stream(self.stream_id);
    }
}

impl AsyncRead for RudpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_off < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_off).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_off..self.read_off + n]);
            self.read_off += n;
            let sid = self.stream_id;
            if self.read_off >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_off = 0;
            }
            self.session.record_consumed(sid, n);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                let sid = self.stream_id;
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_off = n;
                }
                self.session.record_consumed(sid, n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for RudpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        const MAX_PENDING_PER_STREAM: usize = 512 * 1024;
        loop {
            let mut g = this.session.shared.lock().expect("rudp lock");
            if g.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "RUDP session closed",
                )));
            }
            let Some(st) = g.send_streams.get_mut(&this.stream_id) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "RUDP stream reset",
                )));
            };
            if st.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "RUDP stream reset",
                )));
            }
            if st.fin_queued {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "RUDP stream closed for write",
                )));
            }
            if st.pending.len() < MAX_PENDING_PER_STREAM {
                let avail = MAX_PENDING_PER_STREAM - st.pending.len();
                let n = avail.min(data.len());
                st.pending.extend(&data[..n]);
                g.enqueue_rr(this.stream_id);
                drop(g);
                this.send_waiter = None;
                this.session.notify.notify_one();
                return Poll::Ready(Ok(n));
            }
            drop(g);
            // SAFETY: space_notify is held inside Arc owned by self for lifetime of waiter.
            let notified = this.space_notify.notified();
            let waiter: Pin<Box<tokio::sync::futures::Notified<'static>>> =
                unsafe { std::mem::transmute(Box::pin(notified)) };
            this.send_waiter = Some(waiter);
            match this.send_waiter.as_mut().expect("waiter").as_mut().poll(cx) {
                Poll::Ready(()) => {
                    this.send_waiter = None;
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.session.shared.lock().expect("rudp lock");
        if let Some(st) = g.send_streams.get_mut(&self.stream_id)
            && !st.fin_queued
            && !st.reset
        {
            st.fin_queued = true;
            g.enqueue_rr(self.stream_id);
        }
        drop(g);
        self.session.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

// --- Session Driver (shared by both server and client) ---

struct SessionDriver {
    conn_id: u64,
    is_server: bool,
    send_cipher: DataCipher,
    recv_cipher: DataCipher,
    cc: BrutalController,
    fec_mode: FecMode,
    fec_enc: FecEncoder,
    fec_dec: FecDecoder,
    shared: Arc<StdMutex<SharedState>>,
    notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
    last_active: Arc<AtomicU64>,
    last_ack_rate_bits: Arc<AtomicU64>,
    has_ack_samples: Arc<AtomicBool>,

    next_pkt_num: u64,
    in_flight: BTreeMap<u64, InFlightPacket>,
    bytes_in_flight: usize,
    highest_acked: u64,

    recv_window: SlidingWindow,
    recv_set: BTreeMap<u64, ()>,
    recv_largest: u64,
    recv_largest_at: Instant,
    recv_acked_total: u32,
    recv_lost_total: u32,
    ack_needed: bool,
    unacked_data_pkts: u32,
    ack_deadline: Option<Instant>,
    last_recv_at: Instant,
    last_ping_at: Instant,
    pto_deadline: Option<Instant>,
    last_retrans_at: Instant,

    in_events: Option<mpsc::Sender<IncomingEvent>>,
    decrypt_scratch: Vec<u8>,
    frame_buf: Vec<u8>,
    wire_buf: Vec<u8>,
    pending_parity: VecDeque<Vec<u8>>,
}

impl SessionDriver {
    #[allow(clippy::too_many_arguments)]
    fn new(
        conn_id: u64,
        is_server: bool,
        send_cipher: DataCipher,
        recv_cipher: DataCipher,
        target_kbps: u32,
        fec_mode: FecMode,
        shared: Arc<StdMutex<SharedState>>,
        notify: Arc<Notify>,
        closed: Arc<AtomicBool>,
        last_active: Arc<AtomicU64>,
        last_ack_rate_bits: Arc<AtomicU64>,
        has_ack_samples: Arc<AtomicBool>,
        in_events: Option<mpsc::Sender<IncomingEvent>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            conn_id,
            is_server,
            send_cipher,
            recv_cipher,
            cc: BrutalController::new(target_kbps, now),
            fec_mode,
            fec_enc: FecEncoder::new(),
            fec_dec: FecDecoder::new(),
            shared,
            notify,
            closed,
            last_active,
            last_ack_rate_bits,
            has_ack_samples,
            next_pkt_num: 1,
            in_flight: BTreeMap::new(),
            bytes_in_flight: 0,
            highest_acked: 0,
            recv_window: SlidingWindow::new(),
            recv_set: BTreeMap::new(),
            recv_largest: 0,
            recv_largest_at: now,
            recv_acked_total: 0,
            recv_lost_total: 0,
            ack_needed: false,
            unacked_data_pkts: 0,
            ack_deadline: None,
            last_recv_at: now,
            last_ping_at: now,
            pto_deadline: None,
            last_retrans_at: now,
            in_events,
            decrypt_scratch: Vec::with_capacity(MAX_RUDP_WIRE),
            frame_buf: Vec::with_capacity(RUDP_MAX_FRAMES),
            wire_buf: Vec::with_capacity(MAX_RUDP_WIRE),
            pending_parity: VecDeque::new(),
        }
    }

    fn now_ms(&self) -> u32 {
        self.cc.started_at.elapsed().as_millis() as u32
    }

    fn handle_incoming(&mut self, wire: &[u8], now: Instant) -> bool {
        let Ok((cid, pn)) = open_rudp_packet(&self.recv_cipher, wire, &mut self.decrypt_scratch)
        else {
            return false;
        };
        if cid != self.conn_id || self.decrypt_scratch.is_empty() {
            return false;
        }
        if !self.recv_window.check_and_mark(pn) {
            return false;
        }
        self.last_recv_at = now;
        self.last_active.store(unix_now(), Ordering::Relaxed);

        let pt = std::mem::take(&mut self.decrypt_scratch);
        let pflag = pt[0];
        let body = &pt[1..];
        let mut recovered: Option<Vec<u8>> = None;
        let frames_slice: Option<&[u8]> = match pflag {
            PKT_FLAG_NORMAL => Some(body),
            PKT_FLAG_FEC_DATA => {
                if body.len() >= 6 {
                    let gid = u32::from_be_bytes(body[0..4].try_into().expect("4"));
                    let idx = body[4];
                    let k = body[5];
                    let fr = &body[6..];
                    recovered = self.fec_dec.insert_data(gid, idx, k, fr);
                    Some(fr)
                } else {
                    None
                }
            }
            PKT_FLAG_FEC_PARITY => {
                if body.len() >= 7 {
                    let gid = u32::from_be_bytes(body[0..4].try_into().expect("4"));
                    let k = body[4];
                    let xlen = u16::from_be_bytes(body[5..7].try_into().expect("2")) as usize;
                    if 7 + xlen == body.len() {
                        recovered = self.fec_dec.insert_parity(gid, k, &body[7..]);
                    }
                }
                None
            }
            _ => None,
        };
        let saw_gap = self.recv_largest > 0
            && (pn > self.recv_largest + 1 || pn < self.recv_largest);
        let accepted = match frames_slice {
            Some(fr) => self.process_frames(fr, now, true, saw_gap),
            None => true,
        };
        if accepted {
            self.record_recv_pn(pn, now);
        }
        if let Some(rec) = recovered
            && self.process_frames(&rec, now, false, false)
        {
            self.recv_acked_total = self.recv_acked_total.wrapping_add(1);
        }
        self.decrypt_scratch = pt;
        true
    }

    fn record_recv_pn(&mut self, pn: u64, now: Instant) {
        self.recv_acked_total = self.recv_acked_total.wrapping_add(1);
        let out_of_order = pn < self.recv_largest;
        if pn > self.recv_largest {
            if self.recv_largest > 0 && pn > self.recv_largest + 1 {
                let gap = (pn - self.recv_largest - 1).min(1024) as u32;
                self.recv_lost_total = self.recv_lost_total.saturating_add(gap);
            }
            self.recv_largest = pn;
            self.recv_largest_at = now;
        }
        self.recv_set.insert(pn, ());
        while self.recv_set.len() > 2048 {
            if let Some(&oldest) = self.recv_set.keys().next() {
                self.recv_set.remove(&oldest);
            }
        }
        let _ = out_of_order;
    }

    fn process_frames(
        &mut self,
        raw: &[u8],
        now: Instant,
        count_for_ack: bool,
        saw_gap: bool,
    ) -> bool {
        let Ok(frames) = RudpFrame::decode_all(raw) else {
            return false;
        };
        let mut saw_reliable = false;
        let mut all_accepted = true;
        for frame in frames {
            match frame {
                RudpFrame::Ack(ack) => self.process_ack(ack, now),
                RudpFrame::Ping { ts_ms } => {
                    saw_reliable = true;
                    let mut g = self.shared.lock().expect("rudp lock");
                    g.ctrl_q.push_back(RudpFrame::Pong { ts_ms });
                }
                RudpFrame::Pong { ts_ms } => {
                    let cur = self.now_ms();
                    let rtt_ms = cur.wrapping_sub(ts_ms);
                    if rtt_ms > 0 && rtt_ms < 5000 {
                        self.cc.update_rtt(Duration::from_millis(rtt_ms as u64), now);
                    }
                }
                RudpFrame::ConnClose { .. } => {
                    self.closed.store(true, Ordering::Relaxed);
                    let mut g = self.shared.lock().expect("rudp lock");
                    g.closed = true;
                    for st in g.send_streams.values_mut() {
                        st.reset = true;
                        st.space_notify.notify_waiters();
                    }
                    g.send_streams.clear();
                    g.recv_streams.clear();
                    return true;
                }
                RudpFrame::StreamOpen { stream_id, target } => {
                    saw_reliable = true;
                    if self.is_server {
                        self.handle_server_open(stream_id, target);
                    }
                }
                RudpFrame::StreamData {
                    stream_id,
                    offset,
                    fin,
                    data,
                } => {
                    saw_reliable = true;
                    all_accepted &= self.handle_stream_data(stream_id, offset, fin, data);
                }
                RudpFrame::StreamReset { stream_id } => {
                    saw_reliable = true;
                    let mut g = self.shared.lock().expect("rudp lock");
                    if let Some(mut ss) = g.send_streams.remove(&stream_id) {
                        ss.reset = true;
                        ss.space_notify.notify_waiters();
                    }
                    g.recv_streams.remove(&stream_id);
                    g.mark_stream_closed(stream_id);
                }
                RudpFrame::StreamWindow {
                    stream_id,
                    max_offset,
                } => {
                    saw_reliable = true;
                    let mut g = self.shared.lock().expect("rudp lock");
                    if let Some(ss) = g.send_streams.get_mut(&stream_id)
                        && max_offset > ss.max_send_offset
                    {
                        ss.max_send_offset = max_offset;
                        ss.space_notify.notify_waiters();
                        g.enqueue_rr(stream_id);
                    }
                }
                RudpFrame::UdpDatagram {
                    udp_sid,
                    target,
                    payload,
                } => {
                    if let Some(tx) = &self.in_events {
                        let _ = tx.try_send(IncomingEvent::UdpDatagram {
                            udp_sid,
                            target,
                            payload,
                        });
                    }
                }
            }
        }
        if all_accepted && count_for_ack && saw_reliable {
            self.ack_needed = true;
            self.unacked_data_pkts += 1;
            if saw_gap || self.unacked_data_pkts >= 2 {
                self.ack_deadline = Some(now);
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + RUDP_ACK_DELAY);
            }
        }
        all_accepted
    }

    fn process_ack(&mut self, ack: AckFrame, now: Instant) {
        if ack.largest_acked > self.highest_acked {
            self.highest_acked = ack.largest_acked;
        }
        let intervals = ack.ack_intervals();
        let mut acked_pns = Vec::new();
        for (lo, hi) in &intervals {
            let keys: Vec<u64> = self.in_flight.range(*lo..=*hi).map(|(&k, _)| k).collect();
            acked_pns.extend(keys);
        }
        let mut rtt_sample: Option<Duration> = None;
        let mut acked_count = 0u64;
        for pn in acked_pns {
            if let Some(pkt) = self.in_flight.remove(&pn) {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                acked_count += 1;
                if pn == ack.largest_acked {
                    let raw = now.saturating_duration_since(pkt.sent_at);
                    let delay = Duration::from_millis(ack.ack_delay_ms as u64);
                    rtt_sample = Some(raw.saturating_sub(delay).max(Duration::from_millis(1)));
                }
            }
        }
        if acked_count > 0 {
            self.cc.record_ack(acked_count, now);
        }
        if let Some(r) = rtt_sample {
            self.cc.update_rtt(r, now);
        }

        // RFC 9002 packet-threshold (3) + time-threshold (9/8 * srtt, min 25ms) loss detection.
        let loss_delay = self
            .cc
            .srtt
            .mul_f64(9.0 / 8.0)
            .max(Duration::from_millis(25));
        let pkt_cutoff = self.highest_acked.saturating_sub(REORDER_PKT_THRESHOLD);
        let parity_expire = self.cc.pto().mul_f64(2.0);
        let lost_pns: Vec<u64> = self
            .in_flight
            .iter()
            .filter(|(pn, pkt)| {
                let pn = **pn;
                if pkt.is_parity && now.saturating_duration_since(pkt.sent_at) >= parity_expire {
                    return true;
                }
                (self.highest_acked > REORDER_PKT_THRESHOLD && pn <= pkt_cutoff)
                    || (pn < self.highest_acked
                        && now.saturating_duration_since(pkt.sent_at) >= loss_delay)
            })
            .map(|(&pn, _)| pn)
            .collect();
        if !lost_pns.is_empty() {
            let mut g = self.shared.lock().expect("rudp lock");
            let mut lost_count = 0u64;
            for pn in lost_pns {
                if let Some(pkt) = self.in_flight.remove(&pn) {
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                    lost_count += 1;
                    if !pkt.is_parity {
                        for fr in pkt.frames {
                            g.retrans_q.push_back(fr);
                        }
                    }
                }
            }
            if lost_count > 0 {
                self.cc.record_loss(lost_count, now);
            }
        }
        self.record_ack_stats(now);
        self.update_pto_deadline();
    }

    fn record_ack_stats(&self, now: Instant) {
        if self.cc.sample_count(now) >= BRUTAL_MIN_SAMPLES {
            self.last_ack_rate_bits
                .store(self.cc.ack_rate(now).to_bits(), Ordering::Relaxed);
            self.has_ack_samples.store(true, Ordering::Relaxed);
        }
    }

    fn update_pto_deadline(&mut self) {
        self.pto_deadline = self
            .in_flight
            .values()
            .filter(|p| !p.is_parity)
            .map(|p| p.sent_at)
            .min()
            .map(|oldest| oldest + self.cc.pto());
    }

    fn handle_pto(&mut self, now: Instant) {
        if self.in_flight.is_empty() {
            self.pto_deadline = None;
            return;
        }
        let parity_expire = self.cc.pto().mul_f64(2.0);
        let stale_parity: Vec<u64> = self
            .in_flight
            .iter()
            .filter(|(_, p)| p.is_parity && now.saturating_duration_since(p.sent_at) >= parity_expire)
            .map(|(&pn, _)| pn)
            .collect();
        for pn in stale_parity {
            if let Some(pkt) = self.in_flight.remove(&pn) {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
            }
        }
        let cutoff = now.checked_sub(self.cc.pto()).unwrap_or(now);
        if now.duration_since(self.last_retrans_at) < PTO_COOLDOWN {
            self.pto_deadline = Some(now + PTO_COOLDOWN);
            return;
        }
        self.last_retrans_at = now;
        let expired: Vec<u64> = self
            .in_flight
            .iter()
            .filter(|(_, p)| !p.is_parity && p.sent_at <= cutoff)
            .take(PTO_MAX_BATCH)
            .map(|(&pn, _)| pn)
            .collect();
        if expired.is_empty() {
            self.update_pto_deadline();
            return;
        }
        let mut g = self.shared.lock().expect("rudp lock");
        let mut lost_count = 0u64;
        for pn in expired {
            if let Some(pkt) = self.in_flight.remove(&pn) {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                lost_count += 1;
                for fr in pkt.frames {
                    g.retrans_q.push_back(fr);
                }
            }
        }
        if lost_count > 0 {
            self.cc.record_loss(lost_count, now);
        }
        drop(g);
        self.record_ack_stats(now);
        self.update_pto_deadline();
    }

    fn handle_server_open(&mut self, stream_id: u32, target: TargetAddr) {
        let mut g = self.shared.lock().expect("rudp lock");
        if g.recv_streams.contains_key(&stream_id) || g.closed_streams.contains(&stream_id) {
            return;
        }
        if g.recv_streams.len() >= RUDP_MAX_STREAMS {
            g.ctrl_q.push_back(RudpFrame::StreamReset { stream_id });
            return;
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(4096);
        let local_win = g.local_init_window;
        g.recv_streams.insert(
            stream_id,
            RecvStream {
                next_offset: 0,
                fin_offset: None,
                ooo: BTreeMap::new(),
                init_window: local_win,
                last_max_sent: local_win,
                consumed: 0,
                closed_reader: false,
                tx,
                win_pending: false,
            },
        );
        let early = g.early_stream_data.remove(&stream_id);
        if let Some(ref items) = early {
            let bytes: usize = items.iter().map(|(_, _, d)| d.len()).sum();
            g.early_data_bytes = g.early_data_bytes.saturating_sub(bytes);
        }
        drop(g);
        if let Some(events) = &self.in_events {
            let _ = events.try_send(IncomingEvent::NewStream {
                stream_id,
                target,
                rx,
            });
        }
        if let Some(items) = early {
            for (offset, fin, data) in items {
                let _ = self.handle_stream_data(stream_id, offset, fin, data);
            }
        }
    }

    fn handle_stream_data(&mut self, stream_id: u32, offset: u64, fin: bool, data: Vec<u8>) -> bool {
        let mut g = self.shared.lock().expect("rudp lock");
        let (closed_now, accepted) = if let Some(rs) = g.recv_streams.get_mut(&stream_id) {
            if rs.closed_reader {
                return true;
            }
            let max_allowed = rs.consumed + rs.init_window + 65_536;
            let end = offset.saturating_add(data.len() as u64);
            if offset > max_allowed {
                return false;
            }
            if fin {
                rs.fin_offset = Some(end);
            }
            if end > rs.next_offset {
                let slice = if offset < rs.next_offset {
                    let trim = (rs.next_offset - offset) as usize;
                    data[trim..].to_vec()
                } else {
                    data
                };
                let insert_off = offset.max(rs.next_offset);
                if !slice.is_empty() && !rs.ooo.contains_key(&insert_off) {
                    rs.ooo.insert(insert_off, slice);
                }
            }
            drain_recv_ooo(rs);
            (rs.closed_reader, true)
        } else if g.closed_streams.contains(&stream_id) {
            return true;
        } else {
            let buffered = if self.is_server
                && (g.early_stream_data.contains_key(&stream_id)
                    || g.early_stream_data.len() < MAX_EARLY_STREAM_ENTRIES)
                && g.early_data_bytes + data.len() <= MAX_EARLY_DATA_BYTES
            {
                g.early_data_bytes += data.len();
                g.early_stream_data
                    .entry(stream_id)
                    .or_default()
                    .push((offset, fin, data));
                true
            } else {
                !self.is_server
            };
            return buffered;
        };
        if closed_now {
            g.maybe_reap_stream(stream_id);
        }
        accepted
    }

    fn build_ack_frame(&mut self, now: Instant) -> Option<RudpFrame> {
        if !self.ack_needed || self.recv_set.is_empty() {
            return None;
        }
        let delay_ms = now
            .saturating_duration_since(self.recv_largest_at)
            .as_millis()
            .min(u16::MAX as u128) as u16;
        let ack = AckFrame::from_received(
            self.recv_largest,
            &self.recv_set,
            delay_ms,
            self.recv_acked_total,
            self.recv_lost_total,
        );
        self.ack_needed = false;
        self.unacked_data_pkts = 0;
        self.ack_deadline = None;
        Some(RudpFrame::Ack(ack))
    }

    /// Collect one outgoing packet of frames respecting scheduling priority:
    /// ACK > CONTROL > RETRANSMIT > UDP_DATAGRAM > round-robin STREAM_DATA.
    fn collect_next_packet(&mut self, now: Instant) -> (Vec<RudpFrame>, bool) {
        let mut frames = Vec::new();
        let mut used = 0usize;
        let budget = RUDP_MAX_FEC_FRAMES;

        let ack_due = self.ack_deadline.is_some_and(|d| now >= d);
        if ack_due && let Some(ack) = self.build_ack_frame(now) {
            used += ack.encoded_len_hint();
            frames.push(ack);
        }

        let can_send_data = self.bytes_in_flight < self.cc.cwnd_bytes(now);
        let mut g = self.shared.lock().expect("rudp lock");

        // Flush pending window updates into ctrl_q.
        while let Some((sid, max_off)) = g.window_updates.pop_front() {
            if let Some(rs) = g.recv_streams.get_mut(&sid) {
                rs.win_pending = false;
                g.ctrl_q.push_back(RudpFrame::StreamWindow {
                    stream_id: sid,
                    max_offset: max_off,
                });
            }
        }

        // Control frames (OPEN/RESET/WINDOW/PING/PONG/CONN_CLOSE)
        while let Some(fr) = g.ctrl_q.front() {
            let need = fr.encoded_len_hint();
            if used + need > budget {
                break;
            }
            let fr = g.ctrl_q.pop_front().expect("front");
            used += need;
            frames.push(fr);
        }

        // Retransmits (always allowed even if cwnd full so loss recovery never deadlocks!)
        while let Some(fr) = g.retrans_q.front() {
            let need = fr.encoded_len_hint();
            if used + need > budget {
                break;
            }
            let fr = g.retrans_q.pop_front().expect("front");
            used += need;
            frames.push(fr);
        }

        // Unreliable UDP datagrams over RUDP
        while let Some(fr) = g.udp_q.front() {
            let need = fr.encoded_len_hint();
            if used + need > budget {
                break;
            }
            let fr = g.udp_q.pop_front().expect("front");
            used += need;
            frames.push(fr);
        }

        // Two-pass round-robin: interactive streams (<= 4 KiB pending) strictly ahead of bulk.
        if can_send_data {
            let mut interactive = VecDeque::new();
            let mut bulk = VecDeque::new();
            while let Some(sid) = g.send_rr.pop_front() {
                let is_interactive = g
                    .send_streams
                    .get(&sid)
                    .is_some_and(|st| st.pending.len() <= INTERACTIVE_PENDING_THRESHOLD);
                if is_interactive {
                    interactive.push_back(sid);
                } else {
                    bulk.push_back(sid);
                }
            }
            let mut ordered = Vec::with_capacity(interactive.len() + bulk.len());
            ordered.extend(interactive);
            ordered.extend(bulk);
            for sid in ordered {
                if budget.saturating_sub(used) < 24 {
                    g.send_rr.push_back(sid);
                    continue;
                }
                let mut requeue = false;
                let mut reap = false;
                if let Some(st) = g.send_streams.get_mut(&sid) {
                    if st.reset {
                        reap = true;
                    } else {
                        let room = budget.saturating_sub(used);
                        if room >= 17 {
                            let win_left = st.max_send_offset.saturating_sub(st.next_offset) as usize;
                            let max_chunk = (room - 16).min(RUDP_MAX_STREAM_DATA).min(win_left);
                            if !st.pending.is_empty() && max_chunk > 0 {
                                let n = st.pending.len().min(max_chunk);
                                let mut chunk = Vec::with_capacity(n);
                                for _ in 0..n {
                                    chunk.push(st.pending.pop_front().expect("len"));
                                }
                                let off = st.next_offset;
                                st.next_offset += n as u64;
                                let fin = st.fin_queued && st.pending.is_empty() && !st.fin_sent;
                                if fin {
                                    st.fin_sent = true;
                                }
                                used += 16 + n;
                                frames.push(RudpFrame::StreamData {
                                    stream_id: sid,
                                    offset: off,
                                    fin,
                                    data: chunk,
                                });
                                if st.pending.len() < 384 * 1024 {
                                    st.space_notify.notify_waiters();
                                }
                                requeue = !st.pending.is_empty() || (st.fin_queued && !st.fin_sent);
                                if st.fin_sent && st.pending.is_empty() {
                                    reap = true;
                                }
                            } else if st.pending.is_empty() && st.fin_queued && !st.fin_sent {
                                st.fin_sent = true;
                                let off = st.next_offset;
                                used += 16;
                                frames.push(RudpFrame::StreamData {
                                    stream_id: sid,
                                    offset: off,
                                    fin: true,
                                    data: Vec::new(),
                                });
                                reap = true;
                            } else if !st.pending.is_empty() {
                                requeue = true;
                            }
                        } else {
                            requeue = true;
                        }
                    }
                }
                if reap {
                    g.maybe_reap_stream(sid);
                } else if requeue {
                    g.send_rr.push_back(sid);
                }
            }
        }
        drop(g);

        // Opportunistically piggyback pending ACK if we are sending a packet anyway.
        if !frames.is_empty() && self.ack_needed && !frames.iter().any(|f| matches!(f, RudpFrame::Ack(_))) {
            let ack_len = self.recv_set.len().min(MAX_ACK_RANGES) * 4 + 22;
            if used + ack_len <= budget
                && let Some(ack) = self.build_ack_frame(now)
            {
                frames.insert(0, ack);
            }
        }

        let is_pure_ack_or_pong = !frames.is_empty()
            && frames
                .iter()
                .all(|f| matches!(f, RudpFrame::Ack(_) | RudpFrame::Pong { .. }));
        (frames, is_pure_ack_or_pong)
    }

    fn has_queued_data(&self) -> bool {
        let g = self.shared.lock().expect("rudp lock");
        !g.ctrl_q.is_empty() || !g.retrans_q.is_empty() || !g.send_rr.is_empty()
    }

    fn estimate_wire_size(frames: &[RudpFrame]) -> usize {
        frames
            .iter()
            .map(RudpFrame::encoded_len_hint)
            .sum::<usize>()
            .saturating_add(40)
            .clamp(64, MAX_RUDP_WIRE)
    }

    async fn send_parity_packet(
        &mut self,
        sock: &UdpSocket,
        peer: Option<SocketAddr>,
        parity_pt: &[u8],
    ) {
        let pn = self.next_pkt_num;
        self.next_pkt_num += 1;
        if seal_rudp_packet(&self.send_cipher, self.conn_id, pn, parity_pt, &mut self.wire_buf)
            .is_ok()
        {
            let res = match peer {
                Some(addr) => sock.send_to(&self.wire_buf, addr).await,
                None => sock.send(&self.wire_buf).await,
            };
            if res.is_ok() {
                let now = Instant::now();
                let sz = self.wire_buf.len();
                self.bytes_in_flight += sz;
                self.in_flight.insert(
                    pn,
                    InFlightPacket {
                        sent_at: now,
                        size: sz,
                        is_parity: true,
                        frames: Vec::new(),
                    },
                );
            }
        }
    }

    async fn send_frames(
        &mut self,
        sock: &UdpSocket,
        peer: Option<SocketAddr>,
        frames: Vec<RudpFrame>,
        is_pure_ack_or_pong: bool,
        now: Instant,
    ) {
        self.frame_buf.clear();
        for f in &frames {
            if f.encode(&mut self.frame_buf).is_err() {
                return;
            }
        }
        let has_reliable = frames.iter().any(RudpFrame::is_retransmittable);
        let has_ctrl = frames.iter().any(|f| {
            matches!(
                f,
                RudpFrame::StreamOpen { .. }
                    | RudpFrame::StreamReset { .. }
                    | RudpFrame::StreamWindow { .. }
            )
        });
        let has_stream_data = frames
            .iter()
            .any(|f| matches!(f, RudpFrame::StreamData { .. }));
        let (pt, parity_opt) = if has_reliable && !is_pure_ack_or_pong {
            let k = self.cc.fec_k(self.fec_mode, now);
            self.fec_enc.push_data(&self.frame_buf, k)
        } else {
            let mut pt = Vec::with_capacity(1 + self.frame_buf.len());
            pt.push(PKT_FLAG_NORMAL);
            pt.extend_from_slice(&self.frame_buf);
            (pt, None)
        };
        let pn = self.next_pkt_num;
        self.next_pkt_num += 1;
        if seal_rudp_packet(&self.send_cipher, self.conn_id, pn, &pt, &mut self.wire_buf).is_err() {
            return;
        }
        let res = match peer {
            Some(addr) => sock.send_to(&self.wire_buf, addr).await,
            None => sock.send(&self.wire_buf).await,
        };
        if res.is_ok() && !is_pure_ack_or_pong {
            let sz = self.wire_buf.len();
            let retrans: Vec<RudpFrame> = frames
                .into_iter()
                .filter(RudpFrame::is_retransmittable)
                .collect();
            if !retrans.is_empty() {
                self.bytes_in_flight += sz;
                self.in_flight.insert(
                    pn,
                    InFlightPacket {
                        sent_at: now,
                        size: sz,
                        is_parity: false,
                        frames: retrans,
                    },
                );
                if self.pto_deadline.is_none() {
                    self.pto_deadline = Some(now + self.cc.pto());
                }
            }
        }
        // Enqueue FEC parity for paced transmission (never burst unpaced).
        if let Some(p) = parity_opt
            && self.pending_parity.len() < MAX_PENDING_PARITY
        {
            self.pending_parity.push_back(p);
        }
        // Proactive paced duplicate for critical control/tail packets under >=3% loss.
        if !is_pure_ack_or_pong
            && self.fec_mode != FecMode::Off
            && self.cc.loss_rate(now) >= 0.03
            && self.pending_parity.len() < MAX_PENDING_PARITY
            && (has_ctrl
                || (has_stream_data
                    && self.frame_buf.len() <= SMALL_TAIL_DUP_BYTES
                    && !self.has_queued_data()))
        {
            let mut dup = Vec::with_capacity(1 + self.frame_buf.len());
            dup.push(PKT_FLAG_NORMAL);
            dup.extend_from_slice(&self.frame_buf);
            self.pending_parity.push_back(dup);
        }
    }

    fn next_timer(&self, now: Instant) -> Duration {
        let mut d = Duration::from_millis(200);
        if let Some(ad) = self.ack_deadline {
            d = d.min(ad.saturating_duration_since(now));
        }
        if let Some(pd) = self.pto_deadline {
            d = d.min(pd.saturating_duration_since(now));
        }
        let ka = (self.last_ping_at + RUDP_KEEPALIVE_INTERVAL).saturating_duration_since(now);
        d.min(ka).max(Duration::from_millis(1))
    }
}

// --- Server-side RUDP Registry & Handler ---

struct CachedAccept {
    created_at: Instant,
    creator_seq: u64,
    c_eph_pub: [u8; 32],
    accept_payload: Vec<u8>,
}

pub struct ServerRudpEntry {
    pub tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    pub last_active: Arc<AtomicU64>,
    pub shutdown: CancellationToken,
}

pub struct ServerRudpManager {
    pub sessions: HashMap<u64, ServerRudpEntry>,
    accept_cache: HashMap<u64, CachedAccept>,
    max_sessions: usize,
    max_down_kbps: u32,
    max_up_kbps: u32,
}

impl ServerRudpManager {
    pub fn new(max_sessions: usize, max_down_mbps: u32, max_up_mbps: u32) -> Self {
        Self {
            sessions: HashMap::new(),
            accept_cache: HashMap::new(),
            max_sessions: max_sessions.max(1),
            max_down_kbps: max_down_mbps.max(1) * 1000,
            max_up_kbps: max_up_mbps.max(1) * 1000,
        }
    }

    pub fn evict(&mut self) {
        let now = Instant::now();
        self.accept_cache
            .retain(|_, v| now.duration_since(v.created_at) < RUDP_ACCEPT_CACHE_TTL);
        let now_u = unix_now();
        self.sessions.retain(|_, e| {
            let alive = !e.shutdown.is_cancelled()
                && now_u.saturating_sub(e.last_active.load(Ordering::Relaxed))
                    < RUDP_IDLE_TIMEOUT.as_secs();
            if !alive {
                e.shutdown.cancel();
            }
            alive
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_init(
        &mut self,
        c_nonce24: [u8; NONCE24_LEN],
        seq: u64,
        payload: &[u8],
        peer: SocketAddr,
        srv_sock: Arc<UdpSocket>,
        psk: Arc<SecretKey>,
        udp_cache: Arc<UdpEpochCipherCache>,
        cipher_pref: CipherPreference,
        allow_private_targets: bool,
        shaping: ShapingConfig,
        tailscale: Option<Arc<crate::tailscale::TailscaleBridge>>,
        parent_shutdown: CancellationToken,
    ) {
        let Ok(init) = RudpInitPayload::decode(payload) else {
            return;
        };
        if let Some(cached) = self.accept_cache.get(&init.conn_id) {
            if cached.c_eph_pub != init.c_eph_pub {
                return;
            }
            if let Ok(mut rng) = SessionRng::from_os() {
                let mut wire = Vec::with_capacity(MAX_RUDP_WIRE);
                let now = unix_now();
                if encode_udp_datagram_into(
                    &udp_cache,
                    &mut rng,
                    UDP_DIR_RUDP_ACCEPT,
                    init.conn_id,
                    cached.creator_seq,
                    now,
                    &TargetAddr::None,
                    &cached.accept_payload,
                    now,
                    shaping.udp_max_wire_size,
                    0,
                    &mut wire,
                )
                .is_ok()
                {
                    let _ = srv_sock.send_to(&wire, peer).await;
                }
            }
            return;
        }

        if self.sessions.len() >= self.max_sessions {
            return;
        }
        let Ok(chosen_cipher) = select_server_cipher(cipher_pref, init.cipher_offer, init.cipher_prefer)
        else {
            return;
        };
        let (s_eph_secret, s_eph_pub) = x25519_keypair();
        let Ok(shared) = x25519_dh(s_eph_secret, init.c_eph_pub) else {
            return;
        };
        let Ok(server_salt) = random_bytes::<SALT16_LEN>() else {
            return;
        };
        let req_down = if init.down_kbps == 0 {
            50_000
        } else {
            init.down_kbps
        };
        let req_up = if init.up_kbps == 0 {
            20_000
        } else {
            init.up_kbps
        };
        let granted_down_kbps = req_down.min(self.max_down_kbps);
        let granted_up_kbps = req_up.min(self.max_up_kbps);
        let fec_mode = if (init.flags & RUDP_INIT_FLAG_FEC) != 0 {
            FecMode::Auto
        } else {
            FecMode::Off
        };

        let accept = RudpAcceptPayload {
            conn_id: init.conn_id,
            server_salt,
            s_eph_pub,
            chosen_cipher,
            granted_down_kbps,
            granted_up_kbps,
            flags: init.flags & RUDP_INIT_FLAG_FEC,
        };
        let Ok(accept_payload) = accept.encode() else {
            return;
        };
        let keys = derive_rudp_keys(
            &psk,
            &shared,
            init.conn_id,
            &c_nonce24,
            &server_salt,
            &init.c_eph_pub,
            &s_eph_pub,
            chosen_cipher,
        );

        let (pkt_tx, mut pkt_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(2048);
        let (ev_tx, mut ev_rx) = mpsc::channel::<IncomingEvent>(256);
        let shutdown = parent_shutdown.child_token();
        let last_active = Arc::new(AtomicU64::new(unix_now()));
        let last_ack_rate_bits = Arc::new(AtomicU64::new(1.0f64.to_bits()));
        let has_ack_samples = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let shared_state = Arc::new(StdMutex::new(SharedState::new(
            RUDP_CLIENT_INIT_WINDOW,
            RUDP_SERVER_INIT_WINDOW,
        )));

        let session = Arc::new(RudpSession {
            conn_id: init.conn_id,
            shared: Arc::clone(&shared_state),
            notify: Arc::clone(&notify),
            shutdown: shutdown.clone(),
            closed: Arc::clone(&closed),
            hop_notify: Arc::new(Notify::new()),
            last_active: Arc::clone(&last_active),
            last_ack_rate_bits: Arc::clone(&last_ack_rate_bits),
            has_ack_samples: Arc::clone(&has_ack_samples),
            fec_mode,
        });

        self.accept_cache.insert(
            init.conn_id,
            CachedAccept {
                created_at: Instant::now(),
                creator_seq: seq,
                c_eph_pub: init.c_eph_pub,
                accept_payload: accept_payload.clone(),
            },
        );
        self.sessions.insert(
            init.conn_id,
            ServerRudpEntry {
                tx: pkt_tx,
                last_active: Arc::clone(&last_active),
                shutdown: shutdown.clone(),
            },
        );

        // Send ACCEPT immediately
        if let Ok(mut rng) = SessionRng::from_os() {
            let mut wire = Vec::with_capacity(MAX_RUDP_WIRE);
            let now = unix_now();
            if encode_udp_datagram_into(
                &udp_cache,
                &mut rng,
                UDP_DIR_RUDP_ACCEPT,
                init.conn_id,
                seq,
                now,
                &TargetAddr::None,
                &accept_payload,
                now,
                shaping.udp_max_wire_size,
                0,
                &mut wire,
            )
            .is_ok()
            {
                let _ = srv_sock.send_to(&wire, peer).await;
            }
        }

        info!(
            "RUDP session {} opened from {peer} cipher={:?} down={}kbps up={}kbps fec={:?}",
            init.conn_id, chosen_cipher, granted_down_kbps, granted_up_kbps, fec_mode
        );

        // Spawn upstream dispatcher (streams + UDP datagrams)
        let disp_sess = Arc::clone(&session);
        let disp_shut = shutdown.clone();
        let disp_ts = tailscale;
        let ts_udp_sem = Arc::new(tokio::sync::Semaphore::new(64));
        tokio::spawn(async move {
            let udp_socks: Arc<Mutex<ServerUdpSockMap>> = Arc::new(Mutex::new(HashMap::new()));
            loop {
                tokio::select! {
                    _ = disp_shut.cancelled() => break,
                    ev = ev_rx.recv() => {
                        let Some(ev) = ev else { break; };
                        match ev {
                            IncomingEvent::NewStream { stream_id, target, rx } => {
                                let sess = Arc::clone(&disp_sess);
                                let ts = disp_ts.clone();
                                tokio::spawn(async move {
                                    let Ok(mut upstream) = crate::server::tcp::connect_upstream_tcp(
                                        &target,
                                        allow_private_targets,
                                        ts.as_deref(),
                                    )
                                    .await
                                    else {
                                        sess.reset_stream(stream_id);
                                        return;
                                    };
                                    let mut rstream = sess.attach_server_stream(stream_id, rx);
                                    let _ = tokio::io::copy_bidirectional(&mut rstream, &mut upstream).await;
                                });
                            }
                            IncomingEvent::UdpDatagram { udp_sid, target, payload } => {
                                match crate::server::tcp::should_route_server_udp_via_tailscale(
                                    &target,
                                    allow_private_targets,
                                    disp_ts.as_deref(),
                                ) {
                                    Ok(Some((target_str, is_dns))) => {
                                        if let Some(ts) = disp_ts.clone()
                                            && let Ok(permit) = Arc::clone(&ts_udp_sem).try_acquire_owned()
                                        {
                                            let r_sess = Arc::clone(&disp_sess);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                let res = if is_dns {
                                                    ts.query_dns(&payload).await
                                                } else {
                                                    ts.send_udp(&target_str, &payload, 5000).await
                                                };
                                                if let Ok(resp) = res
                                                    && resp.len() <= RUDP_MAX_STREAM_DATA
                                                {
                                                    let _ = r_sess.send_udp_datagram(udp_sid, target, resp);
                                                }
                                            });
                                        }
                                        continue;
                                    }
                                    Err(_) => continue,
                                    Ok(None) => {}
                                }
                                let Ok(addrs) = resolve_and_check_targets(&target, allow_private_targets).await else {
                                    continue;
                                };
                                let dst = addrs[0];
                                let out = {
                                    let mut map = udp_socks.lock().await;
                                    if let Some((sock, _)) = map.get(&udp_sid) {
                                        Arc::clone(sock)
                                    } else if map.len() < 256 {
                                        let bind = if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                                        let Ok(s) = UdpSocket::bind(bind).await else { continue; };
                                        let s = Arc::new(s);
                                        let rs = Arc::clone(&s);
                                        let r_sess = Arc::clone(&disp_sess);
                                        let r_shut = disp_shut.clone();
                                        let task = tokio::spawn(async move {
                                            let mut buf = vec![0u8; 2048];
                                            loop {
                                                tokio::select! {
                                                    _ = r_shut.cancelled() => break,
                                                    res = rs.recv_from(&mut buf) => {
                                                        let Ok((n, src)) = res else { break; };
                                                        if n <= RUDP_MAX_STREAM_DATA {
                                                            let _ = r_sess.send_udp_datagram(
                                                                udp_sid,
                                                                TargetAddr::from_socket_addr(src),
                                                                buf[..n].to_vec(),
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                        map.insert(udp_sid, (Arc::clone(&s), task));
                                        s
                                    } else {
                                        continue;
                                    }
                                };
                                let _ = out.send_to(&payload, dst).await;
                            }
                        }
                    }
                }
            }
            let mut map = udp_socks.lock().await;
            for (_, (_, t)) in map.drain() {
                t.abort();
            }
        });

        // Spawn session driver task
        let drv_sock = Arc::clone(&srv_sock);
        let drv_shut = shutdown;
        tokio::spawn(async move {
            let mut drv = SessionDriver::new(
                init.conn_id,
                true,
                DataCipher::new(keys.cipher, &keys.s2c),
                DataCipher::new(keys.cipher, &keys.c2s),
                granted_down_kbps,
                fec_mode,
                shared_state,
                notify,
                closed,
                last_active,
                last_ack_rate_bits,
                has_ack_samples,
                Some(ev_tx),
            );
            let mut cur_peer = peer;
            loop {
                if drv.closed.load(Ordering::Relaxed) || drv_shut.is_cancelled() {
                    break;
                }
                let now = Instant::now();
                if now.duration_since(drv.last_recv_at) > RUDP_IDLE_TIMEOUT {
                    break;
                }
                if drv.pto_deadline.is_some_and(|d| now >= d) {
                    drv.handle_pto(now);
                }
                if now.duration_since(drv.last_ping_at) >= RUDP_KEEPALIVE_INTERVAL {
                    drv.last_ping_at = now;
                    drv.shared
                        .lock()
                        .expect("rudp lock")
                        .ctrl_q
                        .push_back(RudpFrame::Ping { ts_ms: drv.now_ms() });
                }

                // Drain small bursts of incoming packets, flushing early when an ACK is due.
                let mut drained = 0;
                while drained < MAX_RX_DRAIN_PER_ITER {
                    match pkt_rx.try_recv() {
                        Ok((pkt, src)) => {
                            let rx_now = Instant::now();
                            if drv.handle_incoming(&pkt, rx_now) {
                                cur_peer = src;
                            }
                            drained += 1;
                            if drv.ack_deadline.is_some_and(|d| rx_now >= d) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }

                let mut sent_any = false;
                for _ in 0..MAX_TX_BURST_PER_ITER {
                    let now = Instant::now();
                    let ack_due = drv.ack_deadline.is_some_and(|d| now >= d);
                    if !ack_due
                        && let Some(parity_pt) = drv.pending_parity.pop_front()
                    {
                        sent_any = true;
                        let est = (parity_pt.len() + RUDP_HDR_LEN + AEAD_TAG_LEN).min(MAX_RUDP_WIRE);
                        let mut cancelled = false;
                        while let Some(wait) = drv.cc.try_consume(est, Instant::now()) {
                            tokio::select! {
                                _ = drv_shut.cancelled() => { cancelled = true; break; }
                                _ = tokio::time::sleep(wait) => {}
                                pkt = pkt_rx.recv() => {
                                    if let Some((b, src)) = pkt
                                        && drv.handle_incoming(&b, Instant::now())
                                    {
                                        cur_peer = src;
                                    }
                                }
                            }
                        }
                        if cancelled || drv.closed.load(Ordering::Relaxed) {
                            break;
                        }
                        drv.send_parity_packet(&drv_sock, Some(cur_peer), &parity_pt)
                            .await;
                    } else {
                        let (frames, pure_ack) = drv.collect_next_packet(now);
                        if frames.is_empty() {
                            break;
                        }
                        sent_any = true;
                        if !pure_ack {
                            let est = SessionDriver::estimate_wire_size(&frames);
                            let mut cancelled = false;
                            while let Some(wait) = drv.cc.try_consume(est, Instant::now()) {
                                tokio::select! {
                                    _ = drv_shut.cancelled() => { cancelled = true; break; }
                                    _ = tokio::time::sleep(wait) => {}
                                    pkt = pkt_rx.recv() => {
                                        if let Some((b, src)) = pkt
                                            && drv.handle_incoming(&b, Instant::now())
                                        {
                                            cur_peer = src;
                                        }
                                    }
                                }
                            }
                            if cancelled || drv.closed.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        drv.send_frames(&drv_sock, Some(cur_peer), frames, pure_ack, Instant::now())
                            .await;
                    }
                    if drv.closed.load(Ordering::Relaxed) {
                        break;
                    }
                }
                if drv.closed.load(Ordering::Relaxed) {
                    break;
                }
                if !sent_any {
                    let wait = drv.next_timer(Instant::now());
                    tokio::select! {
                        _ = drv_shut.cancelled() => break,
                        _ = drv.notify.notified() => {}
                        _ = tokio::time::sleep(wait) => {}
                        pkt = pkt_rx.recv() => {
                            match pkt {
                                Some((b, src)) => {
                                    if drv.handle_incoming(&b, Instant::now()) {
                                        cur_peer = src;
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
            }
            drv.closed.store(true, Ordering::Relaxed);
            drv_shut.cancel();
            debug!("RUDP server session {} closed", drv.conn_id);
        });
    }
}

// --- Client-side RUDP Manager (with seamless UDP port hopping) ---

fn tune_client_udp_bufs(sock: &UdpSocket) {
    let r = socket2::SockRef::from(sock);
    let _ = r.set_recv_buffer_size(RUDP_SOCKET_BUF_BYTES);
    let _ = r.set_send_buffer_size(RUDP_SOCKET_BUF_BYTES);
}

#[derive(Clone)]
pub struct RudpClientConfig {
    pub server_udp: SocketAddr,
    pub port_ranges: Vec<PortRange>,
    pub hop_interval: Duration,
    pub psk: Arc<SecretKey>,
    pub cipher_pref: CipherPreference,
    pub max_clock_skew_secs: u64,
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub fec: FecMode,
    pub shaping: ShapingConfig,
    pub outbound_iface: Option<String>,
}

pub struct MirageRudpClient {
    cfg: RudpClientConfig,
    udp_cache: Arc<UdpEpochCipherCache>,
    session: Mutex<Option<Arc<RudpSession>>>,
    current: Arc<StdMutex<Option<Arc<RudpSession>>>>,
    udp_waiters: Arc<StdMutex<ClientUdpWaiterMap>>,
    shutdown: CancellationToken,
}

impl MirageRudpClient {
    pub fn new(cfg: RudpClientConfig, shutdown: CancellationToken) -> Arc<Self> {
        let cache = Arc::new(UdpEpochCipherCache::new((*cfg.psk).clone()));
        Arc::new(Self {
            cfg,
            udp_cache: cache,
            session: Mutex::new(None),
            current: Arc::new(StdMutex::new(None)),
            udp_waiters: Arc::new(StdMutex::new(HashMap::new())),
            shutdown,
        })
    }

    pub fn current_session(&self) -> Option<Arc<RudpSession>> {
        let g = self.current.lock().expect("rudp current");
        g.as_ref().filter(|s| !s.is_closed()).cloned()
    }

    pub async fn get_or_connect(&self) -> Result<Arc<RudpSession>> {
        let mut g = self.session.lock().await;
        if let Some(s) = g.as_ref()
            && !s.is_closed()
        {
            return Ok(Arc::clone(s));
        }
        let s = self.handshake().await?;
        *g = Some(Arc::clone(&s));
        *self.current.lock().expect("rudp current") = Some(Arc::clone(&s));
        Ok(s)
    }

    pub async fn open_stream(&self, target: TargetAddr) -> Result<RudpStream> {
        let sess = self.get_or_connect().await?;
        sess.open_stream(target)
    }

    pub async fn register_udp_listener(
        &self,
        udp_sid: u32,
        tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        self.udp_waiters.lock().expect("udp_waiters").insert(udp_sid, tx);
    }

    pub fn unregister_udp_listener(&self, udp_sid: u32) {
        self.udp_waiters.lock().expect("udp_waiters").remove(&udp_sid);
    }

    fn pick_server_addr(&self) -> SocketAddr {
        let p = pick_port(&self.cfg.port_ranges, self.cfg.server_udp.port())
            .unwrap_or_else(|_| self.cfg.server_udp.port());
        SocketAddr::new(self.cfg.server_udp.ip(), p)
    }

    async fn connect_hop_socket(&self) -> Result<Arc<UdpSocket>> {
        let dst = self.pick_server_addr();
        let sock = bind_protected_udp(dst, self.cfg.outbound_iface.as_deref())?;
        tune_client_udp_bufs(&sock);
        Ok(Arc::new(sock))
    }

    async fn handshake(&self) -> Result<Arc<RudpSession>> {
        let sock = self.connect_hop_socket().await?;
        let conn_id = u64::from_le_bytes(random_bytes::<8>()?).max(1);
        let (c_eph_secret, c_eph_pub) = x25519_keypair();
        let (cipher_offer, cipher_prefer) = client_cipher_offer(self.cfg.cipher_pref);
        let mut flags = 0u8;
        if self.cfg.fec != FecMode::Off {
            flags |= RUDP_INIT_FLAG_FEC;
        }
        let down_kbps = self.cfg.down_mbps.max(1) * 1000;
        let up_kbps = self.cfg.up_mbps.max(1) * 1000;

        let mut rng = SessionRng::from_os()?;
        let mut init_nonces: HashMap<u64, [u8; NONCE24_LEN]> = HashMap::new();
        let mut wire = Vec::with_capacity(MAX_RUDP_WIRE);
        let mut rbuf = vec![0u8; 2048];
        let mut scratch = Vec::with_capacity(2048);

        let mut accept_opt: Option<(u64, RudpAcceptPayload)> = None;
        for attempt in 0..RUDP_HANDSHAKE_MAX_TRIES {
            let now = unix_now();
            let init = RudpInitPayload {
                conn_id,
                timestamp: now,
                c_eph_pub,
                cipher_offer,
                cipher_prefer,
                down_kbps,
                up_kbps,
                flags,
            };
            let payload = init.encode()?;
            encode_udp_datagram_into(
                &self.udp_cache,
                &mut rng,
                UDP_DIR_RUDP_INIT,
                conn_id,
                attempt as u64,
                now,
                &TargetAddr::None,
                &payload,
                now,
                self.cfg.shaping.udp_max_wire_size,
                0,
                &mut wire,
            )?;
            let mut n24 = [0u8; NONCE24_LEN];
            n24.copy_from_slice(&wire[..NONCE24_LEN]);
            init_nonces.insert(attempt as u64, n24);
            let _ = sock.send(&wire).await;

            let deadline = tokio::time::sleep(RUDP_HANDSHAKE_RETRY);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = self.shutdown.cancelled() => {
                        return Err(MirageError::Protocol("client shutting down".into()));
                    }
                    _ = &mut deadline => break,
                    res = sock.recv(&mut rbuf) => {
                        let Ok(n) = res else { continue; };
                        let rnow = unix_now();
                        if let Ok((_sn, pkt)) = decode_udp_datagram_into(
                            &self.udp_cache,
                            &rbuf[..n],
                            rnow,
                            self.cfg.max_clock_skew_secs,
                            &mut scratch,
                        )
                            && pkt.direction == UDP_DIR_RUDP_ACCEPT
                            && pkt.session_id == conn_id
                            && let Ok(acc) = RudpAcceptPayload::decode(&pkt.payload)
                            && acc.conn_id == conn_id
                            && init_nonces.contains_key(&pkt.seq)
                        {
                            accept_opt = Some((pkt.seq, acc));
                            break;
                        }
                    }
                }
            }
            if accept_opt.is_some() {
                break;
            }
        }

        let Some((creator_seq, accept)) = accept_opt else {
            return Err(MirageError::Protocol(
                "RUDP handshake timed out (UDP blocked?)".into(),
            ));
        };
        let c_nonce24 = init_nonces[&creator_seq];
        let shared = x25519_dh(c_eph_secret, accept.s_eph_pub)?;
        let keys = derive_rudp_keys(
            &self.cfg.psk,
            &shared,
            conn_id,
            &c_nonce24,
            &accept.server_salt,
            &c_eph_pub,
            &accept.s_eph_pub,
            accept.chosen_cipher,
        );

        let shutdown = self.shutdown.child_token();
        let last_active = Arc::new(AtomicU64::new(unix_now()));
        let last_ack_rate_bits = Arc::new(AtomicU64::new(1.0f64.to_bits()));
        let has_ack_samples = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let hop_notify = Arc::new(Notify::new());
        let shared_state = Arc::new(StdMutex::new(SharedState::new(
            RUDP_SERVER_INIT_WINDOW,
            RUDP_CLIENT_INIT_WINDOW,
        )));
        let (ev_tx, mut ev_rx) = mpsc::channel::<IncomingEvent>(256);

        let session = Arc::new(RudpSession {
            conn_id,
            shared: Arc::clone(&shared_state),
            notify: Arc::clone(&notify),
            shutdown: shutdown.clone(),
            closed: Arc::clone(&closed),
            hop_notify: Arc::clone(&hop_notify),
            last_active: Arc::clone(&last_active),
            last_ack_rate_bits: Arc::clone(&last_ack_rate_bits),
            has_ack_samples: Arc::clone(&has_ack_samples),
            fec_mode: self.cfg.fec,
        });

        // Dispatch incoming UDP_DATAGRAM frames back to registered waiters
        let waiters = Arc::clone(&self.udp_waiters);
        let ev_shut = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ev_shut.cancelled() => break,
                    ev = ev_rx.recv() => {
                        let Some(ev) = ev else { break; };
                        if let IncomingEvent::UdpDatagram { udp_sid, target, payload } = ev
                            && let Ok((h, p)) = target.to_host_port()
                            && let Ok(ip) = h.parse()
                        {
                            let tx_opt = waiters.lock().expect("udp_waiters").get(&udp_sid).cloned();
                            if let Some(tx) = tx_opt {
                                let _ = tx.try_send((SocketAddr::new(ip, p), payload));
                            }
                        }
                    }
                }
            }
        });

        // Spawn client driver with seamless port hopping (3s old-socket drain)
        let drv_shut = shutdown;
        let drv_cfg = self.cfg.clone();
        let drv_fec = self.cfg.fec;
        let drv_up_kbps = accept.granted_up_kbps;
        let hop_enabled = !self.cfg.port_ranges.is_empty();
        let hop_interval = self.cfg.hop_interval.max(Duration::from_secs(5));
        let drv_notify = Arc::clone(&notify);
        let drv_hop = Arc::clone(&hop_notify);
        tokio::spawn(async move {
            let mut drv = SessionDriver::new(
                conn_id,
                false,
                DataCipher::new(keys.cipher, &keys.c2s),
                DataCipher::new(keys.cipher, &keys.s2c),
                drv_up_kbps,
                drv_fec,
                shared_state,
                drv_notify,
                closed,
                last_active,
                last_ack_rate_bits,
                has_ack_samples,
                Some(ev_tx),
            );
            let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(2048);
            let mut active_sock = Arc::clone(&sock);
            let spawn_reader = |s: Arc<UdpSocket>, tx: mpsc::Sender<Vec<u8>>, tok: CancellationToken| {
                drop(tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    loop {
                        tokio::select! {
                            _ = tok.cancelled() => break,
                            res = s.recv(&mut buf) => {
                                match res {
                                    Ok(n) if n > 0 => {
                                        if tx.try_send(buf[..n].to_vec()).is_err() {
                                            trace!("RUDP client rx channel full or closed");
                                        }
                                    }
                                    Ok(_) => continue,
                                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }));
            };
            let mut reader_tok = drv_shut.child_token();
            spawn_reader(Arc::clone(&active_sock), in_tx.clone(), reader_tok.clone());
            let mut next_hop = Instant::now() + hop_interval;
            let mut seen_hops: HashSet<u16> = HashSet::new();
            let _ = &mut seen_hops;

            loop {
                if drv.closed.load(Ordering::Relaxed) || drv_shut.is_cancelled() {
                    break;
                }
                let now = Instant::now();
                if now.duration_since(drv.last_recv_at) > RUDP_IDLE_TIMEOUT {
                    break;
                }
                if hop_enabled && now >= next_hop {
                    next_hop = now + hop_interval;
                    let dst_port = pick_port(&drv_cfg.port_ranges, drv_cfg.server_udp.port())
                        .unwrap_or_else(|_| drv_cfg.server_udp.port());
                    let dst = SocketAddr::new(drv_cfg.server_udp.ip(), dst_port);
                    if let Ok(new_sock) = bind_protected_udp(dst, drv_cfg.outbound_iface.as_deref()) {
                        tune_client_udp_bufs(&new_sock);
                        let new_arc = Arc::new(new_sock);
                        let old_tok = reader_tok;
                        reader_tok = drv_shut.child_token();
                        spawn_reader(Arc::clone(&new_arc), in_tx.clone(), reader_tok.clone());
                        // Drain previous socket for 3s so in-flight S2C packets arrive seamlessly.
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            old_tok.cancel();
                        });
                        active_sock = new_arc;
                        drv.shared
                            .lock()
                            .expect("rudp lock")
                            .ctrl_q
                            .push_back(RudpFrame::Ping { ts_ms: drv.now_ms() });
                        trace!("RUDP hopped to UDP port {dst_port}");
                    }
                }

                if drv.pto_deadline.is_some_and(|d| now >= d) {
                    drv.handle_pto(now);
                }
                if now.duration_since(drv.last_ping_at) >= RUDP_KEEPALIVE_INTERVAL {
                    drv.last_ping_at = now;
                    drv.shared
                        .lock()
                        .expect("rudp lock")
                        .ctrl_q
                        .push_back(RudpFrame::Ping { ts_ms: drv.now_ms() });
                }

                let mut drained = 0;
                while drained < MAX_RX_DRAIN_PER_ITER {
                    match in_rx.try_recv() {
                        Ok(pkt) => {
                            let rx_now = Instant::now();
                            let _ = drv.handle_incoming(&pkt, rx_now);
                            drained += 1;
                            if drv.ack_deadline.is_some_and(|d| rx_now >= d) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }

                let mut sent_any = false;
                for _ in 0..MAX_TX_BURST_PER_ITER {
                    let now = Instant::now();
                    let ack_due = drv.ack_deadline.is_some_and(|d| now >= d);
                    if !ack_due
                        && let Some(parity_pt) = drv.pending_parity.pop_front()
                    {
                        sent_any = true;
                        let est = (parity_pt.len() + RUDP_HDR_LEN + AEAD_TAG_LEN).min(MAX_RUDP_WIRE);
                        let mut cancelled = false;
                        while let Some(wait) = drv.cc.try_consume(est, Instant::now()) {
                            tokio::select! {
                                _ = drv_shut.cancelled() => { cancelled = true; break; }
                                _ = tokio::time::sleep(wait) => {}
                                pkt = in_rx.recv() => {
                                    if let Some(b) = pkt {
                                        let _ = drv.handle_incoming(&b, Instant::now());
                                    }
                                }
                            }
                        }
                        if cancelled || drv.closed.load(Ordering::Relaxed) {
                            break;
                        }
                        drv.send_parity_packet(&active_sock, None, &parity_pt).await;
                    } else {
                        let (frames, pure_ack) = drv.collect_next_packet(now);
                        if frames.is_empty() {
                            break;
                        }
                        sent_any = true;
                        if !pure_ack {
                            let est = SessionDriver::estimate_wire_size(&frames);
                            let mut cancelled = false;
                            while let Some(wait) = drv.cc.try_consume(est, Instant::now()) {
                                tokio::select! {
                                    _ = drv_shut.cancelled() => { cancelled = true; break; }
                                    _ = tokio::time::sleep(wait) => {}
                                    pkt = in_rx.recv() => {
                                        if let Some(b) = pkt {
                                            let _ = drv.handle_incoming(&b, Instant::now());
                                        }
                                    }
                                }
                            }
                            if cancelled || drv.closed.load(Ordering::Relaxed) {
                                break;
                            }
                        }
                        drv.send_frames(&active_sock, None, frames, pure_ack, Instant::now())
                            .await;
                    }
                    if drv.closed.load(Ordering::Relaxed) {
                        break;
                    }
                }
                if drv.closed.load(Ordering::Relaxed) {
                    break;
                }
                if !sent_any {
                    let mut wait = drv.next_timer(Instant::now());
                    if hop_enabled {
                        wait = wait.min(next_hop.saturating_duration_since(Instant::now()));
                    }
                    tokio::select! {
                        _ = drv_shut.cancelled() => break,
                        _ = drv.notify.notified() => {}
                        _ = drv_hop.notified() => { next_hop = Instant::now(); }
                        _ = tokio::time::sleep(wait) => {}
                        pkt = in_rx.recv() => {
                            match pkt {
                                Some(b) => { let _ = drv.handle_incoming(&b, Instant::now()); }
                                None => break,
                            }
                        }
                    }
                }
            }
            reader_tok.cancel();
            drv.closed.store(true, Ordering::Relaxed);
            drv_shut.cancel();
            debug!("RUDP client session {conn_id} closed");
        });

        Ok(session)
    }
}

pub async fn copy_rudp_to_tcp(mut rstream: RudpStream, mut tcp: TcpStream) -> io::Result<()> {
    let _ = tokio::io::copy_bidirectional(&mut rstream, &mut tcp).await?;
    Ok(())
}

// Keep trait checks compiled cleanly.
#[allow(dead_code)]
fn _assert_traits() {
    fn is_rw<T: AsyncRead + AsyncWrite + Unpin + Send>() {}
    is_rw::<RudpStream>();
}

// --- TCP-first auto-transport stutter detector ---

#[derive(Debug, Clone)]
pub struct AutoTransportConfig {
    pub stutter_window: Duration,
    pub stutter_threshold: usize,
    pub slow_dial_thresh: Duration,
    pub bulk_window_dur: Duration,
    pub bulk_min_bytes: usize,
    pub bulk_win_min_bytes: usize,
    pub bulk_win_min_reads: usize,
    pub bulk_max_window: Duration,
    pub min_bulk_bps: f64,
    pub min_rudp_hold: Duration,
    pub cooldown_idle: Duration,
    pub cooldown_ack_rate: f64,
    pub udp_backoff: Duration,
}

impl Default for AutoTransportConfig {
    fn default() -> Self {
        Self {
            stutter_window: Duration::from_secs(30),
            stutter_threshold: 2,
            slow_dial_thresh: Duration::from_millis(1200),
            bulk_window_dur: Duration::from_secs(2),
            bulk_min_bytes: 64 * 1024,
            bulk_win_min_bytes: 32 * 1024,
            bulk_win_min_reads: 3,
            bulk_max_window: Duration::from_secs(8),
            min_bulk_bps: 2_500_000.0,
            min_rudp_hold: Duration::from_secs(600),
            cooldown_idle: Duration::from_secs(120),
            cooldown_ack_rate: 0.97,
            udp_backoff: Duration::from_secs(60),
        }
    }
}

#[derive(Default)]
struct AutoTransportState {
    is_rudp: bool,
    stutters: Vec<Instant>,
    promoted_at: Option<Instant>,
    last_rudp_activity: Option<Instant>,
    udp_backoff_until: Option<Instant>,
}

pub struct AutoTransport {
    cfg: AutoTransportConfig,
    state: StdMutex<AutoTransportState>,
}

impl AutoTransport {
    pub fn new(cfg: AutoTransportConfig) -> Self {
        Self {
            cfg,
            state: StdMutex::new(AutoTransportState::default()),
        }
    }

    pub fn udp_backoff(&self) -> Duration {
        self.cfg.udp_backoff
    }

    pub fn is_rudp(&self) -> bool {
        self.state.lock().expect("auto_transport").is_rudp
    }

    pub fn use_rudp(&self, now: Instant, sess: Option<&RudpSession>) -> bool {
        let mut st = self.state.lock().expect("auto_transport");
        if !st.is_rudp {
            return false;
        }
        let held_long = st
            .promoted_at
            .is_some_and(|p| now.duration_since(p) >= self.cfg.min_rudp_hold);
        if held_long {
            let idle_cool = st
                .last_rudp_activity
                .is_some_and(|a| now.duration_since(a) >= self.cfg.cooldown_idle);
            let loss_cool = sess.is_some_and(|s| {
                let (rate, has) = s.recent_ack_rate();
                has && rate >= self.cfg.cooldown_ack_rate
            });
            if idle_cool || loss_cool {
                st.is_rudp = false;
                st.stutters.clear();
                return false;
            }
        }
        st.last_rudp_activity = Some(now);
        true
    }

    pub fn record_dial(&self, dur: Duration, is_err: bool, now: Instant) -> bool {
        if is_err || dur >= self.cfg.slow_dial_thresh {
            self.record_stutter(now)
        } else {
            false
        }
    }

    pub fn record_stutter(&self, now: Instant) -> bool {
        let mut st = self.state.lock().expect("auto_transport");
        if st.is_rudp || st.udp_backoff_until.is_some_and(|u| now < u) {
            return false;
        }
        let window = self.cfg.stutter_window;
        st.stutters
            .retain(|&ts| now.saturating_duration_since(ts) <= window);
        st.stutters.push(now);
        if st.stutters.len() >= self.cfg.stutter_threshold {
            st.is_rudp = true;
            st.promoted_at = Some(now);
            st.last_rudp_activity = Some(now);
            st.stutters.clear();
            return true;
        }
        false
    }

    pub fn record_rudp_failure(&self, now: Instant, backoff: Duration) {
        let mut st = self.state.lock().expect("auto_transport");
        st.is_rudp = false;
        st.udp_backoff_until = Some(now + backoff);
        st.stutters.clear();
    }
}

pub(crate) fn spawn_rudp_prewarm(auto: Arc<AutoTransport>, rudp: Arc<MirageRudpClient>) {
    tokio::spawn(async move {
        let res = tokio::time::timeout(Duration::from_secs(5), rudp.get_or_connect()).await;
        if !matches!(res, Ok(Ok(_))) {
            auto.record_rudp_failure(Instant::now(), auto.udp_backoff());
        }
    });
}

/// Wraps the local side of a TCP proxy copy and measures Server->Client bulk
/// throughput (`poll_write`) to detect evening-peak stuttering.
pub(crate) struct StutterTrackingIo<S> {
    inner: S,
    auto: Arc<AutoTransport>,
    rudp: Arc<MirageRudpClient>,
    total_bytes: usize,
    win_start: Option<Instant>,
    win_bytes: usize,
    win_reads: usize,
}

impl<S> StutterTrackingIo<S> {
    pub(crate) fn new(inner: S, auto: Arc<AutoTransport>, rudp: Arc<MirageRudpClient>) -> Self {
        Self {
            inner,
            auto,
            rudp,
            total_bytes: 0,
            win_start: None,
            win_bytes: 0,
            win_reads: 0,
        }
    }

    fn record_downlink(&mut self, n: usize, now: Instant) {
        if n == 0 {
            return;
        }
        self.total_bytes += n;
        if self.total_bytes < self.auto.cfg.bulk_min_bytes {
            return;
        }
        let Some(ws) = self.win_start else {
            self.win_start = Some(now);
            self.win_bytes = 0;
            self.win_reads = 0;
            return;
        };
        self.win_bytes += n;
        self.win_reads += 1;
        let dt = now.saturating_duration_since(ws);
        if dt < self.auto.cfg.bulk_window_dur {
            return;
        }
        let slow = self.win_bytes >= self.auto.cfg.bulk_win_min_bytes
            && self.win_reads >= self.auto.cfg.bulk_win_min_reads
            && dt <= self.auto.cfg.bulk_max_window
            && (self.win_bytes as f64 * 8.0) / dt.as_secs_f64() < self.auto.cfg.min_bulk_bps;
        self.win_start = Some(now);
        self.win_bytes = 0;
        self.win_reads = 0;
        if slow && self.auto.record_stutter(now) {
            spawn_rudp_prewarm(Arc::clone(&self.auto), Arc::clone(&self.rudp));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for StutterTrackingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StutterTrackingIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.record_downlink(n, Instant::now());
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_cc_compensates_loss_and_applies_delay_guard() {
        let t0 = Instant::now();
        let mut cc = BrutalController::new(20_000, t0); // 20 Mbps target
        // 80% ack rate (20% loss) -> pace ~= 25 Mbps after ramp
        let t1 = t0 + Duration::from_secs(1);
        cc.update_rtt(Duration::from_millis(200), t1);
        cc.record_ack(80, t1);
        cc.record_loss(20, t1);
        assert!((cc.ack_rate(t1) - 0.80).abs() < 1e-6);
        let pace = cc.pace_bps(t1);
        assert!((pace - 25_000_000.0).abs() < 100_000.0, "pace={pace}");
        assert_eq!(cc.fec_k(FecMode::Auto, t1), Some(4));

        // Bufferbloat: srtt spikes > min_rtt + 40ms -> delay_scale < 1.0
        for _ in 0..8 {
            cc.update_rtt(Duration::from_millis(500), t1);
        }
        assert!(cc.delay_scale() < 0.85, "delay_scale={}", cc.delay_scale());
    }

    #[test]
    fn brutal_cc_rolling_min_rtt_no_bloat_amplification_and_cwnd_cap() {
        let t0 = Instant::now();
        let mut cc = BrutalController::new(50_000, t0);
        cc.update_rtt(Duration::from_millis(200), t0);
        // Sustained congestion past 60s must NOT overwrite rolling min_rtt.
        for s in 1..=90 {
            let now = t0 + Duration::from_secs(s);
            cc.update_rtt(Duration::from_millis(550), now);
        }
        let t90 = t0 + Duration::from_secs(90);
        assert_eq!(cc.min_rtt(), Duration::from_millis(200));
        // Heavy loss while bloated must scale down without 1/ack_rate amplification.
        cc.record_ack(60, t90);
        cc.record_loss(40, t90);
        let ds = cc.delay_scale();
        assert!(ds < 0.50, "ds={ds}");
        let pace = cc.pace_bps(t90);
        assert!(pace <= 50_000_000.0 * ds + 1.0, "pace={pace} ds={ds}");
        // cwnd stays bounded by min_rtt * 1.5 and MAX_CWND_BYTES.
        assert!(cc.cwnd_bytes(t90) <= MAX_CWND_BYTES);
        // Unbloated heavy loss caps loss compensation at 1/0.75.
        let mut cc2 = BrutalController::new(20_000, t0);
        let t2 = t0 + Duration::from_secs(1);
        cc2.update_rtt(Duration::from_millis(200), t2);
        cc2.record_ack(60, t2);
        cc2.record_loss(40, t2);
        assert!((cc2.pace_bps(t2) - 20_000_000.0 / 0.75).abs() < 100_000.0);
    }

    #[test]
    fn rudp_priority_scheduling_and_time_based_loss_detection() {
        let now = Instant::now();
        let psk = SecretKey::from_bytes([1u8; 32]);
        let keys = derive_rudp_keys(
            &psk,
            &[2u8; 32],
            99,
            &[3u8; 24],
            &[4u8; 16],
            &[5u8; 32],
            &[6u8; 32],
            CipherSuite::Aes256Gcm,
        );
        let shared = Arc::new(StdMutex::new(SharedState::new(
            RUDP_SERVER_INIT_WINDOW,
            RUDP_CLIENT_INIT_WINDOW,
        )));
        let notify = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let last_active = Arc::new(AtomicU64::new(0));
        let last_ack_bits = Arc::new(AtomicU64::new(1.0f64.to_bits()));
        let has_samples = Arc::new(AtomicBool::new(false));
        let mut drv = SessionDriver::new(
            99,
            false,
            DataCipher::new(keys.cipher, &keys.c2s),
            DataCipher::new(keys.cipher, &keys.s2c),
            20_000,
            FecMode::Auto,
            Arc::clone(&shared),
            notify,
            closed,
            last_active,
            last_ack_bits,
            has_samples,
            None,
        );
        {
            let mut g = shared.lock().unwrap();
            let sn1 = Arc::new(Notify::new());
            let sn2 = Arc::new(Notify::new());
            g.send_streams.insert(
                1,
                SendStream {
                    next_offset: 0,
                    max_send_offset: RUDP_SERVER_INIT_WINDOW,
                    pending: VecDeque::from(vec![b'B'; 100 * 1024]),
                    fin_queued: false,
                    fin_sent: false,
                    reset: false,
                    space_notify: sn1,
                },
            );
            g.send_rr.push_back(1);
            g.send_streams.insert(
                3,
                SendStream {
                    next_offset: 0,
                    max_send_offset: RUDP_SERVER_INIT_WINDOW,
                    pending: VecDeque::from(vec![b'I'; 512]),
                    fin_queued: false,
                    fin_sent: false,
                    reset: false,
                    space_notify: sn2,
                },
            );
            g.send_rr.push_back(3);
            g.ctrl_q.push_back(RudpFrame::StreamOpen {
                stream_id: 5,
                target: TargetAddr::V4(std::net::Ipv4Addr::LOCALHOST, 443),
            });
        }
        let (frames, _) = drv.collect_next_packet(now);
        assert!(matches!(frames[0], RudpFrame::StreamOpen { stream_id: 5, .. }));
        assert!(matches!(frames[1], RudpFrame::StreamData { stream_id: 3, .. }));

        // RFC 9002 time-based loss detection: pkt 1 skipped by only pkt 2 (>= 9/8*srtt old).
        drv.cc.update_rtt(Duration::from_millis(80), now);
        let old = now - Duration::from_millis(120);
        drv.in_flight.insert(
            1,
            InFlightPacket {
                sent_at: old,
                size: 1000,
                is_parity: false,
                frames: vec![RudpFrame::Ping { ts_ms: 1 }],
            },
        );
        drv.in_flight.insert(
            2,
            InFlightPacket {
                sent_at: now - Duration::from_millis(80),
                size: 1000,
                is_parity: false,
                frames: vec![RudpFrame::Ping { ts_ms: 2 }],
            },
        );
        drv.bytes_in_flight = 2000;
        let ack = AckFrame {
            largest_acked: 2,
            ack_delay_ms: 0,
            first_ack_range: 0,
            ranges: vec![],
            recv_acked_total: 1,
            recv_lost_total: 0,
        };
        drv.process_ack(ack, now);
        assert!(!drv.in_flight.contains_key(&1), "pkt 1 must be declared lost by time threshold");
        assert!(!shared.lock().unwrap().retrans_q.is_empty());
    }

    #[test]
    fn ack_frame_round_trip_and_ranges() {
        let mut set = BTreeMap::new();
        for p in [1u64, 2, 3, 6, 7, 10, 11, 12] {
            set.insert(p, ());
        }
        let ack = AckFrame::from_received(12, &set, 4, 8, 4);
        let mut buf = Vec::new();
        ack.encode(&mut buf);
        let (dec, consumed) = AckFrame::decode(&buf[1..]).unwrap();
        assert_eq!(consumed, buf.len() - 1);
        assert_eq!(dec, ack);
        for p in [1u64, 2, 3, 6, 7, 10, 11, 12] {
            assert!(dec.contains(p), "missing {p}");
        }
        for p in [4u64, 5, 8, 9, 13] {
            assert!(!dec.contains(p), "unexpected {p}");
        }
    }

    #[test]
    fn xor_fec_recovers_single_dropped_packet_exact_len() {
        let mut enc = FecEncoder::new();
        let mut dec = FecDecoder::new();
        let p0 = b"hello world 0".to_vec();
        let p1 = b"longer packet payload 11111111".to_vec();
        let p2 = b"short".to_vec();
        let p3 = b"last pkt 3".to_vec();

        let (t0, o0) = enc.push_data(&p0, Some(4));
        assert!(o0.is_none());
        let (_t1, o1) = enc.push_data(&p1, Some(4)); // dropped in transit!
        assert!(o1.is_none());
        let (t2, o2) = enc.push_data(&p2, Some(4));
        assert!(o2.is_none());
        let (t3, o3) = enc.push_data(&p3, Some(4));
        let parity = o3.expect("parity emitted on 4th pkt");

        for t in [&t0, &t2, &t3] {
            let gid = u32::from_be_bytes(t[1..5].try_into().unwrap());
            assert!(dec.insert_data(gid, t[5], t[6], &t[7..]).is_none());
        }
        let gid = u32::from_be_bytes(parity[1..5].try_into().unwrap());
        let xlen = u16::from_be_bytes(parity[6..8].try_into().unwrap()) as usize;
        let rec = dec
            .insert_parity(gid, parity[5], &parity[8..8 + xlen])
            .expect("must recover dropped packet 1");
        assert_eq!(rec, p1);
    }

    #[test]
    fn rudp_frame_and_packet_crypto_round_trip() {
        let psk = SecretKey::from_bytes([7u8; 32]);
        let keys = derive_rudp_keys(
            &psk,
            &[9u8; 32],
            0x0102030405060708,
            &[3u8; 24],
            &[4u8; 16],
            &[5u8; 32],
            &[6u8; 32],
            CipherSuite::Aes256Gcm,
        );
        let c = DataCipher::new(keys.cipher, &keys.c2s);
        let mut pt = vec![PKT_FLAG_NORMAL];
        let fr = RudpFrame::StreamData {
            stream_id: 3,
            offset: 1024,
            fin: true,
            data: b"payload".to_vec(),
        };
        fr.encode(&mut pt).unwrap();
        let mut wire = Vec::new();
        seal_rudp_packet(&c, 0x0102030405060708, 42, &pt, &mut wire).unwrap();
        let mut scratch = Vec::new();
        let (cid, pn) = open_rudp_packet(&c, &wire, &mut scratch).unwrap();
        assert_eq!(cid, 0x0102030405060708);
        assert_eq!(pn, 42);
        let decoded = RudpFrame::decode_all(&scratch[1..]).unwrap();
        assert_eq!(decoded.len(), 1);
        match &decoded[0] {
            RudpFrame::StreamData {
                stream_id,
                offset,
                fin,
                data,
            } => {
                assert_eq!(*stream_id, 3);
                assert_eq!(*offset, 1024);
                assert!(*fin);
                assert_eq!(data, b"payload");
            }
            _ => panic!("unexpected frame"),
        }
    }

    #[test]
    fn auto_transport_promotes_on_stutter_holds_and_cools_down() {
        let cfg = AutoTransportConfig {
            min_rudp_hold: Duration::from_secs(600),
            cooldown_idle: Duration::from_secs(120),
            ..Default::default()
        };
        let auto = AutoTransport::new(cfg);
        let t0 = Instant::now();
        assert!(!auto.use_rudp(t0, None));
        assert!(!auto.record_dial(Duration::from_millis(200), false, t0));
        assert!(!auto.record_stutter(t0));
        assert!(!auto.is_rudp());
        assert!(auto.record_stutter(t0 + Duration::from_secs(5)));
        assert!(auto.use_rudp(t0 + Duration::from_secs(10), None));
        assert!(auto.use_rudp(t0 + Duration::from_secs(300), None));
        assert!(!auto.use_rudp(t0 + Duration::from_secs(700), None));
        assert!(!auto.is_rudp());
        auto.record_rudp_failure(t0 + Duration::from_secs(701), Duration::from_secs(60));
        assert!(!auto.record_stutter(t0 + Duration::from_secs(710)));
        assert!(!auto.record_stutter(t0 + Duration::from_secs(715)));
        assert!(!auto.is_rudp());
    }
}
