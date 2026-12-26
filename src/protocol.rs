use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use x25519_dalek::EphemeralSecret;

use crate::config::{CamouflageMode, CipherPreference, ShapingConfig};
use crate::crypto::{
    AEAD_TAG_LEN, CipherSuite, DataCipher, NONCE24_LEN, SALT16_LEN, SecretKey, SessionKeys,
    UdpEpochCipherCache, aead_decrypt, aead_encrypt, client_cipher_offer, derive_session_keys,
    derive_tcp_client_body_key, derive_tcp_client_hdr_key, derive_tcp_server_key,
    derive_udp_epoch_key, fill_random, random_bytes, random_range_usize, rekey_direction,
    select_server_cipher, seq_to_nonce, x25519_dh, x25519_keypair, xaead_decrypt, xaead_encrypt,
};
use crate::obfs::{
    SessionMorphProfile, SessionRng, TLS_RECORD_HEADER_LEN, prepare_client_camouflage_aad,
    read_server_init_tls, wrap_client_init, wrap_server_init_tls,
};
use crate::replay::{ReplayCache, salt16_to_token, unix_now, verify_timestamp};
use crate::{MirageError, Result};

pub const PROTOCOL_VERSION: u8 = 0x02;
pub const FLAG_TCP_STREAM: u8 = 0x01;
pub const FLAG_UDP_OVER_TCP: u8 = 0x02;
pub const FLAG_POOLED_TCP: u8 = 0x03;
pub const FLAG_MUX: u8 = 0x04;

pub const MUX_MAX_STREAMS_PER_CONN: usize = 128;
pub const MUX_MAX_DATA_PAYLOAD: usize = MAX_FRAME_PAYLOAD - 4; // 16380
pub const MUX_INITIAL_WINDOW: u32 = 4 * 1024 * 1024;
pub const MUX_WINDOW_UPDATE_THRESHOLD: u32 = 1024 * 1024;
pub const MUX_FIN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub const CLIENT_HDR_PT_LEN: usize = 32;
pub const CLIENT_HDR_CT_LEN: usize = CLIENT_HDR_PT_LEN + AEAD_TAG_LEN; // 48
pub const CLIENT_FIXED_INNER_LEN: usize = SALT16_LEN + CLIENT_HDR_CT_LEN; // 64

pub const SERVER_HDR_PT_LEN: usize = 40;
pub const SERVER_HDR_CT_LEN: usize = SERVER_HDR_PT_LEN + AEAD_TAG_LEN; // 56
pub const SERVER_FIXED_INNER_LEN: usize = SALT16_LEN + SERVER_HDR_CT_LEN; // 72

pub const FRAME_LEN_PT_LEN: usize = 5;
pub const FRAME_LEN_CT_LEN: usize = FRAME_LEN_PT_LEN + AEAD_TAG_LEN; // 21

pub const MAX_BODY_LEN: usize = 1024;
pub const MAX_HANDSHAKE_PAD: usize = 512;
pub const MAX_HANDSHAKE_WIRE: usize = 2048;
pub const MAX_FRAME_PAYLOAD: usize = 16384;
pub const MAX_FRAME_PAD: usize = 1024;
pub const MAX_TLS_FRAME_WIRE: usize =
    FRAME_LEN_PT_LEN + MAX_FRAME_PAYLOAD + MAX_FRAME_PAD + AEAD_TAG_LEN;
pub const MAX_FRAME_WIRE: usize = FRAME_LEN_CT_LEN + MAX_FRAME_PAYLOAD + MAX_FRAME_PAD + AEAD_TAG_LEN;
const BULK_BATCH_BYTES: usize = 64 * 1024;
const READ_BUF_BYTES: usize = 64 * 1024;
const MUX_OPEN_COALESCE_DELAY: Duration = Duration::from_millis(2);

struct VecPool {
    bufs: StdMutex<Vec<Vec<u8>>>,
    max_idle: usize,
    init_cap: usize,
}

impl VecPool {
    const fn new(max_idle: usize, init_cap: usize) -> Self {
        Self {
            bufs: StdMutex::new(Vec::new()),
            max_idle,
            init_cap,
        }
    }

    fn get(&self) -> Vec<u8> {
        self.bufs
            .lock()
            .expect("vec pool poisoned")
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.init_cap))
    }

    fn put(&self, mut v: Vec<u8>) {
        if v.capacity() < self.init_cap / 2 || v.capacity() > self.init_cap * 2 {
            return;
        }
        v.clear();
        let mut g = self.bufs.lock().expect("vec pool poisoned");
        if g.len() < self.max_idle {
            g.push(v);
        }
    }
}

fn mux_chunk_pool() -> &'static VecPool {
    static POOL: OnceLock<VecPool> = OnceLock::new();
    POOL.get_or_init(|| VecPool::new(64, MAX_FRAME_PAYLOAD))
}

fn pump_buf_pool() -> &'static VecPool {
    static POOL: OnceLock<VecPool> = OnceLock::new();
    POOL.get_or_init(|| VecPool::new(32, BULK_BATCH_BYTES))
}

pub(crate) fn recycle_mux_chunk(buf: Vec<u8>) {
    mux_chunk_pool().put(buf);
}

struct PooledBuf {
    buf: Vec<u8>,
    pool: &'static VecPool,
}

impl PooledBuf {
    fn pump() -> Self {
        let pool = pump_buf_pool();
        let mut buf = pool.get();
        buf.resize(BULK_BATCH_BYTES, 0u8);
        Self { buf, pool }
    }
}

impl Deref for PooledBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        self.pool.put(std::mem::take(&mut self.buf));
    }
}

pub const REKEY_INTERVAL: u64 = 1 << 20;
pub const UDP_EPOCH_SECS: u64 = 3600;

pub const UDP_DIR_C2S: u8 = 0x01;
pub const UDP_DIR_S2C: u8 = 0x02;
pub const UDP_DIR_CHAFF: u8 = 0x03;
pub const UDP_DIR_RUDP_INIT: u8 = 0x10;
pub const UDP_DIR_RUDP_ACCEPT: u8 = 0x11;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    None,
    V4(Ipv4Addr, u16),
    Domain(String, u16),
    V6(Ipv6Addr, u16),
}

impl TargetAddr {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            TargetAddr::None => out.push(0x00),
            TargetAddr::V4(ip, port) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Domain(host, port) => {
                let bytes = host.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(MirageError::Protocol("invalid domain length".into()));
                }
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::V6(ip, port) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let atyp = *input
            .first()
            .ok_or_else(|| MirageError::Protocol("missing addr_type".into()))?;
        match atyp {
            0x00 => Ok((TargetAddr::None, 1)),
            0x01 => {
                if input.len() < 7 {
                    return Err(MirageError::Protocol("truncated IPv4 addr".into()));
                }
                let ip = Ipv4Addr::new(input[1], input[2], input[3], input[4]);
                let port = u16::from_be_bytes([input[5], input[6]]);
                Ok((TargetAddr::V4(ip, port), 7))
            }
            0x03 => {
                if input.len() < 2 {
                    return Err(MirageError::Protocol("truncated domain length".into()));
                }
                let len = input[1] as usize;
                if len == 0 || input.len() < 2 + len + 2 {
                    return Err(MirageError::Protocol("invalid/truncated domain addr".into()));
                }
                let host = std::str::from_utf8(&input[2..2 + len])
                    .map_err(|_| MirageError::Protocol("non-UTF8 domain".into()))?
                    .to_string();
                let port = u16::from_be_bytes([input[2 + len], input[3 + len]]);
                Ok((TargetAddr::Domain(host, port), 4 + len))
            }
            0x04 => {
                if input.len() < 19 {
                    return Err(MirageError::Protocol("truncated IPv6 addr".into()));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&input[1..17]);
                let port = u16::from_be_bytes([input[17], input[18]]);
                Ok((TargetAddr::V6(Ipv6Addr::from(octets), port), 19))
            }
            other => Err(MirageError::Protocol(format!("unknown addr_type: {other:#x}"))),
        }
    }

    pub fn from_socket_addr(addr: std::net::SocketAddr) -> Self {
        match addr {
            std::net::SocketAddr::V4(v4) => TargetAddr::V4(*v4.ip(), v4.port()),
            std::net::SocketAddr::V6(v6) => TargetAddr::V6(*v6.ip(), v6.port()),
        }
    }

    pub fn to_host_port(&self) -> Result<(String, u16)> {
        match self {
            TargetAddr::V4(ip, port) => Ok((ip.to_string(), *port)),
            TargetAddr::V6(ip, port) => Ok((ip.to_string(), *port)),
            TargetAddr::Domain(host, port) => Ok((host.clone(), *port)),
            TargetAddr::None => Err(MirageError::Protocol("missing target address".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x01,
    UdpOverTcp = 0x02,
    Chaff = 0x03,
    Close = 0x04,
    Connect = 0x05,
    MuxOpen = 0x06,
    MuxData = 0x07,
    MuxFin = 0x08,
    MuxReset = 0x09,
    MuxWindowUpdate = 0x0A,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(FrameType::Data),
            0x02 => Ok(FrameType::UdpOverTcp),
            0x03 => Ok(FrameType::Chaff),
            0x04 => Ok(FrameType::Close),
            0x05 => Ok(FrameType::Connect),
            0x06 => Ok(FrameType::MuxOpen),
            0x07 => Ok(FrameType::MuxData),
            0x08 => Ok(FrameType::MuxFin),
            0x09 => Ok(FrameType::MuxReset),
            0x0A => Ok(FrameType::MuxWindowUpdate),
            other => Err(MirageError::Protocol(format!("unknown frame type: {other:#x}"))),
        }
    }
}

pub struct ClientHandshakeState {
    pub client_salt: [u8; SALT16_LEN],
    pub client_eph_secret: EphemeralSecret,
    pub client_eph_pub: [u8; 32],
    pub cipher_offer: u8,
}

pub struct ParsedClientInit {
    pub client_salt: [u8; SALT16_LEN],
    pub client_session_id: [u8; 32],
    pub flags: u8,
    pub client_eph_pub: [u8; 32],
    pub target: TargetAddr,
    pub cipher_offer: u8,
    pub cipher_prefer: CipherSuite,
}

pub fn build_client_init(
    psk: &SecretKey,
    flags: u8,
    target: &TargetAddr,
    camouflage: CamouflageMode,
    tls_sni: &str,
    cipher_pref: CipherPreference,
) -> Result<(Vec<u8> /* wire */, ClientHandshakeState)> {
    let client_salt: [u8; SALT16_LEN] = random_bytes()?;
    let (client_eph_secret, client_eph_pub) = x25519_keypair();
    let pad_len = random_range_usize(16, 192)?.min(MAX_HANDSHAKE_PAD);
    let (cipher_offer, cipher_prefer) = client_cipher_offer(cipher_pref);

    let mut body = Vec::with_capacity(64 + pad_len);
    body.extend_from_slice(&client_eph_pub);
    target.encode(&mut body)?;
    // Zero-filled padding is indistinguishable from random once encrypted by AEAD.
    body.resize(body.len() + pad_len, 0u8);
    if body.len() > MAX_BODY_LEN {
        return Err(MirageError::Protocol("ClientInit body exceeds max".into()));
    }

    let now = unix_now();
    let mut hdr = [0u8; CLIENT_HDR_PT_LEN];
    hdr[0] = PROTOCOL_VERSION;
    hdr[1] = flags;
    hdr[2..10].copy_from_slice(&now.to_be_bytes());
    hdr[10..12].copy_from_slice(&(body.len() as u16).to_be_bytes());
    hdr[12..14].copy_from_slice(&(pad_len as u16).to_be_bytes());
    hdr[14] = cipher_offer;
    hdr[15] = cipher_prefer as u8;
    fill_random(&mut hdr[16..])?;

    let (printable_prefix, cam_aad) = prepare_client_camouflage_aad(camouflage, tls_sni)?;
    let hdr_key = derive_tcp_client_hdr_key(psk, &client_salt);
    let body_key = derive_tcp_client_body_key(psk, &client_salt);

    let enc_hdr = aead_encrypt(&hdr_key, &seq_to_nonce(0), &cam_aad, &hdr)?;

    let mut body_aad = Vec::with_capacity(SALT16_LEN + enc_hdr.len());
    body_aad.extend_from_slice(&client_salt);
    body_aad.extend_from_slice(&enc_hdr);
    let enc_body = aead_encrypt(&body_key, &seq_to_nonce(1), &body_aad, &body)?;

    let mut inner = Vec::with_capacity(CLIENT_FIXED_INNER_LEN + enc_body.len());
    inner.extend_from_slice(&client_salt);
    inner.extend_from_slice(&enc_hdr);
    inner.extend_from_slice(&enc_body);

    let wire = wrap_client_init(camouflage, &inner, &printable_prefix, tls_sni)?;
    Ok((
        wire,
        ClientHandshakeState {
            client_salt,
            client_eph_secret,
            client_eph_pub,
            cipher_offer,
        },
    ))
}

/// Decrypts only the fixed header of `ClientInit` to learn `body_len` before reading the body.
pub fn peek_client_hdr(
    fixed_inner: &[u8],
    cam_aad: &[u8],
    psk: &SecretKey,
    now: u64,
    max_skew: u64,
) -> Result<usize /* body_len */> {
    if fixed_inner.len() < CLIENT_FIXED_INNER_LEN {
        return Err(MirageError::Protocol("ClientInit header too short".into()));
    }
    let mut client_salt = [0u8; SALT16_LEN];
    client_salt.copy_from_slice(&fixed_inner[..SALT16_LEN]);
    let enc_hdr = &fixed_inner[SALT16_LEN..CLIENT_FIXED_INNER_LEN];
    let hdr_key = derive_tcp_client_hdr_key(psk, &client_salt);
    let hdr = aead_decrypt(&hdr_key, &seq_to_nonce(0), cam_aad, enc_hdr)?;
    if hdr[0] != PROTOCOL_VERSION {
        return Err(MirageError::AuthFailed);
    }
    let ts = u64::from_be_bytes(hdr[2..10].try_into().expect("8 bytes"));
    if !verify_timestamp(ts, now, max_skew) {
        return Err(MirageError::AuthFailed);
    }
    let body_len = u16::from_be_bytes([hdr[10], hdr[11]]) as usize;
    let pad_len = u16::from_be_bytes([hdr[12], hdr[13]]) as usize;
    if !(33..=MAX_BODY_LEN).contains(&body_len) || pad_len > MAX_HANDSHAKE_PAD || pad_len > body_len {
        return Err(MirageError::AuthFailed);
    }
    Ok(body_len)
}

pub fn parse_client_init(
    inner: &[u8],
    cam_aad: &[u8],
    psk: &SecretKey,
    now: u64,
    max_skew: u64,
    replay_cache: &ReplayCache,
) -> Result<ParsedClientInit> {
    if inner.len() < CLIENT_FIXED_INNER_LEN + 33 + AEAD_TAG_LEN {
        return Err(MirageError::AuthFailed);
    }
    let mut client_salt = [0u8; SALT16_LEN];
    client_salt.copy_from_slice(&inner[..SALT16_LEN]);
    let enc_hdr = &inner[SALT16_LEN..CLIENT_FIXED_INNER_LEN];

    let hdr_key = derive_tcp_client_hdr_key(psk, &client_salt);
    let hdr = aead_decrypt(&hdr_key, &seq_to_nonce(0), cam_aad, enc_hdr)?;
    if hdr[0] != PROTOCOL_VERSION {
        return Err(MirageError::AuthFailed);
    }
    let flags = hdr[1];
    if flags != FLAG_TCP_STREAM
        && flags != FLAG_UDP_OVER_TCP
        && flags != FLAG_POOLED_TCP
        && flags != FLAG_MUX
    {
        return Err(MirageError::AuthFailed);
    }
    let ts = u64::from_be_bytes(hdr[2..10].try_into().expect("8 bytes"));
    if !verify_timestamp(ts, now, max_skew) {
        return Err(MirageError::AuthFailed);
    }
    let body_len = u16::from_be_bytes([hdr[10], hdr[11]]) as usize;
    let pad_len = u16::from_be_bytes([hdr[12], hdr[13]]) as usize;
    if !(33..=MAX_BODY_LEN).contains(&body_len) || pad_len > MAX_HANDSHAKE_PAD {
        return Err(MirageError::AuthFailed);
    }
    let cipher_offer = hdr[14];
    let cipher_prefer = CipherSuite::from_u8(hdr[15]).map_err(|_| MirageError::AuthFailed)?;
    if (cipher_offer & cipher_prefer.bit()) == 0 {
        return Err(MirageError::AuthFailed);
    }
    let expected_total = CLIENT_FIXED_INNER_LEN + body_len + AEAD_TAG_LEN;
    if inner.len() != expected_total {
        return Err(MirageError::AuthFailed);
    }

    let enc_body = &inner[CLIENT_FIXED_INNER_LEN..expected_total];
    let body_key = derive_tcp_client_body_key(psk, &client_salt);
    let mut body_aad = Vec::with_capacity(SALT16_LEN + enc_hdr.len());
    body_aad.extend_from_slice(&client_salt);
    body_aad.extend_from_slice(enc_hdr);
    let body = aead_decrypt(&body_key, &seq_to_nonce(1), &body_aad, enc_body)?;
    if body.len() != body_len || body_len < 32 + 1 + pad_len {
        return Err(MirageError::AuthFailed);
    }

    let mut client_eph_pub = [0u8; 32];
    client_eph_pub.copy_from_slice(&body[..32]);
    let (target, consumed) = TargetAddr::decode(&body[32..body_len - pad_len])?;
    if consumed != body_len - pad_len - 32 {
        return Err(MirageError::AuthFailed);
    }

    // Commit to replay cache only after full AEAD authentication succeeds.
    if !replay_cache.check_and_insert(salt16_to_token(&client_salt)) {
        return Err(MirageError::Replay);
    }

    let mut client_session_id = [0u8; 32];
    client_session_id.copy_from_slice(&inner[32..64]);

    Ok(ParsedClientInit {
        client_salt,
        client_session_id,
        flags,
        client_eph_pub,
        target,
        cipher_offer,
        cipher_prefer,
    })
}

pub fn build_server_init(
    parsed: &ParsedClientInit,
    psk: &SecretKey,
    camouflage: CamouflageMode,
    server_cipher_pref: CipherPreference,
) -> Result<(Vec<u8> /* wire */, SessionKeys)> {
    let chosen_cipher =
        select_server_cipher(server_cipher_pref, parsed.cipher_offer, parsed.cipher_prefer)?;
    let server_salt: [u8; SALT16_LEN] = random_bytes()?;
    let (server_eph_secret, server_eph_pub) = x25519_keypair();
    let shared = x25519_dh(server_eph_secret, parsed.client_eph_pub)?;
    let session_keys = derive_session_keys(
        psk,
        &shared,
        &parsed.client_salt,
        &server_salt,
        &parsed.client_eph_pub,
        &server_eph_pub,
        PROTOCOL_VERSION,
        chosen_cipher,
    );

    let pad_len = random_range_usize(16, 256)?;
    let pad = vec![0u8; pad_len];

    let mut hdr = [0u8; SERVER_HDR_PT_LEN];
    hdr[..32].copy_from_slice(&server_eph_pub);
    hdr[32..34].copy_from_slice(&(pad_len as u16).to_be_bytes());
    hdr[34] = 0x00; // OK
    hdr[35] = chosen_cipher as u8;
    fill_random(&mut hdr[36..])?;

    let srv_key = derive_tcp_server_key(psk, &parsed.client_salt, &server_salt);
    let mut hdr_aad = [0u8; 32];
    hdr_aad[..16].copy_from_slice(&parsed.client_salt);
    hdr_aad[16..32].copy_from_slice(&server_salt);
    let enc_hdr = aead_encrypt(&srv_key, &seq_to_nonce(0), &hdr_aad, &hdr)?;
    let enc_pad = aead_encrypt(&srv_key, &seq_to_nonce(1), &enc_hdr, &pad)?;

    let mut inner = Vec::with_capacity(SERVER_FIXED_INNER_LEN + enc_pad.len());
    inner.extend_from_slice(&server_salt);
    inner.extend_from_slice(&enc_hdr);
    inner.extend_from_slice(&enc_pad);

    let wire = match camouflage {
        CamouflageMode::Tls => wrap_server_init_tls(&inner, &parsed.client_session_id)?,
        CamouflageMode::None | CamouflageMode::Printable => inner,
    };
    Ok((wire, session_keys))
}

pub async fn read_server_init<R: AsyncRead + Unpin>(
    reader: &mut R,
    state: ClientHandshakeState,
    psk: &SecretKey,
    camouflage: CamouflageMode,
) -> Result<SessionKeys> {
    let (server_salt, enc_hdr, hdr, enc_pad) = match camouflage {
        CamouflageMode::Tls => {
            let inner = read_server_init_tls(reader).await?;
            if inner.len() < SERVER_FIXED_INNER_LEN + AEAD_TAG_LEN {
                return Err(MirageError::AuthFailed);
            }
            let mut server_salt = [0u8; SALT16_LEN];
            server_salt.copy_from_slice(&inner[..SALT16_LEN]);
            let enc_hdr = inner[SALT16_LEN..SERVER_FIXED_INNER_LEN].to_vec();
            let srv_key = derive_tcp_server_key(psk, &state.client_salt, &server_salt);
            let mut hdr_aad = [0u8; 32];
            hdr_aad[..16].copy_from_slice(&state.client_salt);
            hdr_aad[16..32].copy_from_slice(&server_salt);
            let hdr = aead_decrypt(&srv_key, &seq_to_nonce(0), &hdr_aad, &enc_hdr)?;
            let pad_len = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            if pad_len > MAX_HANDSHAKE_PAD
                || inner.len() != SERVER_FIXED_INNER_LEN + pad_len + AEAD_TAG_LEN
            {
                return Err(MirageError::AuthFailed);
            }
            let enc_pad = inner[SERVER_FIXED_INNER_LEN..].to_vec();
            (server_salt, enc_hdr, hdr, enc_pad)
        }
        CamouflageMode::None | CamouflageMode::Printable => {
            let mut fixed = [0u8; SERVER_FIXED_INNER_LEN];
            reader.read_exact(&mut fixed).await?;
            let mut server_salt = [0u8; SALT16_LEN];
            server_salt.copy_from_slice(&fixed[..SALT16_LEN]);
            let enc_hdr = fixed[SALT16_LEN..SERVER_FIXED_INNER_LEN].to_vec();
            let srv_key = derive_tcp_server_key(psk, &state.client_salt, &server_salt);
            let mut hdr_aad = [0u8; 32];
            hdr_aad[..16].copy_from_slice(&state.client_salt);
            hdr_aad[16..32].copy_from_slice(&server_salt);
            let hdr = aead_decrypt(&srv_key, &seq_to_nonce(0), &hdr_aad, &enc_hdr)?;
            let pad_len = u16::from_be_bytes([hdr[32], hdr[33]]) as usize;
            if pad_len > MAX_HANDSHAKE_PAD {
                return Err(MirageError::Protocol("ServerInit pad exceeds max".into()));
            }
            let mut enc_pad = vec![0u8; pad_len + AEAD_TAG_LEN];
            reader.read_exact(&mut enc_pad).await?;
            (server_salt, enc_hdr, hdr, enc_pad)
        }
    };

    let mut server_eph_pub = [0u8; 32];
    server_eph_pub.copy_from_slice(&hdr[..32]);
    let status = hdr[34];
    if status != 0x00 {
        return Err(MirageError::AuthFailed);
    }
    let chosen_cipher = CipherSuite::from_u8(hdr[35]).map_err(|_| MirageError::AuthFailed)?;
    if (state.cipher_offer & chosen_cipher.bit()) == 0 {
        return Err(MirageError::AuthFailed);
    }
    let srv_key = derive_tcp_server_key(psk, &state.client_salt, &server_salt);
    let _pad = aead_decrypt(&srv_key, &seq_to_nonce(1), &enc_hdr, &enc_pad)?;

    let shared = x25519_dh(state.client_eph_secret, server_eph_pub)?;
    Ok(derive_session_keys(
        psk,
        &shared,
        &state.client_salt,
        &server_salt,
        &state.client_eph_pub,
        &server_eph_pub,
        PROTOCOL_VERSION,
        chosen_cipher,
    ))
}

pub struct MirageWriter<W> {
    inner: W,
    cipher: CipherSuite,
    data_key: SecretKey,
    len_key: SecretKey,
    data_cipher: DataCipher,
    len_cipher: Option<DataCipher>,
    /// Lazily allocated reusable wire buffer so idle pooled sockets hold zero scratch RAM.
    scratch: Vec<u8>,
    seq: u64,
    rekey_interval: u64,
    camouflage: CamouflageMode,
    shaper: SessionMorphProfile,
}

impl<W: AsyncWrite + Unpin> MirageWriter<W> {
    pub fn new(
        inner: W,
        cipher: CipherSuite,
        data_key: SecretKey,
        len_key: SecretKey,
        camouflage: CamouflageMode,
        shaping: &ShapingConfig,
    ) -> Result<Self> {
        let data_cipher = DataCipher::new(cipher, &data_key);
        let len_cipher = match camouflage {
            CamouflageMode::Tls => None,
            CamouflageMode::None | CamouflageMode::Printable => {
                Some(DataCipher::new(cipher, &len_key))
            }
        };
        Ok(Self {
            inner,
            cipher,
            data_key,
            len_key,
            data_cipher,
            len_cipher,
            scratch: Vec::new(),
            seq: 0,
            rekey_interval: REKEY_INTERVAL,
            camouflage,
            shaper: SessionMorphProfile::sample(shaping)?,
        })
    }

    pub fn cipher(&self) -> CipherSuite {
        self.cipher
    }

    pub fn set_rekey_interval(&mut self, interval: u64) {
        self.rekey_interval = interval.max(1);
    }

    fn encode_frame_into_scratch(&mut self, frame_type: FrameType, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(MirageError::Protocol("frame payload exceeds max".into()));
        }
        let pad_len = if frame_type == FrameType::Close {
            self.shaper.next_close_pad_len()
        } else {
            self.shaper.next_pad_len(payload.len())
        };
        let nonce = seq_to_nonce(self.seq);

        match self.camouflage {
            CamouflageMode::Tls => {
                // Single-AEAD TLS 1.3-style framing with the 5-byte TLS header bound as AAD.
                let pt_len = FRAME_LEN_PT_LEN + payload.len() + pad_len;
                let rec_len = pt_len + AEAD_TAG_LEN;
                if rec_len > u16::MAX as usize {
                    return Err(MirageError::Protocol("TLS AppData record too large".into()));
                }
                let tls_hdr = [0x17, 0x03, 0x03, (rec_len >> 8) as u8, rec_len as u8];
                self.scratch.extend_from_slice(&tls_hdr);
                let pt_start = self.scratch.len();
                self.scratch.push(frame_type as u8);
                self.scratch
                    .extend_from_slice(&(payload.len() as u16).to_be_bytes());
                self.scratch
                    .extend_from_slice(&(pad_len as u16).to_be_bytes());
                self.scratch.extend_from_slice(payload);
                if pad_len > 0 {
                    self.scratch.resize(pt_start + pt_len, 0u8);
                }
                let tag = self.data_cipher.encrypt_in_place_detached(
                    &nonce,
                    &tls_hdr,
                    &mut self.scratch[pt_start..pt_start + pt_len],
                )?;
                self.scratch.extend_from_slice(&tag);
            }
            CamouflageMode::None | CamouflageMode::Printable => {
                let len_start = self.scratch.len();
                self.scratch.push(frame_type as u8);
                self.scratch
                    .extend_from_slice(&(payload.len() as u16).to_be_bytes());
                self.scratch
                    .extend_from_slice(&(pad_len as u16).to_be_bytes());
                let len_cipher = self
                    .len_cipher
                    .as_ref()
                    .expect("len_cipher present outside TLS mode");
                let len_tag = len_cipher.encrypt_in_place_detached(
                    &nonce,
                    b"",
                    &mut self.scratch[len_start..len_start + FRAME_LEN_PT_LEN],
                )?;
                self.scratch.extend_from_slice(&len_tag);

                let body_start = self.scratch.len();
                let body_len = payload.len() + pad_len;
                self.scratch.extend_from_slice(payload);
                if pad_len > 0 {
                    self.scratch.resize(body_start + body_len, 0u8);
                }
                let (left, right) = self.scratch.split_at_mut(body_start);
                let enc_len = &left[len_start..len_start + FRAME_LEN_CT_LEN];
                let body_tag = self.data_cipher.encrypt_in_place_detached(
                    &nonce,
                    enc_len,
                    &mut right[..body_len],
                )?;
                self.scratch.extend_from_slice(&body_tag);
            }
        }

        self.seq += 1;
        if self.seq == self.rekey_interval {
            rekey_direction(&mut self.data_key, &mut self.len_key);
            self.data_cipher = DataCipher::new(self.cipher, &self.data_key);
            if self.len_cipher.is_some() {
                self.len_cipher = Some(DataCipher::new(self.cipher, &self.len_key));
            }
            self.seq = 0;
        }
        self.shaper.on_frame_sent_typed(
            matches!(frame_type, FrameType::Data | FrameType::MuxData),
            frame_type != FrameType::Connect,
        );
        Ok(())
    }

    pub fn shaper_is_early(&self) -> bool {
        self.shaper.is_early()
    }

    pub fn next_chaff_len(&mut self) -> usize {
        self.shaper.next_chaff_len()
    }

    pub async fn write_frames_batched(&mut self, frames: &[(FrameType, Vec<u8>)]) -> Result<()> {
        self.scratch.clear();
        let mut wrote_any = false;
        for (frame_type, payload) in frames {
            wrote_any = true;
            if self.shaper.is_early() {
                if !self.scratch.is_empty() {
                    self.inner.write_all(&self.scratch).await?;
                    self.scratch.clear();
                }
                if *frame_type == FrameType::MuxData && self.shaper.should_emit_chaff() {
                    let chaff_len = self.shaper.next_chaff_len();
                    let chaff = vec![0u8; chaff_len];
                    self.write_frame_inner(FrameType::Chaff, &chaff, true)
                        .await?;
                }
                if *frame_type == FrameType::MuxData {
                    self.shaper.maybe_jitter().await;
                }
                self.write_frame_inner(*frame_type, payload, true).await?;
            } else {
                self.encode_frame_into_scratch(*frame_type, payload)?;
                if self.scratch.len() >= BULK_BATCH_BYTES {
                    self.inner.write_all(&self.scratch).await?;
                    self.scratch.clear();
                }
            }
        }
        if !self.scratch.is_empty() {
            self.inner.write_all(&self.scratch).await?;
            self.scratch.clear();
        }
        if wrote_any {
            self.inner.flush().await?;
        }
        Ok(())
    }

    async fn write_frame_inner(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
        flush: bool,
    ) -> Result<()> {
        self.scratch.clear();
        self.encode_frame_into_scratch(frame_type, payload)?;
        self.inner.write_all(&self.scratch).await?;
        // Clear so a subsequent bulk write_frames_batched never re-emits the last early frame.
        self.scratch.clear();
        if flush {
            self.inner.flush().await?;
        }
        Ok(())
    }

    pub async fn write_frame(&mut self, frame_type: FrameType, payload: &[u8]) -> Result<()> {
        self.write_frame_inner(frame_type, payload, true).await
    }

    pub async fn write_connect(&mut self, target: &TargetAddr) -> Result<()> {
        let mut encoded = Vec::with_capacity(32);
        target.encode(&mut encoded)?;
        self.write_frame(FrameType::Connect, &encoded).await
    }

    pub async fn write_data_shaped(&mut self, data: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        let mut need_flush = false;
        while offset < data.len() {
            if self.shaper.is_early() {
                if self.shaper.should_emit_chaff() {
                    let chaff_len = self.shaper.next_chaff_len();
                    let chaff = vec![0u8; chaff_len];
                    self.write_frame_inner(FrameType::Chaff, &chaff, true)
                        .await?;
                }
                let chunk_len = self.shaper.next_chunk_len(data.len() - offset);
                self.shaper.maybe_jitter().await;
                self.write_frame_inner(FrameType::Data, &data[offset..offset + chunk_len], true)
                    .await?;
                offset += chunk_len;
                need_flush = false;
            } else {
                // Batch bulk frames into one write syscall (<= 64 KiB) without altering early-flight timing.
                self.scratch.clear();
                while offset < data.len()
                    && !self.shaper.is_early()
                    && self.scratch.len() < BULK_BATCH_BYTES
                {
                    let chunk_len = self.shaper.next_chunk_len(data.len() - offset);
                    self.encode_frame_into_scratch(
                        FrameType::Data,
                        &data[offset..offset + chunk_len],
                    )?;
                    offset += chunk_len;
                }
                self.inner.write_all(&self.scratch).await?;
                need_flush = true;
            }
        }
        if need_flush {
            self.inner.flush().await?;
        }
        Ok(())
    }

    pub async fn write_close(&mut self) -> Result<()> {
        self.write_frame(FrameType::Close, &[]).await
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

pub struct MirageReader<R> {
    inner: R,
    cipher: CipherSuite,
    data_key: SecretKey,
    len_key: SecretKey,
    data_cipher: DataCipher,
    len_cipher: Option<DataCipher>,
    /// Lazily allocated 64 KiB read-ahead buffer so idle pooled sockets hold zero scratch RAM.
    rbuf: Vec<u8>,
    rpos: usize,
    rlen: usize,
    /// Lazily allocated reusable wire buffer so idle pooled sockets hold zero scratch RAM.
    scratch: Vec<u8>,
    seq: u64,
    rekey_interval: u64,
    camouflage: CamouflageMode,
}

impl<R: AsyncRead + Unpin> MirageReader<R> {
    pub fn new(
        inner: R,
        cipher: CipherSuite,
        data_key: SecretKey,
        len_key: SecretKey,
        camouflage: CamouflageMode,
    ) -> Self {
        let data_cipher = DataCipher::new(cipher, &data_key);
        let len_cipher = match camouflage {
            CamouflageMode::Tls => None,
            CamouflageMode::None | CamouflageMode::Printable => {
                Some(DataCipher::new(cipher, &len_key))
            }
        };
        Self {
            inner,
            cipher,
            data_key,
            len_key,
            data_cipher,
            len_cipher,
            rbuf: Vec::new(),
            rpos: 0,
            rlen: 0,
            scratch: Vec::new(),
            seq: 0,
            rekey_interval: REKEY_INTERVAL,
            camouflage,
        }
    }

    async fn read_first_byte(&mut self) -> Result<Option<u8>> {
        if self.rpos < self.rlen {
            let b = self.rbuf[self.rpos];
            self.rpos += 1;
            return Ok(Some(b));
        }
        if self.rbuf.is_empty() {
            self.rbuf.resize(READ_BUF_BYTES, 0u8);
        }
        let n = self.inner.read(&mut self.rbuf).await?;
        if n == 0 {
            return Ok(None);
        }
        self.rpos = 1;
        self.rlen = n;
        Ok(Some(self.rbuf[0]))
    }

    async fn read_exact_buf_parts(
        inner: &mut R,
        rbuf: &mut Vec<u8>,
        rpos: &mut usize,
        rlen: &mut usize,
        mut dst: &mut [u8],
    ) -> Result<()> {
        while !dst.is_empty() {
            if *rpos < *rlen {
                let avail = *rlen - *rpos;
                let take = dst.len().min(avail);
                dst[..take].copy_from_slice(&rbuf[*rpos..*rpos + take]);
                *rpos += take;
                dst = &mut dst[take..];
                continue;
            }
            if dst.len() >= READ_BUF_BYTES {
                inner.read_exact(dst).await?;
                return Ok(());
            }
            if rbuf.is_empty() {
                rbuf.resize(READ_BUF_BYTES, 0u8);
            }
            let n = inner.read(rbuf).await?;
            if n == 0 {
                return Err(MirageError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading Mirage frame",
                )));
            }
            *rpos = 0;
            *rlen = n;
        }
        Ok(())
    }

    async fn read_exact_buf(&mut self, dst: &mut [u8]) -> Result<()> {
        Self::read_exact_buf_parts(&mut self.inner, &mut self.rbuf, &mut self.rpos, &mut self.rlen, dst).await
    }

    async fn read_exact_into_scratch(&mut self, len: usize) -> Result<()> {
        self.scratch.resize(len, 0u8);
        Self::read_exact_buf_parts(
            &mut self.inner,
            &mut self.rbuf,
            &mut self.rpos,
            &mut self.rlen,
            &mut self.scratch,
        )
        .await
    }

    pub fn cipher(&self) -> CipherSuite {
        self.cipher
    }

    pub fn set_rekey_interval(&mut self, interval: u64) {
        self.rekey_interval = interval.max(1);
    }

    pub fn inner_ref(&self) -> &R {
        &self.inner
    }

    /// Reads the next non-chaff frame into `out`, reusing internal scratch buffers.
    /// Returns `Ok(None)` on `Close` or clean EOF at a frame/record boundary.
    pub async fn read_frame_into(&mut self, out: &mut Vec<u8>) -> Result<Option<FrameType>> {
        self.read_frame_into_inner(out, true).await
    }

    /// Reads the next frame into `out` including `Chaff` keepalives.
    /// Returns `Ok(None)` on `Close` or clean EOF at a frame/record boundary.
    pub async fn read_frame_including_chaff(
        &mut self,
        out: &mut Vec<u8>,
    ) -> Result<Option<FrameType>> {
        self.read_frame_into_inner(out, false).await
    }

    async fn read_frame_into_inner(
        &mut self,
        out: &mut Vec<u8>,
        skip_chaff: bool,
    ) -> Result<Option<FrameType>> {
        loop {
            let nonce = seq_to_nonce(self.seq);
            let frame_type = match self.camouflage {
                CamouflageMode::Tls => {
                    let Some(b0) = self.read_first_byte().await? else {
                        return Ok(None);
                    };
                    let mut tls_hdr = [0u8; TLS_RECORD_HEADER_LEN];
                    tls_hdr[0] = b0;
                    self.read_exact_buf(&mut tls_hdr[1..]).await?;
                    if tls_hdr[0] != 0x17 || tls_hdr[1] != 0x03 || tls_hdr[2] != 0x03 {
                        return Err(MirageError::Protocol(
                            "expected TLS ApplicationData record".into(),
                        ));
                    }
                    let len = u16::from_be_bytes([tls_hdr[3], tls_hdr[4]]) as usize;
                    if len > MAX_TLS_FRAME_WIRE {
                        return Err(MirageError::Protocol(
                            "TLS ApplicationData exceeds max".into(),
                        ));
                    }
                    if len < FRAME_LEN_PT_LEN + AEAD_TAG_LEN {
                        return Err(MirageError::Protocol("TLS Mirage frame too short".into()));
                    }
                    let pt_len = len - AEAD_TAG_LEN;
                    let frame_buf = if self.rlen - self.rpos >= len {
                        // Fast path: decrypt contiguous frame directly inside rbuf without copying to scratch.
                        let start = self.rpos;
                        self.rpos += len;
                        &mut self.rbuf[start..start + len]
                    } else {
                        self.read_exact_into_scratch(len).await?;
                        &mut self.scratch[..len]
                    };
                    let body_tag: [u8; AEAD_TAG_LEN] =
                        frame_buf[pt_len..].try_into().expect("16 bytes");
                    self.data_cipher.decrypt_in_place_detached(
                        &nonce,
                        &tls_hdr,
                        &mut frame_buf[..pt_len],
                        &body_tag,
                    )?;
                    let frame_type = FrameType::from_u8(frame_buf[0])?;
                    let payload_len = u16::from_be_bytes([frame_buf[1], frame_buf[2]]) as usize;
                    let pad_len = u16::from_be_bytes([frame_buf[3], frame_buf[4]]) as usize;
                    if payload_len > MAX_FRAME_PAYLOAD
                        || pad_len > MAX_FRAME_PAD
                        || FRAME_LEN_PT_LEN + payload_len + pad_len != pt_len
                    {
                        return Err(MirageError::Protocol("frame length out of bounds".into()));
                    }
                    if !matches!(frame_type, FrameType::Chaff | FrameType::Close) {
                        out.clear();
                        out.extend_from_slice(
                            &frame_buf[FRAME_LEN_PT_LEN..FRAME_LEN_PT_LEN + payload_len],
                        );
                    }
                    frame_type
                }
                CamouflageMode::None | CamouflageMode::Printable => {
                    let Some(b0) = self.read_first_byte().await? else {
                        return Ok(None);
                    };
                    let mut enc_len_aad = [0u8; FRAME_LEN_CT_LEN];
                    enc_len_aad[0] = b0;
                    self.read_exact_buf(&mut enc_len_aad[1..]).await?;
                    let mut len_pt = [0u8; FRAME_LEN_PT_LEN];
                    len_pt.copy_from_slice(&enc_len_aad[..FRAME_LEN_PT_LEN]);
                    let len_tag: [u8; AEAD_TAG_LEN] = enc_len_aad
                        [FRAME_LEN_PT_LEN..FRAME_LEN_CT_LEN]
                        .try_into()
                        .expect("16 bytes");
                    let len_cipher = self
                        .len_cipher
                        .as_ref()
                        .expect("len_cipher present outside TLS mode");
                    len_cipher.decrypt_in_place_detached(&nonce, b"", &mut len_pt, &len_tag)?;
                    let frame_type = FrameType::from_u8(len_pt[0])?;
                    let payload_len = u16::from_be_bytes([len_pt[1], len_pt[2]]) as usize;
                    let pad_len = u16::from_be_bytes([len_pt[3], len_pt[4]]) as usize;
                    if payload_len > MAX_FRAME_PAYLOAD || pad_len > MAX_FRAME_PAD {
                        return Err(MirageError::Protocol("frame length out of bounds".into()));
                    }
                    let body_len = payload_len + pad_len;
                    let total = body_len + AEAD_TAG_LEN;
                    let frame_buf = if self.rlen - self.rpos >= total {
                        // Fast path: decrypt contiguous frame directly inside rbuf without copying to scratch.
                        let start = self.rpos;
                        self.rpos += total;
                        &mut self.rbuf[start..start + total]
                    } else {
                        self.read_exact_into_scratch(total).await?;
                        &mut self.scratch[..total]
                    };
                    let body_tag: [u8; AEAD_TAG_LEN] =
                        frame_buf[body_len..total].try_into().expect("16 bytes");
                    self.data_cipher.decrypt_in_place_detached(
                        &nonce,
                        &enc_len_aad,
                        &mut frame_buf[..body_len],
                        &body_tag,
                    )?;
                    if !matches!(frame_type, FrameType::Chaff | FrameType::Close) {
                        out.clear();
                        out.extend_from_slice(&frame_buf[..payload_len]);
                    }
                    frame_type
                }
            };

            self.seq += 1;
            if self.seq == self.rekey_interval {
                rekey_direction(&mut self.data_key, &mut self.len_key);
                self.data_cipher = DataCipher::new(self.cipher, &self.data_key);
                if self.len_cipher.is_some() {
                    self.len_cipher = Some(DataCipher::new(self.cipher, &self.len_key));
                }
                self.seq = 0;
            }

            match frame_type {
                FrameType::Chaff if skip_chaff => continue,
                FrameType::Chaff => {
                    out.clear();
                    return Ok(Some(FrameType::Chaff));
                }
                FrameType::Close => return Ok(None),
                FrameType::Data
                | FrameType::UdpOverTcp
                | FrameType::Connect
                | FrameType::MuxOpen
                | FrameType::MuxData
                | FrameType::MuxFin
                | FrameType::MuxReset
                | FrameType::MuxWindowUpdate => {
                    return Ok(Some(frame_type));
                }
            }
        }
    }

    /// Reads the next non-chaff frame. Returns `Ok(None)` on `Close` or clean EOF
    /// at a frame/record boundary. Mid-frame truncation returns an error.
    pub async fn read_frame(&mut self) -> Result<Option<(FrameType, Vec<u8>)>> {
        let mut out = Vec::new();
        Ok(self.read_frame_into(&mut out).await?.map(|ft| (ft, out)))
    }
}

/// Prepends already-read leftover bytes before continuing from `inner`.
pub struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    pub fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let to_copy = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn encode_mux_open(stream_id: u32, target: &TargetAddr) -> Result<Vec<u8>> {
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    if *target == TargetAddr::None {
        return Err(MirageError::Protocol(
            "MuxOpen requires a target address".into(),
        ));
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&stream_id.to_be_bytes());
    target.encode(&mut out)?;
    if out.len() > MAX_FRAME_PAYLOAD {
        return Err(MirageError::Protocol("MuxOpen payload exceeds max".into()));
    }
    Ok(out)
}

pub fn decode_mux_open(payload: &[u8]) -> Result<(u32, TargetAddr)> {
    if payload.len() < 5 {
        return Err(MirageError::Protocol("MuxOpen payload too short".into()));
    }
    let stream_id = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes"));
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    let (target, consumed) = TargetAddr::decode(&payload[4..])?;
    if consumed != payload.len() - 4 || target == TargetAddr::None {
        return Err(MirageError::Protocol("invalid target in MuxOpen".into()));
    }
    Ok((stream_id, target))
}

pub fn encode_mux_data(stream_id: u32, data: &[u8]) -> Result<Vec<u8>> {
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    if data.len() > MUX_MAX_DATA_PAYLOAD {
        return Err(MirageError::Protocol("MuxData payload exceeds max".into()));
    }
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn encode_mux_data_pooled(stream_id: u32, data: &[u8]) -> Result<Vec<u8>> {
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    if data.len() > MUX_MAX_DATA_PAYLOAD {
        return Err(MirageError::Protocol("MuxData payload exceeds max".into()));
    }
    let mut out = mux_chunk_pool().get();
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub fn decode_mux_data(payload: &[u8]) -> Result<(u32, &[u8])> {
    if payload.len() < 4 || payload.len() > MAX_FRAME_PAYLOAD {
        return Err(MirageError::Protocol("MuxData payload out of bounds".into()));
    }
    let stream_id = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes"));
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    Ok((stream_id, &payload[4..]))
}

pub fn encode_mux_stream_id(stream_id: u32) -> [u8; 4] {
    stream_id.to_be_bytes()
}

pub fn decode_mux_stream_id(payload: &[u8]) -> Result<u32> {
    if payload.len() != 4 {
        return Err(MirageError::Protocol("mux control frame must be 4 bytes".into()));
    }
    let stream_id = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes"));
    if stream_id == 0 {
        return Err(MirageError::Protocol("mux stream_id must be >= 1".into()));
    }
    Ok(stream_id)
}

pub fn encode_mux_window_update(stream_id: u32, increment: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&stream_id.to_be_bytes());
    out[4..8].copy_from_slice(&increment.to_be_bytes());
    out
}

pub fn decode_mux_window_update(payload: &[u8]) -> Result<(u32, u32)> {
    if payload.len() != 8 {
        return Err(MirageError::Protocol(
            "MuxWindowUpdate must be 8 bytes".into(),
        ));
    }
    let stream_id = u32::from_be_bytes(payload[..4].try_into().expect("4 bytes"));
    let increment = u32::from_be_bytes(payload[4..8].try_into().expect("4 bytes"));
    if stream_id == 0 || increment == 0 {
        return Err(MirageError::Protocol(
            "invalid MuxWindowUpdate stream_id or increment".into(),
        ));
    }
    Ok((stream_id, increment))
}

struct MuxStreamState {
    recv_buf: VecDeque<u8>,
    recv_remaining_window: u32,
    recv_consumed_since_update: u32,
    send_window: u32,
    local_fin: bool,
    remote_fin: bool,
    reset: bool,
    conn_closed: bool,
    removed: bool,
}

pub(crate) struct MuxStreamInner {
    id: u32,
    state: StdMutex<MuxStreamState>,
    open_flushed: AtomicBool,
    pending_open: StdMutex<Option<Vec<u8>>>,
    open_lock: tokio::sync::Mutex<()>,
    read_notify: Notify,
    write_notify: Notify,
    cancel: CancellationToken,
    registry: Arc<MuxRegistry>,
}

impl MuxStreamInner {
    pub(crate) async fn flush_pending_open(&self) {
        if self.open_flushed.load(Ordering::Acquire) {
            return;
        }
        let _guard = self.open_lock.lock().await;
        if self.open_flushed.load(Ordering::Acquire) {
            return;
        }
        let skip = {
            let st = self.state.lock().expect("mux stream poisoned");
            st.removed || st.reset || st.conn_closed
        };
        let payload = self
            .pending_open
            .lock()
            .expect("pending_open poisoned")
            .take();
        if !skip
            && let Some(p) = payload
        {
            tokio::select! {
                _ = self.cancel.cancelled() => {}
                res = self.registry.data_tx.send((FrameType::MuxOpen, p)) => {
                    if res.is_ok() {
                        self.registry.touch_stream_activity();
                    }
                }
            }
        }
        // Publish open_flushed only after MuxOpen is enqueued so concurrent write_all cannot overtake it.
        self.open_flushed.store(true, Ordering::Release);
    }
}

pub(crate) struct MuxRegistry {
    streams: StdMutex<HashMap<u32, Arc<MuxStreamInner>>>,
    ctrl_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
    data_tx: mpsc::Sender<(FrameType, Vec<u8>)>,
    created_at: Instant,
    last_stream_activity_ms: AtomicU64,
    last_wire_tx_ms: AtomicU64,
    retiring: AtomicBool,
    close_sent: AtomicBool,
    conn_closed: AtomicBool,
    stop: CancellationToken,
}

impl MuxRegistry {
    pub(crate) fn new(
        ctrl_tx: mpsc::UnboundedSender<(FrameType, Vec<u8>)>,
        data_tx: mpsc::Sender<(FrameType, Vec<u8>)>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            streams: StdMutex::new(HashMap::new()),
            ctrl_tx,
            data_tx,
            created_at: Instant::now(),
            last_stream_activity_ms: AtomicU64::new(0),
            last_wire_tx_ms: AtomicU64::new(0),
            retiring: AtomicBool::new(false),
            close_sent: AtomicBool::new(false),
            conn_closed: AtomicBool::new(false),
            stop,
        })
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    pub(crate) fn touch_stream_activity(&self) {
        self.last_stream_activity_ms
            .store(self.now_ms(), Ordering::Release);
    }

    pub(crate) fn touch_wire_tx(&self) {
        self.last_wire_tx_ms.store(self.now_ms(), Ordering::Release);
    }

    pub(crate) fn stream_idle_elapsed(&self) -> Duration {
        let last = self.last_stream_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(self.now_ms().saturating_sub(last))
    }

    pub(crate) fn wire_tx_idle_elapsed(&self) -> Duration {
        let last = self.last_wire_tx_ms.load(Ordering::Acquire);
        Duration::from_millis(self.now_ms().saturating_sub(last))
    }

    pub(crate) fn active_streams(&self) -> usize {
        self.streams.lock().expect("mux registry poisoned").len()
    }

    pub(crate) fn age(&self) -> Duration {
        self.created_at.elapsed()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.conn_closed.load(Ordering::Acquire) || self.stop.is_cancelled()
    }

    pub(crate) fn is_retiring(&self) -> bool {
        self.retiring.load(Ordering::Acquire)
    }

    pub(crate) fn send_ctrl(&self, frame_type: FrameType, payload: Vec<u8>) -> bool {
        self.ctrl_tx.send((frame_type, payload)).is_ok()
    }

    pub(crate) fn close_gracefully(&self) {
        self.retiring.store(true, Ordering::Release);
        if !self.close_sent.swap(true, Ordering::AcqRel) {
            let _ = self.ctrl_tx.send((FrameType::Close, Vec::new()));
        }
    }

    pub(crate) fn mark_retiring(&self) {
        self.retiring.store(true, Ordering::Release);
        if self.active_streams() == 0 {
            self.close_gracefully();
        }
    }

    pub(crate) fn try_insert_stream(
        self: &Arc<Self>,
        id: u32,
        max_streams: usize,
    ) -> Option<Arc<MuxStreamInner>> {
        self.try_insert_stream_inner(id, max_streams, None)
    }

    pub(crate) fn try_insert_client_stream(
        self: &Arc<Self>,
        id: u32,
        max_streams: usize,
        open_payload: Vec<u8>,
    ) -> Option<Arc<MuxStreamInner>> {
        let inner = self.try_insert_stream_inner(id, max_streams, Some(open_payload))?;
        let timer_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            tokio::select! {
                _ = timer_inner.cancel.cancelled() => {}
                _ = tokio::time::sleep(MUX_OPEN_COALESCE_DELAY) => {
                    timer_inner.flush_pending_open().await;
                }
            }
        });
        Some(inner)
    }

    fn try_insert_stream_inner(
        self: &Arc<Self>,
        id: u32,
        max_streams: usize,
        pending_open: Option<Vec<u8>>,
    ) -> Option<Arc<MuxStreamInner>> {
        if self.is_closed() || id == 0 {
            return None;
        }
        let mut map = self.streams.lock().expect("mux registry poisoned");
        let cap = max_streams.min(MUX_MAX_STREAMS_PER_CONN);
        if map.len() >= cap || map.contains_key(&id) {
            return None;
        }
        let already_flushed = pending_open.is_none();
        let inner = Arc::new(MuxStreamInner {
            id,
            state: StdMutex::new(MuxStreamState {
                recv_buf: VecDeque::new(),
                recv_remaining_window: MUX_INITIAL_WINDOW,
                recv_consumed_since_update: 0,
                send_window: MUX_INITIAL_WINDOW,
                local_fin: false,
                remote_fin: false,
                reset: false,
                conn_closed: false,
                removed: false,
            }),
            open_flushed: AtomicBool::new(already_flushed),
            pending_open: StdMutex::new(pending_open),
            open_lock: tokio::sync::Mutex::new(()),
            read_notify: Notify::new(),
            write_notify: Notify::new(),
            cancel: self.stop.child_token(),
            registry: Arc::clone(self),
        });
        map.insert(id, Arc::clone(&inner));
        drop(map);
        self.touch_stream_activity();
        Some(inner)
    }

    pub(crate) fn remove_stream(&self, id: u32) {
        let removed_entry = {
            let mut map = self.streams.lock().expect("mux registry poisoned");
            map.remove(&id)
        };
        if let Some(entry) = removed_entry {
            entry.state.lock().expect("mux stream poisoned").removed = true;
        }
        self.touch_stream_activity();
        if self.retiring.load(Ordering::Acquire) && self.active_streams() == 0 {
            self.close_gracefully();
        }
    }

    pub(crate) fn on_mux_data(&self, stream_id: u32, data: &[u8]) {
        self.touch_stream_activity();
        let stream = {
            let map = self.streams.lock().expect("mux registry poisoned");
            map.get(&stream_id).cloned()
        };
        let Some(stream) = stream else {
            return;
        };
        let mut send_rst = false;
        {
            let mut st = stream.state.lock().expect("mux stream poisoned");
            if st.reset || st.conn_closed || st.remote_fin {
                return;
            }
            if data.is_empty() {
                return;
            }
            let n = data.len() as u32;
            if n > st.recv_remaining_window {
                st.reset = true;
                st.recv_buf.clear();
                send_rst = true;
            } else {
                st.recv_remaining_window -= n;
                st.recv_buf.extend(data);
            }
        }
        if send_rst {
            stream.cancel.cancel();
            stream.read_notify.notify_waiters();
            stream.write_notify.notify_waiters();
            self.remove_stream(stream_id);
            let _ = self.send_ctrl(FrameType::MuxReset, encode_mux_stream_id(stream_id).to_vec());
        } else {
            stream.read_notify.notify_waiters();
        }
    }

    pub(crate) fn on_mux_fin(&self, stream_id: u32) {
        self.touch_stream_activity();
        let stream = {
            let map = self.streams.lock().expect("mux registry poisoned");
            map.get(&stream_id).cloned()
        };
        let Some(stream) = stream else {
            return;
        };
        let both_done = {
            let mut st = stream.state.lock().expect("mux stream poisoned");
            if st.reset || st.conn_closed {
                return;
            }
            st.remote_fin = true;
            st.local_fin
        };
        stream.read_notify.notify_waiters();
        if both_done {
            self.remove_stream(stream_id);
        }
    }

    pub(crate) fn on_mux_reset(&self, stream_id: u32) {
        self.touch_stream_activity();
        let stream = {
            let mut map = self.streams.lock().expect("mux registry poisoned");
            map.remove(&stream_id)
        };
        if let Some(stream) = stream {
            {
                let mut st = stream.state.lock().expect("mux stream poisoned");
                st.reset = true;
                st.removed = true;
                st.recv_buf.clear();
            }
            stream.cancel.cancel();
            stream.read_notify.notify_waiters();
            stream.write_notify.notify_waiters();
        }
        if self.retiring.load(Ordering::Acquire) && self.active_streams() == 0 {
            self.close_gracefully();
        }
    }

    pub(crate) fn on_mux_window_update(&self, stream_id: u32, increment: u32) {
        self.touch_stream_activity();
        let stream = {
            let map = self.streams.lock().expect("mux registry poisoned");
            map.get(&stream_id).cloned()
        };
        let Some(stream) = stream else {
            return;
        };
        let overflow = {
            let mut st = stream.state.lock().expect("mux stream poisoned");
            if st.reset || st.conn_closed || st.local_fin {
                return;
            }
            match st.send_window.checked_add(increment) {
                Some(new_win) if new_win <= (u32::MAX / 2) => {
                    st.send_window = new_win;
                    false
                }
                _ => {
                    st.reset = true;
                    st.recv_buf.clear();
                    true
                }
            }
        };
        if overflow {
            stream.cancel.cancel();
            stream.read_notify.notify_waiters();
            stream.write_notify.notify_waiters();
            self.remove_stream(stream_id);
            let _ = self.send_ctrl(FrameType::MuxReset, encode_mux_stream_id(stream_id).to_vec());
        } else {
            stream.write_notify.notify_waiters();
        }
    }

    pub(crate) fn reset_and_remove(&self, stream_id: u32) {
        let stream = {
            let mut map = self.streams.lock().expect("mux registry poisoned");
            map.remove(&stream_id)
        };
        let mut should_send = false;
        if let Some(stream) = stream {
            {
                let mut st = stream.state.lock().expect("mux stream poisoned");
                if !st.reset && !st.conn_closed {
                    st.reset = true;
                    st.recv_buf.clear();
                    should_send = true;
                }
                st.removed = true;
            }
            stream.cancel.cancel();
            stream.read_notify.notify_waiters();
            stream.write_notify.notify_waiters();
        }
        if should_send {
            let _ = self.send_ctrl(FrameType::MuxReset, encode_mux_stream_id(stream_id).to_vec());
        }
        if self.retiring.load(Ordering::Acquire) && self.active_streams() == 0 {
            self.close_gracefully();
        }
    }

    pub(crate) fn close_all(&self) {
        if self.conn_closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.retiring.store(true, Ordering::Release);
        self.stop.cancel();
        let drained: Vec<Arc<MuxStreamInner>> = {
            let mut map = self.streams.lock().expect("mux registry poisoned");
            map.drain().map(|(_, s)| s).collect()
        };
        for stream in drained {
            {
                let mut st = stream.state.lock().expect("mux stream poisoned");
                st.conn_closed = true;
                st.removed = true;
            }
            stream.cancel.cancel();
            stream.read_notify.notify_waiters();
            stream.write_notify.notify_waiters();
        }
    }
}

/// Logical full-duplex multiplexed stream inside a Mirage v2.1 `FLAG_MUX` connection.
pub struct MuxStream {
    inner: Arc<MuxStreamInner>,
}

impl MuxStream {
    pub(crate) fn new(inner: Arc<MuxStreamInner>) -> Self {
        Self { inner }
    }

    pub fn id(&self) -> u32 {
        self.inner.id
    }

    pub async fn read(&self, out: &mut [u8]) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let notified = self.inner.read_notify.notified();
            tokio::pin!(notified);
            let (result, win_update) = {
                let mut st = self.inner.state.lock().expect("mux stream poisoned");
                if st.reset {
                    (
                        Some(Err(MirageError::Protocol("mux stream reset".into()))),
                        None,
                    )
                } else if !st.recv_buf.is_empty() {
                    let n = out.len().min(st.recv_buf.len());
                    let (a, b) = st.recv_buf.as_slices();
                    let take_a = n.min(a.len());
                    out[..take_a].copy_from_slice(&a[..take_a]);
                    if take_a < n {
                        out[take_a..n].copy_from_slice(&b[..n - take_a]);
                    }
                    st.recv_buf.drain(..n);
                    if st.recv_buf.is_empty() && st.recv_buf.capacity() > 64 * 1024 {
                        st.recv_buf.shrink_to_fit();
                    }
                    st.recv_consumed_since_update =
                        st.recv_consumed_since_update.saturating_add(n as u32);
                    let update = if !st.remote_fin
                        && !st.conn_closed
                        && st.recv_consumed_since_update >= MUX_WINDOW_UPDATE_THRESHOLD
                    {
                        let inc = st.recv_consumed_since_update;
                        st.recv_consumed_since_update = 0;
                        st.recv_remaining_window = st.recv_remaining_window.saturating_add(inc);
                        Some(inc)
                    } else {
                        None
                    };
                    (Some(Ok(n)), update)
                } else if st.remote_fin || st.conn_closed {
                    (Some(Ok(0)), None)
                } else {
                    // Register waiter while holding the state lock so notify_waiters() cannot be lost.
                    notified.as_mut().enable();
                    (None, None)
                }
            };

            if let Some(inc) = win_update {
                let payload = encode_mux_window_update(self.inner.id, inc).to_vec();
                let _ = self
                    .inner
                    .registry
                    .send_ctrl(FrameType::MuxWindowUpdate, payload);
            }
            if let Some(res) = result {
                if matches!(res, Ok(n) if n > 0) {
                    self.inner.registry.touch_stream_activity();
                }
                return res;
            }
            notified.await;
        }
    }

    pub async fn write_all(&self, data: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            // Keep open_lock across flush_pending_open + first MuxData send so writer_task batches both.
            let open_guard = if !self.inner.open_flushed.load(Ordering::Acquire) {
                Some(self.inner.open_lock.lock().await)
            } else {
                None
            };
            let notified = self.inner.write_notify.notified();
            tokio::pin!(notified);
            let chunk_opt = {
                let mut st = self.inner.state.lock().expect("mux stream poisoned");
                if st.reset {
                    return Err(MirageError::Protocol("mux stream reset".into()));
                }
                if st.conn_closed || st.local_fin {
                    return Err(MirageError::Protocol("mux stream closed".into()));
                }
                if st.send_window > 0 {
                    let n = (data.len() - offset)
                        .min(MUX_MAX_DATA_PAYLOAD)
                        .min(st.send_window as usize);
                    st.send_window -= n as u32;
                    let payload = encode_mux_data_pooled(self.inner.id, &data[offset..offset + n])?;
                    offset += n;
                    Some(payload)
                } else {
                    // Register waiter while holding the state lock so notify_waiters() cannot be lost.
                    notified.as_mut().enable();
                    None
                }
            };

            if let Some(payload) = chunk_opt {
                if open_guard.is_some() && !self.inner.open_flushed.load(Ordering::Acquire) {
                    let skip = {
                        let st = self.inner.state.lock().expect("mux stream poisoned");
                        st.removed || st.reset || st.conn_closed
                    };
                    let open_payload = self
                        .inner
                        .pending_open
                        .lock()
                        .expect("pending_open poisoned")
                        .take();
                    self.inner.open_flushed.store(true, Ordering::Release);
                    if !skip
                        && let Some(op) = open_payload
                    {
                        let open_permit = tokio::select! {
                            _ = self.inner.cancel.cancelled() => {
                                recycle_mux_chunk(payload);
                                return Err(MirageError::Protocol("mux stream reset".into()));
                            }
                            res = self.inner.registry.data_tx.reserve() => match res {
                                Ok(p) => p,
                                Err(_) => {
                                    recycle_mux_chunk(payload);
                                    return Err(MirageError::Protocol("mux connection closed".into()));
                                }
                            }
                        };
                        open_permit.send((FrameType::MuxOpen, op));
                    }
                }
                let permit = tokio::select! {
                    _ = self.inner.cancel.cancelled() => {
                        recycle_mux_chunk(payload);
                        return Err(MirageError::Protocol("mux stream reset".into()));
                    }
                    res = self.inner.registry.data_tx.reserve() => match res {
                        Ok(permit) => permit,
                        Err(_) => {
                            recycle_mux_chunk(payload);
                            return Err(MirageError::Protocol("mux connection closed".into()));
                        }
                    }
                };
                permit.send((FrameType::MuxData, payload));
                drop(open_guard);
                self.inner.registry.touch_stream_activity();
            } else {
                drop(open_guard);
                tokio::select! {
                    _ = self.inner.cancel.cancelled() => {
                        return Err(MirageError::Protocol("mux stream reset".into()));
                    }
                    _ = notified => {}
                }
            }
        }
        Ok(())
    }

    pub async fn close_write(&self) {
        if !self.inner.open_flushed.load(Ordering::Acquire) {
            self.inner.flush_pending_open().await;
        }
        let (send_fin, both_done) = {
            let mut st = self.inner.state.lock().expect("mux stream poisoned");
            if st.reset || st.conn_closed || st.local_fin {
                return;
            }
            st.local_fin = true;
            (true, st.remote_fin)
        };
        if send_fin {
            // Queue MuxFin on data_tx so it stays strictly ordered after prior MuxData frames.
            tokio::select! {
                _ = self.inner.cancel.cancelled() => {}
                res = self.inner.registry.data_tx.send((
                    FrameType::MuxFin,
                    encode_mux_stream_id(self.inner.id).to_vec(),
                )) => {
                    if res.is_ok() {
                        self.inner.registry.touch_stream_activity();
                    }
                }
            }
        }
        if both_done {
            self.inner.registry.remove_stream(self.inner.id);
        }
    }

    pub fn reset(&self) {
        self.inner.registry.reset_and_remove(self.inner.id);
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let need_reset = {
            let st = self.inner.state.lock().expect("mux stream poisoned");
            !st.removed && !st.reset && !st.conn_closed && !(st.local_fin && st.remote_fin)
        };
        if need_reset {
            if !self.inner.open_flushed.load(Ordering::Acquire) {
                self.inner.open_flushed.store(true, Ordering::Release);
                self.inner
                    .pending_open
                    .lock()
                    .expect("pending_open poisoned")
                    .take();
                self.inner.cancel.cancel();
                self.inner.registry.remove_stream(self.inner.id);
            } else {
                self.inner.registry.reset_and_remove(self.inner.id);
            }
        }
    }
}

pub async fn pump_mux_stream<S>(
    local: S,
    stream: MuxStream,
    shutdown: Option<CancellationToken>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pump_mux_stream_with_idle_timeout(local, stream, shutdown, MUX_FIN_IDLE_TIMEOUT).await
}

pub async fn pump_mux_stream_with_idle_timeout<S>(
    local: S,
    stream: MuxStream,
    shutdown: Option<CancellationToken>,
    half_close_idle: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut l_read, mut l_write) = tokio::io::split(local);
    let stop = match shutdown {
        Some(s) => s.child_token(),
        None => CancellationToken::new(),
    };
    let stop_l = stop.clone();
    let stop_r = stop.clone();
    let mux_l = Arc::clone(&stream.inner);
    let mux_r = Arc::clone(&stream.inner);
    let peer_l2r_done = Arc::new(AtomicBool::new(false));
    let peer_r2l_done = Arc::new(AtomicBool::new(false));
    let notify_l2r_done = Arc::new(Notify::new());
    let notify_r2l_done = Arc::new(Notify::new());

    let l2r_done_flag = Arc::clone(&peer_l2r_done);
    let l2r_done_notify = Arc::clone(&notify_l2r_done);
    let r2l_seen_flag = Arc::clone(&peer_r2l_done);
    let r2l_seen_notify = Arc::clone(&notify_r2l_done);
    let stream_ref = &stream;
    let l2r = async move {
        let mut buf = PooledBuf::pump();
        let mut half_closed_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            if half_closed_deadline.is_none() && r2l_seen_flag.load(Ordering::Acquire) {
                half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
            }
            tokio::select! {
                _ = stop_l.cancelled() => {
                    stream_ref.reset();
                    break;
                }
                _ = mux_l.cancel.cancelled() => {
                    break;
                }
                _ = r2l_seen_notify.notified(), if half_closed_deadline.is_none() => {
                    half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
                }
                _ = async {
                    if let Some(d) = half_closed_deadline.as_mut() {
                        d.as_mut().await;
                    }
                }, if half_closed_deadline.is_some() => {
                    stream_ref.close_write().await;
                    break;
                }
                res = l_read.read(&mut buf) => {
                    match res {
                        Ok(0) => {
                            stream_ref.close_write().await;
                            break;
                        }
                        Ok(n) => {
                            if let Some(d) = half_closed_deadline.as_mut() {
                                d.as_mut().reset(tokio::time::Instant::now() + half_close_idle);
                            }
                            if let Err(e) = stream_ref.write_all(&buf[..n]).await {
                                stop_l.cancel();
                                return Err(e);
                            }
                        }
                        Err(e) => {
                            stream_ref.reset();
                            stop_l.cancel();
                            return Err(MirageError::Io(e));
                        }
                    }
                }
            }
        }
        l2r_done_flag.store(true, Ordering::Release);
        l2r_done_notify.notify_one();
        Ok::<(), MirageError>(())
    };

    let l2r_seen_flag = Arc::clone(&peer_l2r_done);
    let l2r_seen_notify = Arc::clone(&notify_l2r_done);
    let r2l_done_flag = Arc::clone(&peer_r2l_done);
    let r2l_done_notify = Arc::clone(&notify_r2l_done);
    let r2l = async move {
        let mut buf = PooledBuf::pump();
        let mut half_closed_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            if half_closed_deadline.is_none() && l2r_seen_flag.load(Ordering::Acquire) {
                half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
            }
            tokio::select! {
                _ = stop_r.cancelled() => {
                    let _ = l_write.shutdown().await;
                    break;
                }
                _ = mux_r.cancel.cancelled() => {
                    let _ = l_write.shutdown().await;
                    break;
                }
                _ = l2r_seen_notify.notified(), if half_closed_deadline.is_none() => {
                    half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
                }
                _ = async {
                    if let Some(d) = half_closed_deadline.as_mut() {
                        d.as_mut().await;
                    }
                }, if half_closed_deadline.is_some() => {
                    let _ = l_write.shutdown().await;
                    stream_ref.reset();
                    break;
                }
                res = stream_ref.read(&mut buf) => {
                    match res {
                        Ok(0) => {
                            let _ = l_write.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if let Some(d) = half_closed_deadline.as_mut() {
                                d.as_mut().reset(tokio::time::Instant::now() + half_close_idle);
                            }
                            if let Err(e) = l_write.write_all(&buf[..n]).await {
                                stream_ref.reset();
                                stop_r.cancel();
                                return Err(MirageError::Io(e));
                            }
                        }
                        Err(e) => {
                            let _ = l_write.shutdown().await;
                            stop_r.cancel();
                            return Err(e);
                        }
                    }
                }
            }
        }
        r2l_done_flag.store(true, Ordering::Release);
        r2l_done_notify.notify_one();
        Ok::<(), MirageError>(())
    };

    let (res1, res2) = tokio::join!(l2r, r2l);
    res1?;
    res2
}

/// Bidirectional pump between a plaintext stream and a Mirage encrypted tunnel.
/// Preserves clean TCP half-close (with a bounded idle drain timeout) while tearing
/// down the opposite direction promptly on any read/write error or shutdown signal.
pub async fn pump_mirage_stream<S, R, W>(
    local: S,
    m_reader: MirageReader<R>,
    m_writer: MirageWriter<W>,
    shutdown: Option<CancellationToken>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pump_mirage_stream_with_idle_timeout(local, m_reader, m_writer, shutdown, HALF_CLOSE_IDLE_TIMEOUT).await
}

pub async fn pump_mirage_stream_with_idle_timeout<S, R, W>(
    local: S,
    mut m_reader: MirageReader<R>,
    mut m_writer: MirageWriter<W>,
    shutdown: Option<CancellationToken>,
    half_close_idle: Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut l_read, mut l_write) = tokio::io::split(local);
    let stop = match shutdown {
        Some(s) => s.child_token(),
        None => CancellationToken::new(),
    };
    let stop_l = stop.clone();
    let stop_r = stop.clone();
    let peer_l2r_done = Arc::new(AtomicBool::new(false));
    let peer_r2l_done = Arc::new(AtomicBool::new(false));
    let notify_l2r_done = Arc::new(Notify::new());
    let notify_r2l_done = Arc::new(Notify::new());

    let l2r_done_flag = Arc::clone(&peer_l2r_done);
    let l2r_done_notify = Arc::clone(&notify_l2r_done);
    let r2l_seen_flag = Arc::clone(&peer_r2l_done);
    let r2l_seen_notify = Arc::clone(&notify_r2l_done);
    let l2r = async move {
        let mut buf = PooledBuf::pump();
        let mut half_closed_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            if half_closed_deadline.is_none() && r2l_seen_flag.load(Ordering::Acquire) {
                half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
            }
            tokio::select! {
                _ = stop_l.cancelled() => {
                    let _ = m_writer.write_close().await;
                    let _ = m_writer.shutdown().await;
                    break;
                }
                _ = r2l_seen_notify.notified(), if half_closed_deadline.is_none() => {
                    half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
                }
                _ = async {
                    if let Some(d) = half_closed_deadline.as_mut() {
                        d.as_mut().await;
                    }
                }, if half_closed_deadline.is_some() => {
                    let _ = m_writer.write_close().await;
                    break;
                }
                res = l_read.read(&mut buf) => {
                    match res {
                        Ok(0) => {
                            // Signal logical half-close in-band only; an outer TCP FIN triggers resets on some middleboxes/TUN proxies.
                            let _ = m_writer.write_close().await;
                            break;
                        }
                        Ok(n) => {
                            if let Some(d) = half_closed_deadline.as_mut() {
                                d.as_mut().reset(tokio::time::Instant::now() + half_close_idle);
                            }
                            if let Err(e) = m_writer.write_data_shaped(&buf[..n]).await {
                                stop_l.cancel();
                                return Err(e);
                            }
                        }
                        Err(e) => {
                            let _ = m_writer.write_close().await;
                            let _ = m_writer.shutdown().await;
                            stop_l.cancel();
                            return Err(MirageError::Io(e));
                        }
                    }
                }
            }
        }
        l2r_done_flag.store(true, Ordering::Release);
        l2r_done_notify.notify_one();
        Ok::<(), MirageError>(())
    };

    let l2r_seen_flag = Arc::clone(&peer_l2r_done);
    let l2r_seen_notify = Arc::clone(&notify_l2r_done);
    let r2l_done_flag = Arc::clone(&peer_r2l_done);
    let r2l_done_notify = Arc::clone(&notify_r2l_done);
    let r2l = async move {
        let mut frame_buf = Vec::new();
        let mut half_closed_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            if half_closed_deadline.is_none() && l2r_seen_flag.load(Ordering::Acquire) {
                half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
            }
            tokio::select! {
                _ = stop_r.cancelled() => {
                    let _ = l_write.shutdown().await;
                    break;
                }
                _ = l2r_seen_notify.notified(), if half_closed_deadline.is_none() => {
                    half_closed_deadline = Some(Box::pin(tokio::time::sleep(half_close_idle)));
                }
                _ = async {
                    if let Some(d) = half_closed_deadline.as_mut() {
                        d.as_mut().await;
                    }
                }, if half_closed_deadline.is_some() => {
                    let _ = l_write.shutdown().await;
                    break;
                }
                res = m_reader.read_frame_into(&mut frame_buf) => {
                    match res {
                        Ok(Some(FrameType::Data)) => {
                            if let Some(d) = half_closed_deadline.as_mut() {
                                d.as_mut().reset(tokio::time::Instant::now() + half_close_idle);
                            }
                            if !frame_buf.is_empty()
                                && let Err(e) = l_write.write_all(&frame_buf).await
                            {
                                stop_r.cancel();
                                return Err(MirageError::Io(e));
                            }
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => {
                            let _ = l_write.shutdown().await;
                            break;
                        }
                        Err(e) => {
                            let _ = l_write.shutdown().await;
                            stop_r.cancel();
                            return Err(e);
                        }
                    }
                }
            }
        }
        r2l_done_flag.store(true, Ordering::Release);
        r2l_done_notify.notify_one();
        Ok::<(), MirageError>(())
    };

    let (res1, res2) = tokio::join!(l2r, r2l);
    res1?;
    res2
}

#[derive(Debug, Clone)]
pub struct UdpOverTcpPacket {
    pub session_id: u64,
    pub addr: TargetAddr,
    pub payload: Vec<u8>,
}

impl UdpOverTcpPacket {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32 + self.payload.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        self.addr.encode(&mut out)?;
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 9 {
            return Err(MirageError::Protocol("UdpOverTcpPacket too short".into()));
        }
        let session_id = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        let (addr, consumed) = TargetAddr::decode(&bytes[8..])?;
        let payload = bytes[8 + consumed..].to_vec();
        Ok(Self {
            session_id,
            addr,
            payload,
        })
    }
}

#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub direction: u8,
    pub session_id: u64,
    pub seq: u64,
    pub timestamp: u64,
    pub addr: TargetAddr,
    pub payload: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_udp_datagram_into(
    cache: &UdpEpochCipherCache,
    rng: &mut SessionRng,
    direction: u8,
    session_id: u64,
    seq: u64,
    timestamp: u64,
    addr: &TargetAddr,
    payload: &[u8],
    now: u64,
    max_wire_size: usize,
    max_pad: usize,
    out_wire: &mut Vec<u8>,
) -> Result<()> {
    let epoch = now / UDP_EPOCH_SECS;
    let mut rnd = [0u8; NONCE24_LEN + 2];
    rng.fill_bytes(&mut rnd);
    let mut nonce = [0u8; NONCE24_LEN];
    nonce.copy_from_slice(&rnd[..NONCE24_LEN]);
    let pad_seed = u16::from_le_bytes([rnd[NONCE24_LEN], rnd[NONCE24_LEN + 1]]);
    out_wire.clear();
    out_wire.reserve(NONCE24_LEN + 64 + payload.len() + max_pad + AEAD_TAG_LEN);
    out_wire.extend_from_slice(&nonce);
    out_wire.push(direction);
    out_wire.extend_from_slice(&session_id.to_be_bytes());
    out_wire.extend_from_slice(&seq.to_be_bytes());
    out_wire.extend_from_slice(&timestamp.to_be_bytes());
    addr.encode(out_wire)?;
    if payload.len() > u16::MAX as usize {
        return Err(MirageError::Protocol("UDP payload too large".into()));
    }
    out_wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out_wire.extend_from_slice(payload);

    let overhead = NONCE24_LEN + AEAD_TAG_LEN;
    let pt_len = out_wire.len() - NONCE24_LEN;
    let available = max_wire_size.saturating_sub(overhead + pt_len);
    let pad_cap = available.min(max_pad);
    let pad_len = if pad_cap > 0 {
        ((pad_seed as u32 * (pad_cap as u32 + 1)) >> 16) as usize
    } else {
        0
    };
    if pad_len > 0 {
        out_wire.resize(out_wire.len() + pad_len, 0u8);
    }

    let full_pt_len = out_wire.len() - NONCE24_LEN;
    let tag = cache.encrypt_detached(
        epoch,
        &nonce,
        b"",
        &mut out_wire[NONCE24_LEN..NONCE24_LEN + full_pt_len],
    )?;
    out_wire.extend_from_slice(&tag);
    Ok(())
}

pub fn encode_udp_datagram_cached(
    cache: &UdpEpochCipherCache,
    pkt: &UdpPacket,
    now: u64,
    max_wire_size: usize,
    max_pad: usize,
) -> Result<Vec<u8>> {
    thread_local! {
        static UDP_RNG: std::cell::RefCell<Option<SessionRng>> = const { std::cell::RefCell::new(None) };
    }
    let mut wire = Vec::new();
    UDP_RNG.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(SessionRng::from_os()?);
        }
        let rng = slot.as_mut().expect("rng initialized");
        encode_udp_datagram_into(
            cache,
            rng,
            pkt.direction,
            pkt.session_id,
            pkt.seq,
            pkt.timestamp,
            &pkt.addr,
            &pkt.payload,
            now,
            max_wire_size,
            max_pad,
            &mut wire,
        )
    })?;
    Ok(wire)
}

pub(crate) fn decode_udp_datagram_into(
    cache: &UdpEpochCipherCache,
    wire: &[u8],
    now: u64,
    max_skew: u64,
    scratch: &mut Vec<u8>,
) -> Result<([u8; NONCE24_LEN], UdpPacket)> {
    // Minimum: 24 nonce + (1+8+8+8+1+2 = 28) pt + 16 tag = 68 bytes.
    if wire.len() < NONCE24_LEN + 28 + AEAD_TAG_LEN {
        return Err(MirageError::AuthFailed);
    }
    let mut nonce = [0u8; NONCE24_LEN];
    nonce.copy_from_slice(&wire[..NONCE24_LEN]);
    let ct = &wire[NONCE24_LEN..];
    let pt_len = ct.len() - AEAD_TAG_LEN;
    let ct_body = &ct[..pt_len];
    let tag: [u8; AEAD_TAG_LEN] = ct[pt_len..].try_into().expect("16 bytes");

    let epoch = now / UDP_EPOCH_SECS;
    let rem = now % UDP_EPOCH_SECS;
    let mut candidate_epochs = [epoch, epoch];
    let mut n_epochs = 1usize;
    if rem <= max_skew && epoch > 0 {
        candidate_epochs[1] = epoch - 1;
        n_epochs = 2;
    } else if UDP_EPOCH_SECS - rem <= max_skew {
        candidate_epochs[1] = epoch + 1;
        n_epochs = 2;
    }

    let mut ok = false;
    for &ep in &candidate_epochs[..n_epochs] {
        scratch.clear();
        scratch.extend_from_slice(ct_body);
        if cache.decrypt_detached(ep, &nonce, b"", scratch, &tag).is_ok() {
            ok = true;
            break;
        }
    }
    if !ok {
        return Err(MirageError::AuthFailed);
    }
    parse_udp_plaintext(nonce, scratch, now, max_skew)
}

pub fn decode_udp_datagram_cached(
    cache: &UdpEpochCipherCache,
    wire: &[u8],
    now: u64,
    max_skew: u64,
) -> Result<([u8; NONCE24_LEN], UdpPacket)> {
    let mut scratch = Vec::new();
    decode_udp_datagram_into(cache, wire, now, max_skew, &mut scratch)
}

fn parse_udp_plaintext(
    nonce: [u8; NONCE24_LEN],
    pt: &[u8],
    now: u64,
    max_skew: u64,
) -> Result<([u8; NONCE24_LEN], UdpPacket)> {
    if pt.len() < 28 {
        return Err(MirageError::AuthFailed);
    }
    let direction = pt[0];
    if direction != UDP_DIR_C2S
        && direction != UDP_DIR_S2C
        && direction != UDP_DIR_CHAFF
        && direction != UDP_DIR_RUDP_INIT
        && direction != UDP_DIR_RUDP_ACCEPT
    {
        return Err(MirageError::AuthFailed);
    }
    let session_id = u64::from_be_bytes(pt[1..9].try_into().expect("8 bytes"));
    let seq = u64::from_be_bytes(pt[9..17].try_into().expect("8 bytes"));
    let timestamp = u64::from_be_bytes(pt[17..25].try_into().expect("8 bytes"));
    if !verify_timestamp(timestamp, now, max_skew) {
        return Err(MirageError::AuthFailed);
    }
    let (addr, consumed) = TargetAddr::decode(&pt[25..])?;
    let len_off = 25 + consumed;
    if pt.len() < len_off + 2 {
        return Err(MirageError::AuthFailed);
    }
    let payload_len = u16::from_be_bytes([pt[len_off], pt[len_off + 1]]) as usize;
    let payload_start = len_off + 2;
    if pt.len() < payload_start + payload_len {
        return Err(MirageError::AuthFailed);
    }
    let payload = pt[payload_start..payload_start + payload_len].to_vec();
    Ok((
        nonce,
        UdpPacket {
            direction,
            session_id,
            seq,
            timestamp,
            addr,
            payload,
        },
    ))
}

pub fn encode_udp_datagram(
    psk: &SecretKey,
    pkt: &UdpPacket,
    now: u64,
    max_wire_size: usize,
    max_pad: usize,
) -> Result<Vec<u8>> {
    let epoch = now / UDP_EPOCH_SECS;
    let key = derive_udp_epoch_key(psk, epoch);
    let rnd: [u8; NONCE24_LEN + 2] = random_bytes()?;
    let mut nonce = [0u8; NONCE24_LEN];
    nonce.copy_from_slice(&rnd[..NONCE24_LEN]);
    let pad_seed = u16::from_le_bytes([rnd[NONCE24_LEN], rnd[NONCE24_LEN + 1]]);

    let mut pt = Vec::with_capacity(64 + pkt.payload.len() + max_pad);
    pt.push(pkt.direction);
    pt.extend_from_slice(&pkt.session_id.to_be_bytes());
    pt.extend_from_slice(&pkt.seq.to_be_bytes());
    pt.extend_from_slice(&pkt.timestamp.to_be_bytes());
    pkt.addr.encode(&mut pt)?;
    if pkt.payload.len() > u16::MAX as usize {
        return Err(MirageError::Protocol("UDP payload too large".into()));
    }
    pt.extend_from_slice(&(pkt.payload.len() as u16).to_be_bytes());
    pt.extend_from_slice(&pkt.payload);

    let overhead = NONCE24_LEN + AEAD_TAG_LEN;
    let available = max_wire_size.saturating_sub(overhead + pt.len());
    let pad_cap = available.min(max_pad);
    let pad_len = if pad_cap > 0 {
        ((pad_seed as u32 * (pad_cap as u32 + 1)) >> 16) as usize
    } else {
        0
    };
    if pad_len > 0 {
        pt.resize(pt.len() + pad_len, 0u8);
    }

    let ct = xaead_encrypt(&key, &nonce, b"", &pt)?;
    let mut wire = Vec::with_capacity(NONCE24_LEN + ct.len());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&ct);
    Ok(wire)
}

pub fn decode_udp_datagram(
    psk: &SecretKey,
    wire: &[u8],
    now: u64,
    max_skew: u64,
) -> Result<([u8; NONCE24_LEN], UdpPacket)> {
    // Minimum: 24 nonce + (1+8+8+8+1+2 = 28) pt + 16 tag = 68 bytes.
    if wire.len() < NONCE24_LEN + 28 + AEAD_TAG_LEN {
        return Err(MirageError::AuthFailed);
    }
    let mut nonce = [0u8; NONCE24_LEN];
    nonce.copy_from_slice(&wire[..NONCE24_LEN]);
    let ct = &wire[NONCE24_LEN..];

    let epoch = now / UDP_EPOCH_SECS;
    let rem = now % UDP_EPOCH_SECS;
    let mut candidate_epochs = Vec::with_capacity(2);
    candidate_epochs.push(epoch);
    if rem <= max_skew && epoch > 0 {
        candidate_epochs.push(epoch - 1);
    } else if UDP_EPOCH_SECS - rem <= max_skew {
        candidate_epochs.push(epoch + 1);
    }

    let mut decrypted = None;
    for ep in candidate_epochs {
        let key = derive_udp_epoch_key(psk, ep);
        if let Ok(pt) = xaead_decrypt(&key, &nonce, b"", ct) {
            decrypted = Some(pt);
            break;
        }
    }
    let pt = decrypted.ok_or(MirageError::AuthFailed)?;
    parse_udp_plaintext(nonce, &pt, now, max_skew)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfs::unwrap_client_init;

    #[tokio::test]
    async fn handshake_and_framing_all_modes() {
        let psk = SecretKey::from_bytes(random_bytes().unwrap());
        let target = TargetAddr::Domain("example.com".into(), 443);
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            ..Default::default()
        };

        for mode in [
            CamouflageMode::None,
            CamouflageMode::Printable,
            CamouflageMode::Tls,
        ] {
            for pref in [
                CipherPreference::Auto,
                CipherPreference::Aes256Gcm,
                CipherPreference::ChaCha20Poly1305,
            ] {
                let replay = ReplayCache::with_window_secs(60);
                let (wire, c_state) =
                    build_client_init(&psk, FLAG_TCP_STREAM, &target, mode, "www.example.com", pref)
                        .unwrap();
                let (inner, aad) = unwrap_client_init(mode, &wire).unwrap();
                let parsed = parse_client_init(&inner, &aad, &psk, unix_now(), 60, &replay).unwrap();
                assert_eq!(parsed.target, target);
                assert!(parse_client_init(&inner, &aad, &psk, unix_now(), 60, &replay).is_err());

                let (srv_wire, s_keys) =
                    build_server_init(&parsed, &psk, mode, CipherPreference::Auto).unwrap();
                let mut cursor = std::io::Cursor::new(srv_wire);
                let c_keys = read_server_init(&mut cursor, c_state, &psk, mode)
                    .await
                    .unwrap();
                assert_eq!(c_keys.cipher, s_keys.cipher);
                assert_eq!(c_keys.c2s_data.as_bytes(), s_keys.c2s_data.as_bytes());
                assert_eq!(c_keys.s2c_data.as_bytes(), s_keys.s2c_data.as_bytes());

                let mut buf = Vec::new();
                let mut writer = MirageWriter::new(
                    &mut buf,
                    c_keys.cipher,
                    c_keys.c2s_data,
                    c_keys.c2s_len,
                    mode,
                    &shaping,
                )
                .unwrap();
                writer.write_data_shaped(b"hello mirage protocol").await.unwrap();
                writer.write_close().await.unwrap();

                let mut reader = MirageReader::new(
                    std::io::Cursor::new(buf),
                    s_keys.cipher,
                    s_keys.c2s_data,
                    s_keys.c2s_len,
                    mode,
                );
                let mut received = Vec::new();
                while let Some((ftype, data)) = reader.read_frame().await.unwrap() {
                    assert_eq!(ftype, FrameType::Data);
                    received.extend_from_slice(&data);
                }
                assert_eq!(received, b"hello mirage protocol");
            }
        }

        // Reject legacy v1 (0x01) ClientInit handshakes cleanly.
        let salt: [u8; 16] = random_bytes().unwrap();
        let mut body = vec![0u8; 64];
        body[32] = 0x00;
        let mut hdr = [0u8; CLIENT_HDR_PT_LEN];
        hdr[0] = 0x01; // legacy v1
        hdr[1] = FLAG_TCP_STREAM;
        hdr[2..10].copy_from_slice(&unix_now().to_be_bytes());
        hdr[10..12].copy_from_slice(&(body.len() as u16).to_be_bytes());
        hdr[12..14].copy_from_slice(&31u16.to_be_bytes());
        hdr[14] = 0x01;
        hdr[15] = 0x01;
        let hk = derive_tcp_client_hdr_key(&psk, &salt);
        let bk = derive_tcp_client_body_key(&psk, &salt);
        let enc_hdr = aead_encrypt(&hk, &seq_to_nonce(0), b"", &hdr).unwrap();
        let mut baad = Vec::new();
        baad.extend_from_slice(&salt);
        baad.extend_from_slice(&enc_hdr);
        let enc_body = aead_encrypt(&bk, &seq_to_nonce(1), &baad, &body).unwrap();
        let mut inner = Vec::new();
        inner.extend_from_slice(&salt);
        inner.extend_from_slice(&enc_hdr);
        inner.extend_from_slice(&enc_body);
        let replay = ReplayCache::with_window_secs(60);
        assert!(parse_client_init(&inner, b"", &psk, unix_now(), 60, &replay).is_err());
    }

    #[test]
    fn udp_datagram_round_trip_and_tamper() {
        let psk = SecretKey::from_bytes(random_bytes().unwrap());
        let now = unix_now();
        let pkt = UdpPacket {
            direction: UDP_DIR_C2S,
            session_id: 0xdead_beef_cafe_babe,
            seq: 7,
            timestamp: now,
            addr: TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 53),
            payload: b"dns-query".to_vec(),
        };
        let wire = encode_udp_datagram(&psk, &pkt, now, 1280, 64).unwrap();
        assert!(wire.len() <= 1280);
        let (_nonce, dec) = decode_udp_datagram(&psk, &wire, now, 60).unwrap();
        assert_eq!(dec.session_id, pkt.session_id);
        assert_eq!(dec.seq, pkt.seq);
        assert_eq!(dec.addr, pkt.addr);
        assert_eq!(dec.payload, pkt.payload);

        let mut bad = wire.clone();
        bad[30] ^= 0xff;
        assert!(decode_udp_datagram(&psk, &bad, now, 60).is_err());
    }

    #[tokio::test]
    async fn multi_rekey_synchronization() {
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            chaff_prob: 0.0,
            ..Default::default()
        };
        for mode in [CamouflageMode::None, CamouflageMode::Tls] {
            for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
                let dk = SecretKey::from_bytes(random_bytes().unwrap());
                let lk = SecretKey::from_bytes(random_bytes().unwrap());
                let mut wire = Vec::new();
                let mut writer =
                    MirageWriter::new(&mut wire, suite, dk.clone(), lk.clone(), mode, &shaping)
                        .unwrap();
                writer.set_rekey_interval(3);
                for i in 0u8..20 {
                    writer
                        .write_frame(FrameType::Data, &vec![i; (i as usize) + 1])
                        .await
                        .unwrap();
                }
                writer.write_close().await.unwrap();

                let mut reader =
                    MirageReader::new(std::io::Cursor::new(wire), suite, dk, lk, mode);
                reader.set_rekey_interval(3);
                let mut count = 0u8;
                while let Some((ftype, data)) = reader.read_frame().await.unwrap() {
                    assert_eq!(ftype, FrameType::Data);
                    assert_eq!(data, vec![count; (count as usize) + 1]);
                    count += 1;
                }
                assert_eq!(count, 20);
            }
        }
    }

    #[tokio::test]
    async fn mid_frame_truncation_returns_error() {
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            chaff_prob: 0.0,
            ..Default::default()
        };
        for mode in [CamouflageMode::None, CamouflageMode::Tls] {
            let dk = SecretKey::from_bytes(random_bytes().unwrap());
            let lk = SecretKey::from_bytes(random_bytes().unwrap());
            let suite = CipherSuite::Aes256Gcm;
            // Clean 0-byte EOF at boundary is Ok(None).
            let mut empty_reader = MirageReader::new(
                std::io::Cursor::new(Vec::<u8>::new()),
                suite,
                dk.clone(),
                lk.clone(),
                mode,
            );
            assert!(empty_reader.read_frame().await.unwrap().is_none());

            let mut wire = Vec::new();
            let mut writer =
                MirageWriter::new(&mut wire, suite, dk.clone(), lk.clone(), mode, &shaping).unwrap();
            writer.write_frame(FrameType::Data, b"hello truncation test").await.unwrap();

            // Truncated header.
            let mut r_hdr = MirageReader::new(
                std::io::Cursor::new(wire[..3].to_vec()),
                suite,
                dk.clone(),
                lk.clone(),
                mode,
            );
            assert!(r_hdr.read_frame().await.is_err());

            // Truncated body.
            let mut r_body = MirageReader::new(
                std::io::Cursor::new(wire[..wire.len() - 5].to_vec()),
                suite,
                dk,
                lk,
                mode,
            );
            assert!(r_body.read_frame().await.is_err());
        }
    }

    #[tokio::test]
    async fn prefixed_reader_preserves_leftover() {
        let mut r = PrefixedReader::new(b"abc".to_vec(), std::io::Cursor::new(b"defgh".to_vec()));
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abcdefgh");
    }

    #[tokio::test]
    async fn read_frame_into_and_cached_udp_epoch_rollover() {
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            chaff_prob: 0.0,
            ..Default::default()
        };
        for mode in [
            CamouflageMode::None,
            CamouflageMode::Printable,
            CamouflageMode::Tls,
        ] {
            for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
                let dk = SecretKey::from_bytes(random_bytes().unwrap());
                let lk = SecretKey::from_bytes(random_bytes().unwrap());
                let mut wire = Vec::new();
                let mut writer =
                    MirageWriter::new(&mut wire, suite, dk.clone(), lk.clone(), mode, &shaping)
                        .unwrap();
                writer.set_rekey_interval(2);
                writer
                    .write_connect(&TargetAddr::Domain("example.com".into(), 443))
                    .await
                    .unwrap();
                writer.write_frame(FrameType::Data, b"alpha").await.unwrap();
                writer.write_frame(FrameType::Data, b"beta").await.unwrap();
                writer.write_frame(FrameType::Data, b"gamma").await.unwrap();
                writer.write_close().await.unwrap();

                let mut reader = MirageReader::new(
                    std::io::Cursor::new(wire.clone()),
                    suite,
                    dk.clone(),
                    lk.clone(),
                    mode,
                );
                reader.set_rekey_interval(2);
                let mut buf = Vec::new();
                assert_eq!(reader.read_frame_into(&mut buf).await.unwrap(), Some(FrameType::Connect));
                assert_eq!(
                    TargetAddr::decode(&buf).unwrap().0,
                    TargetAddr::Domain("example.com".into(), 443)
                );
                assert_eq!(reader.read_frame_into(&mut buf).await.unwrap(), Some(FrameType::Data));
                assert_eq!(buf, b"alpha");
                assert_eq!(reader.read_frame_into(&mut buf).await.unwrap(), Some(FrameType::Data));
                assert_eq!(buf, b"beta");
                assert_eq!(reader.read_frame_into(&mut buf).await.unwrap(), Some(FrameType::Data));
                assert_eq!(buf, b"gamma");
                assert_eq!(reader.read_frame_into(&mut buf).await.unwrap(), None);

                // Tampered TLS record header byte (AAD mismatch) must fail decrypt.
                if mode == CamouflageMode::Tls {
                    let mut bad_hdr = wire.clone();
                    bad_hdr[2] ^= 0x01;
                    let mut r_hdr = MirageReader::new(
                        std::io::Cursor::new(bad_hdr),
                        suite,
                        dk.clone(),
                        lk.clone(),
                        mode,
                    );
                    assert!(r_hdr.read_frame_into(&mut buf).await.is_err());
                }

                // Tampered byte must be rejected by in-place AEAD decrypt.
                let mut bad = wire;
                let idx = bad.len() - 1;
                bad[idx] ^= 0x55;
                let mut r_bad = MirageReader::new(std::io::Cursor::new(bad), suite, dk, lk, mode);
                r_bad.set_rekey_interval(2);
                let _ = r_bad.read_frame_into(&mut buf).await.unwrap(); // Connect intact
                let mut saw_err = false;
                for _ in 0..5 {
                    match r_bad.read_frame_into(&mut buf).await {
                        Ok(Some(_)) => continue,
                        Ok(None) => break,
                        Err(_) => {
                            saw_err = true;
                            break;
                        }
                    }
                }
                assert!(saw_err, "tampered frame must fail in-place AEAD decrypt in {mode:?}");
            }
        }

        // UdpEpochCipherCache boundary rollover across epoch, epoch-1, and epoch+1.
        let psk = SecretKey::from_bytes(random_bytes().unwrap());
        let cache = UdpEpochCipherCache::new(psk.clone());
        let boundary = UDP_EPOCH_SECS * 1000;
        let pkt_prev = UdpPacket {
            direction: UDP_DIR_C2S,
            session_id: 99,
            seq: 1,
            timestamp: boundary - 5,
            addr: TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 53),
            payload: b"prev-epoch".to_vec(),
        };
        let wire_prev = encode_udp_datagram_cached(&cache, &pkt_prev, boundary - 5, 1280, 32).unwrap();
        let (_, dec_prev) = decode_udp_datagram_cached(&cache, &wire_prev, boundary + 5, 60).unwrap();
        assert_eq!(dec_prev.payload, b"prev-epoch");

        let pkt_next = UdpPacket {
            timestamp: boundary + 5,
            payload: b"next-epoch".to_vec(),
            ..pkt_prev
        };
        let wire_next = encode_udp_datagram_cached(&cache, &pkt_next, boundary + 5, 1280, 32).unwrap();
        let (_, dec_next) = decode_udp_datagram_cached(&cache, &wire_next, boundary - 5, 60).unwrap();
        assert_eq!(dec_next.payload, b"next-epoch");
        // Verify wire compatibility with uncached decoder.
        let (_, dec_uncached) = decode_udp_datagram(&psk, &wire_next, boundary - 5, 60).unwrap();
        assert_eq!(dec_uncached.payload, b"next-epoch");
    }

    #[tokio::test]
    async fn pump_half_close_idle_timeout_exits_cleanly() {
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            chaff_prob: 0.0,
            ..Default::default()
        };
        let c2s_d = SecretKey::from_bytes(random_bytes().unwrap());
        let c2s_l = SecretKey::from_bytes(random_bytes().unwrap());
        let s2c_d = SecretKey::from_bytes(random_bytes().unwrap());
        let s2c_l = SecretKey::from_bytes(random_bytes().unwrap());

        let (local_app, local_pump) = tokio::io::duplex(4096);
        let (remote_peer, remote_pump) = tokio::io::duplex(4096);
        let (r_read, r_write) = tokio::io::split(remote_pump);

        let m_reader = MirageReader::new(r_read, CipherSuite::Aes256Gcm, s2c_d, s2c_l, CamouflageMode::Tls);
        let m_writer = MirageWriter::new(
            r_write,
            CipherSuite::Aes256Gcm,
            c2s_d,
            c2s_l,
            CamouflageMode::Tls,
            &shaping,
        )
        .unwrap();

        let pump = tokio::spawn(pump_mirage_stream_with_idle_timeout(
            local_pump,
            m_reader,
            m_writer,
            None,
            Duration::from_millis(120),
        ));

        // Close local write side while keeping remote peer silently open.
        let (mut _lr, mut lw) = tokio::io::split(local_app);
        lw.shutdown().await.unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("pump must exit after half-close idle timeout")
            .unwrap();
        assert!(res.is_ok(), "expected clean timeout exit, got {res:?}");
        drop(remote_peer);
    }

    #[derive(Clone)]
    struct CountingWriter {
        inner: Arc<StdMutex<(Vec<u8>, usize, usize)>>, // (bytes, write_calls, max_write_len)
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut guard = self.inner.lock().unwrap();
            guard.0.extend_from_slice(buf);
            guard.1 += 1;
            guard.2 = guard.2.max(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn bulk_64k_l2r_pump_exercises_batching() {
        let shaping = crate::config::ShapingProfile::Fast.shaping_config();
        let c2s_d = SecretKey::from_bytes(random_bytes().unwrap());
        let c2s_l = SecretKey::from_bytes(random_bytes().unwrap());
        let s2c_d = SecretKey::from_bytes(random_bytes().unwrap());
        let s2c_l = SecretKey::from_bytes(random_bytes().unwrap());

        let (mut local_app, local_pump) = tokio::io::duplex(256 * 1024);
        let (_remote_r, remote_r_pump) = tokio::io::duplex(1024);
        let captured = Arc::new(StdMutex::new((Vec::new(), 0usize, 0usize)));
        let cw = CountingWriter {
            inner: Arc::clone(&captured),
        };
        let m_reader = MirageReader::new(
            remote_r_pump,
            CipherSuite::Aes256Gcm,
            s2c_d,
            s2c_l,
            CamouflageMode::Tls,
        );
        let m_writer = MirageWriter::new(
            cw,
            CipherSuite::Aes256Gcm,
            c2s_d.clone(),
            c2s_l.clone(),
            CamouflageMode::Tls,
            &shaping,
        )
        .unwrap();

        let pump = tokio::spawn(pump_mirage_stream_with_idle_timeout(
            local_pump,
            m_reader,
            m_writer,
            None,
            Duration::from_millis(200),
        ));

        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        local_app.write_all(&payload).await.unwrap();
        local_app.shutdown().await.unwrap();
        drop(_remote_r);
        pump.await.unwrap().unwrap();

        let (wire, write_calls, max_write_len) = {
            let g = captured.lock().unwrap();
            (g.0.clone(), g.1, g.2)
        };
        assert!(
            max_write_len >= BULK_BATCH_BYTES,
            "expected >= 64 KiB batched write syscall, got max_write_len={max_write_len}"
        );
        assert!(
            write_calls < 20,
            "expected batched writes (<20 calls for 256 KiB), got {write_calls}"
        );

        let mut reader = MirageReader::new(
            std::io::Cursor::new(wire),
            CipherSuite::Aes256Gcm,
            c2s_d,
            c2s_l,
            CamouflageMode::Tls,
        );
        let mut received = Vec::new();
        while let Some((ft, data)) = reader.read_frame().await.unwrap() {
            assert_eq!(ft, FrameType::Data);
            received.extend_from_slice(&data);
        }
        assert_eq!(received, payload);
    }

    #[test]
    fn mux_wire_codec_round_trip_and_bounds() {
        let target = TargetAddr::Domain("example.com".into(), 443);
        let open = encode_mux_open(7, &target).unwrap();
        assert_eq!(decode_mux_open(&open).unwrap(), (7, target));
        assert!(encode_mux_open(0, &TargetAddr::V4(Ipv4Addr::LOCALHOST, 80)).is_err());
        assert!(encode_mux_open(1, &TargetAddr::None).is_err());

        let max_data = vec![0xAB; MUX_MAX_DATA_PAYLOAD];
        let enc_data = encode_mux_data(9, &max_data).unwrap();
        assert_eq!(enc_data.len(), MAX_FRAME_PAYLOAD);
        assert_eq!(decode_mux_data(&enc_data).unwrap(), (9, max_data.as_slice()));
        assert!(encode_mux_data(9, &vec![0u8; MUX_MAX_DATA_PAYLOAD + 1]).is_err());
        assert_eq!(decode_mux_data(&encode_mux_stream_id(3)).unwrap(), (3, &[][..]));
        assert!(decode_mux_data(&[0, 0, 0]).is_err());

        let fin = encode_mux_stream_id(42);
        assert_eq!(decode_mux_stream_id(&fin).unwrap(), 42);
        assert!(decode_mux_stream_id(&encode_mux_stream_id(0)).is_err());
        assert!(decode_mux_stream_id(&[1, 2, 3]).is_err());

        let wu = encode_mux_window_update(5, MUX_WINDOW_UPDATE_THRESHOLD);
        assert_eq!(
            decode_mux_window_update(&wu).unwrap(),
            (5, MUX_WINDOW_UPDATE_THRESHOLD)
        );
        assert!(decode_mux_window_update(&encode_mux_window_update(0, 1024)).is_err());
        assert!(decode_mux_window_update(&encode_mux_window_update(1, 0)).is_err());
    }

    #[tokio::test]
    async fn mux_window_update_fin_drain_and_retiring_close() {
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel();
        let (data_tx, mut data_rx) = mpsc::channel(32);
        let stop = CancellationToken::new();
        let reg = MuxRegistry::new(ctrl_tx, data_tx, stop);

        // 1. Window update emitted when >= 1 MiB consumed.
        let inner = reg.try_insert_stream(1, MUX_MAX_STREAMS_PER_CONN).unwrap();
        let stream = MuxStream::new(inner);
        reg.on_mux_data(1, &vec![0x42u8; MUX_WINDOW_UPDATE_THRESHOLD as usize]);
        let mut out = vec![0u8; MUX_WINDOW_UPDATE_THRESHOLD as usize];
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(n, MUX_WINDOW_UPDATE_THRESHOLD as usize);
        let (ft, payload) = ctrl_rx.try_recv().expect("expected MuxWindowUpdate");
        assert_eq!(ft, FrameType::MuxWindowUpdate);
        assert_eq!(
            decode_mux_window_update(&payload).unwrap(),
            (1, MUX_WINDOW_UPDATE_THRESHOLD)
        );

        // 2. Peer exceeding remaining 4 MiB receive window triggers MuxReset and removes stream.
        reg.on_mux_data(1, &vec![1u8; MUX_MAX_DATA_PAYLOAD]);
        // Exhaust remaining window using valid chunks.
        let mut rem = MUX_INITIAL_WINDOW as usize - MUX_MAX_DATA_PAYLOAD;
        while rem > 0 {
            let chunk = rem.min(MUX_MAX_DATA_PAYLOAD);
            reg.on_mux_data(1, &vec![2u8; chunk]);
            rem -= chunk;
        }
        reg.on_mux_data(1, &[9u8]); // 1 byte over 4 MiB window
        let (ft_rst, payload_rst) = ctrl_rx.try_recv().expect("expected MuxReset on overflow");
        assert_eq!(ft_rst, FrameType::MuxReset);
        assert_eq!(decode_mux_stream_id(&payload_rst).unwrap(), 1);
        assert_eq!(reg.active_streams(), 0);
        drop(stream);

        // 3. MuxFin silent-peer idle drain exits cleanly and sends MuxReset after timeout.
        let inner2 = reg.try_insert_stream(2, MUX_MAX_STREAMS_PER_CONN).unwrap();
        let stream2 = MuxStream::new(inner2);
        let (mut app, pump_end) = tokio::io::duplex(4096);
        let drain_task = tokio::spawn(pump_mux_stream_with_idle_timeout(
            pump_end,
            stream2,
            None,
            Duration::from_millis(120),
        ));
        app.write_all(b"half-close").await.unwrap();
        app.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), drain_task)
            .await
            .expect("silent remote must drain after half-close idle timeout")
            .unwrap()
            .unwrap();
        let (d_ft, d_payload) = data_rx.recv().await.unwrap();
        assert_eq!(d_ft, FrameType::MuxData);
        assert_eq!(decode_mux_data(&d_payload).unwrap(), (2, b"half-close".as_slice()));
        let (f_ft, f_payload) = data_rx.recv().await.unwrap();
        assert_eq!(f_ft, FrameType::MuxFin);
        assert_eq!(decode_mux_stream_id(&f_payload).unwrap(), 2);
        let (r_ft, r_payload) = ctrl_rx.try_recv().unwrap();
        assert_eq!(r_ft, FrameType::MuxReset);
        assert_eq!(decode_mux_stream_id(&r_payload).unwrap(), 2);

        // 4. Retiring connection emits outer Close once active streams reach 0.
        let inner3 = reg.try_insert_stream(3, MUX_MAX_STREAMS_PER_CONN).unwrap();
        let stream3 = MuxStream::new(inner3);
        reg.mark_retiring();
        assert!(ctrl_rx.try_recv().is_err(), "must not close while stream 3 active");
        assert!(reg.try_insert_stream(4, MUX_MAX_STREAMS_PER_CONN).is_some());
        reg.remove_stream(4);
        assert!(ctrl_rx.try_recv().is_err(), "must still wait for stream 3");
        stream3.close_write().await;
        reg.on_mux_fin(3);
        let (c_ft, _) = ctrl_rx.try_recv().expect("expected graceful outer Close");
        assert_eq!(c_ft, FrameType::Close);
    }

    #[tokio::test]
    async fn reader_buffers_multiple_frames_and_catches_truncation() {
        let psk = SecretKey::from_bytes(random_bytes().unwrap());
        let cache = UdpEpochCipherCache::new(psk);
        let mut rng = SessionRng::from_os().unwrap();
        let mut wire = Vec::new();
        let mut scratch = Vec::new();
        let now = unix_now();
        let addr = TargetAddr::V4(Ipv4Addr::new(1, 1, 1, 1), 53);
        for i in 0..32u64 {
            encode_udp_datagram_into(
                &cache,
                &mut rng,
                UDP_DIR_C2S,
                7,
                i + 1,
                now,
                &addr,
                b"burst-udp",
                now,
                1280,
                32,
                &mut wire,
            )
            .unwrap();
            let (_, dec) = decode_udp_datagram_into(&cache, &wire, now, 60, &mut scratch).unwrap();
            assert_eq!(dec.seq, i + 1);
            assert_eq!(dec.payload, b"burst-udp");
        }

        let dk = SecretKey::from_bytes(random_bytes().unwrap());
        let lk = SecretKey::from_bytes(random_bytes().unwrap());
        let shaping = ShapingConfig {
            jitter_max_ms: 0,
            chaff_prob: 0.0,
            early_frames_min: 0,
            early_frames_max: 0,
            ..Default::default()
        };
        for mode in [CamouflageMode::Tls, CamouflageMode::None] {
            let mut buf = Vec::new();
            let mut writer = MirageWriter::new(
                &mut buf,
                CipherSuite::Aes256Gcm,
                dk.clone(),
                lk.clone(),
                mode,
                &shaping,
            )
            .unwrap();
            for i in 0..10u8 {
                writer.write_frame(FrameType::Data, &[i; 1024]).await.unwrap();
            }
            // Write > 128 KiB across multiple frames to exercise both contiguous rbuf decrypt and 64 KiB boundary straddles.
            for i in 0..12u8 {
                writer
                    .write_frame(FrameType::Data, &[i.wrapping_add(17); 12_000])
                    .await
                    .unwrap();
            }
            writer.write_close().await.unwrap();
            drop(writer);
            let truncated = buf[..buf.len() - 5].to_vec();

            let mut reader = MirageReader::new(
                std::io::Cursor::new(buf),
                CipherSuite::Aes256Gcm,
                dk.clone(),
                lk.clone(),
                mode,
            );
            for i in 0..10u8 {
                let (ft, data) = reader.read_frame().await.unwrap().unwrap();
                assert_eq!(ft, FrameType::Data);
                assert_eq!(data, vec![i; 1024]);
            }
            for i in 0..12u8 {
                let (ft, data) = reader.read_frame().await.unwrap().unwrap();
                assert_eq!(ft, FrameType::Data);
                assert_eq!(data, vec![i.wrapping_add(17); 12_000]);
            }
            assert!(reader.read_frame().await.unwrap().is_none());

            let mut bad_reader = MirageReader::new(
                std::io::Cursor::new(truncated),
                CipherSuite::Aes256Gcm,
                dk.clone(),
                lk.clone(),
                mode,
            );
            let mut saw_err = false;
            loop {
                match bad_reader.read_frame().await {
                    Ok(Some(_)) => continue,
                    Ok(None) => break,
                    Err(_) => {
                        saw_err = true;
                        break;
                    }
                }
            }
            assert!(saw_err, "truncated frame in {mode:?} must error");
        }
    }

    #[tokio::test]
    async fn client_mux_open_coalesces_timer_flushes_and_drop_suppresses() {
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel();
        let (data_tx, mut data_rx) = mpsc::channel(32);
        let stop = CancellationToken::new();
        let reg = MuxRegistry::new(ctrl_tx, data_tx, stop);

        // 1. Client write flushes MuxOpen immediately before first MuxData on data_tx.
        let open1 = encode_mux_open(1, &TargetAddr::Domain("c.example".into(), 443)).unwrap();
        let s1 = MuxStream::new(
            reg.try_insert_client_stream(1, MUX_MAX_STREAMS_PER_CONN, open1)
                .unwrap(),
        );
        s1.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let (ft1, p1) = data_rx.try_recv().expect("MuxOpen expected first");
        let (ft2, p2) = data_rx.try_recv().expect("MuxData expected second");
        assert_eq!(ft1, FrameType::MuxOpen);
        assert_eq!(decode_mux_open(&p1).unwrap().0, 1);
        assert_eq!(ft2, FrameType::MuxData);
        assert_eq!(decode_mux_data(&p2).unwrap(), (1, b"GET / HTTP/1.1\r\n".as_slice()));
        s1.close_write().await;
        reg.on_mux_fin(1);
        let (ft3, _) = data_rx.try_recv().expect("MuxFin expected");
        assert_eq!(ft3, FrameType::MuxFin);

        // 2. Server-speaks-first: no write -> timer flushes MuxOpen within ~2 ms.
        let open2 = encode_mux_open(2, &TargetAddr::Domain("ssh.example".into(), 22)).unwrap();
        let s2 = MuxStream::new(
            reg.try_insert_client_stream(2, MUX_MAX_STREAMS_PER_CONN, open2)
                .unwrap(),
        );
        let (ft_t, p_t) = tokio::time::timeout(Duration::from_millis(200), data_rx.recv())
            .await
            .expect("MuxOpen timer did not flush")
            .unwrap();
        assert_eq!(ft_t, FrameType::MuxOpen);
        assert_eq!(decode_mux_open(&p_t).unwrap().0, 2);
        drop(s2);
        let (ft_r, _) = ctrl_rx.try_recv().expect("drop after flush must emit MuxReset");
        assert_eq!(ft_r, FrameType::MuxReset);

        // 3. Immediate drop before 2 ms sends neither MuxOpen nor MuxReset.
        let open3 = encode_mux_open(3, &TargetAddr::Domain("drop.example".into(), 443)).unwrap();
        let s3 = MuxStream::new(
            reg.try_insert_client_stream(3, MUX_MAX_STREAMS_PER_CONN, open3)
                .unwrap(),
        );
        drop(s3);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(data_rx.try_recv().is_err(), "dropped stream must not flush MuxOpen");
        assert!(ctrl_rx.try_recv().is_err(), "dropped unopened stream must not send MuxReset");

        // 4. Writing to a reset unopened stream must fail without emitting MuxOpen.
        let open4 = encode_mux_open(4, &TargetAddr::Domain("rst.example".into(), 443)).unwrap();
        let s4 = MuxStream::new(
            reg.try_insert_client_stream(4, MUX_MAX_STREAMS_PER_CONN, open4)
                .unwrap(),
        );
        reg.on_mux_reset(4);
        assert!(s4.write_all(b"after-reset").await.is_err());
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(data_rx.try_recv().is_err(), "reset unopened stream must not flush MuxOpen");
    }
}
