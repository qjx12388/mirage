use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{CamouflageMode, ShapingConfig};
use crate::crypto::{random_bytes, random_range_usize};
use crate::{MirageError, Result};

pub const PRINTABLE_PREFIX_LEN: usize = 24;
pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const TLS_MIN_CLIENT_INNER_LEN: usize = 96;
pub const TLS_MIN_SERVER_INNER_LEN: usize = 64;
pub const TLS_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

const TLS_CIPHER_SUITES: [u16; 7] = [
    0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xcca9, 0xcca8,
];
const TLS_SIG_ALGS: [u16; 6] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501];

pub fn tls_client_hello_aad(sni: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(14 + sni.len());
    aad.extend_from_slice(b"mirage-tls-ch:");
    aad.extend_from_slice(sni);
    aad
}

pub fn generate_printable_prefix() -> Result<[u8; PRINTABLE_PREFIX_LEN]> {
    let mut out = [0u8; PRINTABLE_PREFIX_LEN];
    for b in &mut out {
        *b = crate::crypto::random_range_u64(0x21, 0x7e)? as u8;
    }
    Ok(out)
}

pub fn prepare_client_camouflage_aad(
    mode: CamouflageMode,
    tls_sni: &str,
) -> Result<(Vec<u8> /* prefix */, Vec<u8> /* aad */)> {
    match mode {
        CamouflageMode::None => Ok((Vec::new(), Vec::new())),
        CamouflageMode::Printable => {
            let prefix = generate_printable_prefix()?.to_vec();
            let aad = prefix.clone();
            Ok((prefix, aad))
        }
        CamouflageMode::Tls => {
            let aad = tls_client_hello_aad(tls_sni.as_bytes());
            Ok((Vec::new(), aad))
        }
    }
}

pub fn wrap_client_init(
    mode: CamouflageMode,
    inner: &[u8],
    printable_prefix: &[u8],
    tls_sni: &str,
) -> Result<Vec<u8>> {
    match mode {
        CamouflageMode::None => Ok(inner.to_vec()),
        CamouflageMode::Printable => {
            let mut out = Vec::with_capacity(printable_prefix.len() + inner.len());
            out.extend_from_slice(printable_prefix);
            out.extend_from_slice(inner);
            Ok(out)
        }
        CamouflageMode::Tls => wrap_client_init_tls(inner, tls_sni),
    }
}

pub fn unwrap_client_init(
    mode: CamouflageMode,
    wire: &[u8],
) -> Result<(Vec<u8> /* inner */, Vec<u8> /* aad */)> {
    match mode {
        CamouflageMode::None => Ok((wire.to_vec(), Vec::new())),
        CamouflageMode::Printable => {
            if wire.len() < PRINTABLE_PREFIX_LEN + 64 {
                return Err(MirageError::Protocol("printable ClientInit too short".into()));
            }
            let prefix = &wire[..PRINTABLE_PREFIX_LEN];
            if !prefix.iter().all(|b| (0x21..=0x7e).contains(b)) {
                return Err(MirageError::Protocol("invalid printable ASCII prefix".into()));
            }
            Ok((wire[PRINTABLE_PREFIX_LEN..].to_vec(), prefix.to_vec()))
        }
        CamouflageMode::Tls => unwrap_client_init_tls(wire),
    }
}

/// Packs Mirage `ClientInit` bytes into a syntactically valid TLS 1.3 ClientHello.
/// Fields used:
/// - `inner[0..32]` -> `client_random`
/// - `inner[32..64]` -> `legacy_session_id`
/// - `inner[64..96]` -> `key_share` (X25519 32-byte key_exchange)
/// - `inner[96..]` -> `session_ticket` extension opaque payload
pub fn wrap_client_init_tls(inner: &[u8], sni: &str) -> Result<Vec<u8>> {
    if inner.len() < TLS_MIN_CLIENT_INNER_LEN {
        return Err(MirageError::Protocol(
            "inner ClientInit too short for TLS camouflage".into(),
        ));
    }
    let sni_bytes = sni.as_bytes();
    if sni_bytes.is_empty() || sni_bytes.len() > 253 {
        return Err(MirageError::Config("invalid TLS SNI length".into()));
    }

    let mut exts = Vec::with_capacity(128 + inner.len());

    // 1. server_name (0x0000)
    let sni_ext_len = 5 + sni_bytes.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_versions (0x002b) -> TLS 1.3 only
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000a) -> x25519, secp256r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 4. signature_algorithms (0x000d)
    let sig_bytes_len = TLS_SIG_ALGS.len() * 2;
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((sig_bytes_len + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sig_bytes_len as u16).to_be_bytes());
    for alg in TLS_SIG_ALGS {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // 5. key_share (0x0033) -> x25519 (32 bytes = inner[64..96])
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&inner[64..96]);

    // 6. session_ticket (0x0023) -> remaining inner bytes
    let ticket = &inner[96..];
    exts.extend_from_slice(&0x0023u16.to_be_bytes());
    exts.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    exts.extend_from_slice(ticket);

    // 7. Optional random TLS padding (0x0015) for extra record length irregularity
    let tls_pad_len = random_range_usize(0, 32)?;
    if tls_pad_len > 0 {
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(tls_pad_len as u16).to_be_bytes());
        exts.resize(exts.len() + tls_pad_len, 0u8);
    }

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&inner[0..32]); // client_random
    body.push(32); // legacy_session_id length
    body.extend_from_slice(&inner[32..64]); // legacy_session_id

    let suites_len = TLS_CIPHER_SUITES.len() * 2;
    body.extend_from_slice(&(suites_len as u16).to_be_bytes());
    for suite in TLS_CIPHER_SUITES {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    if body.len() > 0x00ff_ffff || body.len() + 4 > u16::MAX as usize {
        return Err(MirageError::Protocol("TLS ClientHello too large".into()));
    }
    let hs_len = body.len();
    let rec_len = hs_len + 4;

    let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // Handshake ClientHello
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.push(((hs_len >> 8) & 0xff) as u8);
    out.push((hs_len & 0xff) as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn unwrap_client_init_tls(record: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if record.len() < TLS_RECORD_HEADER_LEN + 4 + 38 {
        return Err(MirageError::Protocol("TLS record too short".into()));
    }
    if record[0] != 0x16 || record[1] != 0x03 || !(0x01..=0x03).contains(&record[2]) {
        return Err(MirageError::Protocol("not a TLS handshake record".into()));
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != TLS_RECORD_HEADER_LEN + rec_len {
        return Err(MirageError::Protocol("TLS record length mismatch".into()));
    }
    let hs = &record[TLS_RECORD_HEADER_LEN..];
    if hs.len() < 4 || hs[0] != 0x01 {
        return Err(MirageError::Protocol("not a TLS ClientHello".into()));
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() != 4 + hs_len {
        return Err(MirageError::Protocol("TLS handshake length mismatch".into()));
    }
    let body = &hs[4..];
    let mut pos = 0usize;
    if body.len() < 35 || body[0] != 0x03 || body[1] != 0x03 {
        return Err(MirageError::Protocol("invalid ClientHello version".into()));
    }
    pos += 2;
    let client_random = &body[pos..pos + 32];
    pos += 32;
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len != 32 || body.len() < pos + sid_len + 2 {
        return Err(MirageError::Protocol("invalid ClientHello session_id".into()));
    }
    let session_id = &body[pos..pos + 32];
    pos += 32;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + cs_len + 1 {
        return Err(MirageError::Protocol("truncated cipher_suites".into()));
    }
    pos += cs_len;
    let comp_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + comp_len + 2 {
        return Err(MirageError::Protocol("truncated compression_methods".into()));
    }
    pos += comp_len;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() != pos + exts_len {
        return Err(MirageError::Protocol("invalid extensions length".into()));
    }
    let exts = &body[pos..];

    let mut sni: Option<&[u8]> = None;
    let mut key_share: Option<&[u8]> = None;
    let mut ticket: Option<&[u8]> = None;
    let mut epos = 0usize;
    while epos < exts.len() {
        if exts.len() - epos < 4 {
            return Err(MirageError::Protocol("truncated TLS extension header".into()));
        }
        let ext_type = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let ext_len = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if exts.len() - epos < ext_len {
            return Err(MirageError::Protocol("truncated TLS extension body".into()));
        }
        let ext_data = &exts[epos..epos + ext_len];
        epos += ext_len;

        match ext_type {
            0x0000 => {
                // server_name
                if ext_data.len() >= 5 {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    if list_len + 2 == ext_data.len() && ext_data[2] == 0x00 {
                        let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                        if 5 + name_len <= ext_data.len() {
                            sni = Some(&ext_data[5..5 + name_len]);
                        }
                    }
                }
            }
            0x0033 => {
                // key_share -> look for x25519 (0x001d, 32 bytes)
                if ext_data.len() >= 2 {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let mut kpos = 2usize;
                    if list_len + 2 == ext_data.len() {
                        while kpos + 4 <= ext_data.len() {
                            let group = u16::from_be_bytes([ext_data[kpos], ext_data[kpos + 1]]);
                            let klen =
                                u16::from_be_bytes([ext_data[kpos + 2], ext_data[kpos + 3]]) as usize;
                            kpos += 4;
                            if kpos + klen > ext_data.len() {
                                break;
                            }
                            if group == 0x001d && klen == 32 {
                                key_share = Some(&ext_data[kpos..kpos + 32]);
                                break;
                            }
                            kpos += klen;
                        }
                    }
                }
            }
            0x0023 => {
                ticket = Some(ext_data);
            }
            _ => {}
        }
    }

    let sni = sni.ok_or_else(|| MirageError::Protocol("missing SNI extension".into()))?;
    let ks = key_share.ok_or_else(|| MirageError::Protocol("missing x25519 key_share".into()))?;
    let ticket = ticket.ok_or_else(|| MirageError::Protocol("missing session_ticket".into()))?;

    let mut inner = Vec::with_capacity(96 + ticket.len());
    inner.extend_from_slice(client_random);
    inner.extend_from_slice(session_id);
    inner.extend_from_slice(ks);
    inner.extend_from_slice(ticket);
    let aad = tls_client_hello_aad(sni);
    Ok((inner, aad))
}

/// Packs Mirage `ServerInit` into TLS 1.3 ServerHello + ChangeCipherSpec + ApplicationData.
pub fn wrap_server_init_tls(inner: &[u8], client_session_id: &[u8; 32]) -> Result<Vec<u8>> {
    if inner.len() < TLS_MIN_SERVER_INNER_LEN {
        return Err(MirageError::Protocol(
            "inner ServerInit too short for TLS camouflage".into(),
        ));
    }
    let mut sh_exts = Vec::with_capacity(48);
    // supported_versions: TLS 1.3 (0x0304)
    sh_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share: x25519 (0x001d) -> inner[32..64]
    sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    sh_exts.extend_from_slice(&inner[32..64]);

    let mut sh_body = Vec::with_capacity(76 + sh_exts.len());
    sh_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh_body.extend_from_slice(&inner[0..32]); // server_random
    sh_body.push(32);
    sh_body.extend_from_slice(client_session_id);
    sh_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    sh_body.push(0x00); // compression
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);

    let sh_hs_len = sh_body.len();
    let sh_rec_len = sh_hs_len + 4;
    let app_data = &inner[64..];
    if app_data.len() > u16::MAX as usize {
        return Err(MirageError::Protocol("ServerInit app_data too large".into()));
    }

    let mut out = Vec::with_capacity(
        TLS_RECORD_HEADER_LEN + sh_rec_len + TLS_CCS_RECORD.len() + TLS_RECORD_HEADER_LEN + app_data.len(),
    );
    // Record 1: ServerHello
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&(sh_rec_len as u16).to_be_bytes());
    out.push(0x02);
    out.push(((sh_hs_len >> 16) & 0xff) as u8);
    out.push(((sh_hs_len >> 8) & 0xff) as u8);
    out.push((sh_hs_len & 0xff) as u8);
    out.extend_from_slice(&sh_body);
    // Record 2: ChangeCipherSpec
    out.extend_from_slice(&TLS_CCS_RECORD);
    // Record 3: ApplicationData carrying remaining ServerInit bytes
    out.extend_from_slice(&[0x17, 0x03, 0x03]);
    out.extend_from_slice(&(app_data.len() as u16).to_be_bytes());
    out.extend_from_slice(app_data);
    Ok(out)
}

pub async fn read_server_init_tls<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    // Record 1: ServerHello
    let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 || hdr[1] != 0x03 || hdr[2] != 0x03 {
        return Err(MirageError::Protocol("expected TLS ServerHello record".into()));
    }
    let sh_rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(74..=2048).contains(&sh_rec_len) {
        return Err(MirageError::Protocol("invalid TLS ServerHello length".into()));
    }
    let mut sh_rec = vec![0u8; sh_rec_len];
    reader.read_exact(&mut sh_rec).await?;
    if sh_rec[0] != 0x02 {
        return Err(MirageError::Protocol("not a ServerHello handshake".into()));
    }
    let sh_hs_len = ((sh_rec[1] as usize) << 16) | ((sh_rec[2] as usize) << 8) | (sh_rec[3] as usize);
    if sh_hs_len + 4 != sh_rec_len {
        return Err(MirageError::Protocol(
            "ServerHello handshake length mismatch".into(),
        ));
    }
    let body = &sh_rec[4..];
    if body.len() < 74 || body[0] != 0x03 || body[1] != 0x03 {
        return Err(MirageError::Protocol("invalid ServerHello body".into()));
    }
    let server_random = &body[2..34];
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if body.len() < pos + 5 {
        return Err(MirageError::Protocol("truncated ServerHello fields".into()));
    }
    pos += 3; // cipher_suite (2) + compression (1)
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() != pos + exts_len {
        return Err(MirageError::Protocol("invalid ServerHello extensions len".into()));
    }
    let exts = &body[pos..];
    let mut epos = 0usize;
    let mut key_share: Option<&[u8]> = None;
    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            return Err(MirageError::Protocol("truncated ServerHello extension".into()));
        }
        let edata = &exts[epos..epos + elen];
        epos += elen;
        if etype == 0x0033 && edata.len() == 36 && edata[0] == 0x00 && edata[1] == 0x1d && edata[2] == 0x00 && edata[3] == 0x20 {
            key_share = Some(&edata[4..36]);
        }
    }
    let ks = key_share.ok_or_else(|| MirageError::Protocol("missing ServerHello key_share".into()))?;

    // Record 2: ChangeCipherSpec
    let mut ccs = [0u8; 6];
    reader.read_exact(&mut ccs).await?;
    if ccs != TLS_CCS_RECORD {
        return Err(MirageError::Protocol("expected TLS ChangeCipherSpec".into()));
    }

    // Record 3: ApplicationData
    let app_data = read_tls_app_record(reader, 2048).await?;
    let mut inner = Vec::with_capacity(64 + app_data.len());
    inner.extend_from_slice(server_random);
    inner.extend_from_slice(ks);
    inner.extend_from_slice(&app_data);
    Ok(inner)
}

pub async fn write_tls_app_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(MirageError::Protocol("TLS AppData record too large".into()));
    }
    let mut buf = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len());
    buf.extend_from_slice(&[0x17, 0x03, 0x03]);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    Ok(())
}

/// Reads a TLS ApplicationData record, returning `Ok(None)` only on clean EOF
/// at a record boundary. Returns the 5-byte TLS header for RFC 8446-style AAD.
/// Any truncation mid-header or mid-body returns an error.
pub async fn read_tls_app_record_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
    out: &mut Vec<u8>,
) -> Result<Option<[u8; TLS_RECORD_HEADER_LEN]>> {
    let mut hdr = [0u8; TLS_RECORD_HEADER_LEN];
    if reader.read(&mut hdr[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut hdr[1..]).await?;
    if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
        return Err(MirageError::Protocol("expected TLS ApplicationData record".into()));
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > max_len {
        return Err(MirageError::Protocol("TLS ApplicationData exceeds max".into()));
    }
    out.resize(len, 0u8);
    reader.read_exact(out).await?;
    Ok(Some(hdr))
}

pub async fn read_tls_app_record_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    if read_tls_app_record_into(reader, max_len, &mut buf)
        .await?
        .is_some()
    {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

pub async fn read_tls_app_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>> {
    read_tls_app_record_opt(reader, max_len).await?.ok_or_else(|| {
        MirageError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading TLS ApplicationData record",
        ))
    })
}

/// Fast per-session CSPRNG backed by a buffered BLAKE3-XOF stream seeded once
/// from OS randomness so framing never triggers per-frame `getrandom` syscalls.
pub(crate) struct SessionRng {
    xof: blake3::OutputReader,
    buf: [u8; 512],
    pos: usize,
}

impl SessionRng {
    pub(crate) fn from_os() -> Result<Self> {
        let seed = zeroize::Zeroizing::new(random_bytes::<32>()?);
        let xof = blake3::Hasher::new_keyed(&seed).finalize_xof();
        Ok(Self {
            xof,
            buf: [0u8; 512],
            pos: 512,
        })
    }

    pub(crate) fn fill_bytes(&mut self, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            if self.pos >= self.buf.len() {
                self.xof.fill(&mut self.buf);
                self.pos = 0;
            }
            let avail = self.buf.len() - self.pos;
            let take = dst.len().min(avail);
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            dst = &mut dst[take..];
        }
    }

    fn next_u64(&mut self) -> u64 {
        if self.pos + 8 > self.buf.len() {
            self.xof.fill(&mut self.buf);
            self.pos = 0;
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        u64::from_le_bytes(raw)
    }

    fn range_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        let bound = span + 1;
        let limit = u64::MAX - (u64::MAX % bound);
        loop {
            let v = self.next_u64();
            if v < limit {
                return min + (v % bound);
            }
        }
    }

    fn range_usize(&mut self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        self.range_u64(min as u64, max as u64) as usize
    }

    fn gen_bool(&mut self, prob: f64) -> bool {
        if prob <= 0.0 {
            return false;
        }
        if prob >= 1.0 {
            return true;
        }
        let sample = self.next_u64() as f64 / (u64::MAX as f64 + 1.0);
        sample < prob
    }
}

/// Per-session stochastic traffic morphing profile.
/// Early frames (`0..early_cutoff`) use irregular small chunks, wide padding,
/// jitter, and probabilistic chaff to disrupt TLS-in-TLS & ML classifiers.
/// Bulk frames taper to large chunks and low padding for high throughput.
pub struct SessionMorphProfile {
    cfg: ShapingConfig,
    rng: SessionRng,
    pub early_cutoff: u64,
    pub early_chunk_cap: usize,
    pub early_pad_extra: usize,
    pub jitter_cap_ms: u64,
    pub chaff_prob: f64,
    frames_sent: u64,
    data_frames_sent: u64,
}

impl std::fmt::Debug for SessionMorphProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionMorphProfile")
            .field("early_cutoff", &self.early_cutoff)
            .field("early_chunk_cap", &self.early_chunk_cap)
            .field("early_pad_extra", &self.early_pad_extra)
            .field("jitter_cap_ms", &self.jitter_cap_ms)
            .field("chaff_prob", &self.chaff_prob)
            .field("frames_sent", &self.frames_sent)
            .field("data_frames_sent", &self.data_frames_sent)
            .finish()
    }
}

impl SessionMorphProfile {
    pub fn sample(cfg: &ShapingConfig) -> Result<Self> {
        let mut rng = SessionRng::from_os()?;
        let early_cutoff = rng.range_u64(cfg.early_frames_min as u64, cfg.early_frames_max as u64);
        let early_chunk_cap = rng.range_usize(cfg.early_chunk_min, cfg.early_chunk_max);
        let half_pad_span = cfg.early_pad_max.saturating_sub(cfg.early_pad_min) / 2;
        let early_pad_extra = rng.range_usize(0, half_pad_span);
        let jitter_cap_ms = if cfg.jitter_max_ms == 0 {
            0
        } else {
            rng.range_u64(1, cfg.jitter_max_ms)
        };
        let jitter_factor = (rng.range_u64(60, 140) as f64) / 100.0;
        let chaff_prob = (cfg.chaff_prob * jitter_factor).clamp(0.0, 0.5);

        Ok(Self {
            cfg: cfg.clone(),
            rng,
            early_cutoff,
            early_chunk_cap,
            early_pad_extra,
            jitter_cap_ms,
            chaff_prob,
            frames_sent: 0,
            data_frames_sent: 0,
        })
    }

    pub fn is_early(&self) -> bool {
        self.frames_sent < self.early_cutoff
    }

    pub fn next_chunk_len(&mut self, remaining: usize) -> usize {
        if remaining == 0 {
            return 0;
        }
        // Guarantee inner TLS ClientHello (~517 B) splits across >= 2 outer frames (USENIX '24).
        if self.data_frames_sent == 0 && remaining >= 256 && self.early_cutoff > 1 {
            let lo = self.cfg.early_chunk_min.min(remaining / 2).max(1);
            let hi = (remaining - 64).min(384).max(lo);
            let split = self.rng.range_usize(lo, hi);
            return split.min(crate::protocol::MAX_FRAME_PAYLOAD);
        }
        let target = if self.is_early() {
            self.rng.range_usize(self.cfg.early_chunk_min, self.early_chunk_cap)
        } else {
            self.rng.range_usize(self.cfg.bulk_chunk_min, self.cfg.bulk_chunk_max)
        };
        remaining.min(target).min(crate::protocol::MAX_FRAME_PAYLOAD)
    }

    pub fn next_pad_len(&mut self, payload_len: usize) -> usize {
        let max_pad = crate::protocol::MAX_FRAME_PAD;
        if self.is_early() || payload_len < 256 {
            let min = self.cfg.early_pad_min.min(max_pad);
            let max = self
                .cfg
                .early_pad_max
                .saturating_sub(self.early_pad_extra / 2)
                .max(min)
                .min(max_pad);
            self.rng.range_usize(min, max).min(max_pad)
        } else {
            self.rng.range_usize(0, self.cfg.bulk_pad_max.min(max_pad))
        }
    }

    pub fn next_close_pad_len(&mut self) -> usize {
        self.rng.range_usize(0, 64)
    }

    pub fn next_chaff_len(&mut self) -> usize {
        self.rng.range_usize(16, 160)
    }

    pub async fn maybe_jitter(&mut self) {
        if !self.is_early() || self.jitter_cap_ms == 0 {
            return;
        }
        let ms = self.rng.range_u64(0, self.jitter_cap_ms);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    pub fn should_emit_chaff(&mut self) -> bool {
        if !self.is_early() || self.chaff_prob <= 0.0 {
            return false;
        }
        self.rng.gen_bool(self.chaff_prob)
    }

    pub fn on_frame_sent(&mut self) {
        self.on_frame_sent_typed(true, true);
    }

    pub fn on_frame_sent_typed(&mut self, is_data: bool, count_early: bool) {
        if count_early {
            self.frames_sent = self.frames_sent.saturating_add(1);
        }
        if is_data {
            self.data_frames_sent = self.data_frames_sent.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_bytes;

    #[test]
    fn printable_camouflage_round_trip_and_validation() {
        let inner = random_bytes::<140>().unwrap().to_vec();
        let (prefix, aad) = prepare_client_camouflage_aad(CamouflageMode::Printable, "").unwrap();
        assert_eq!(prefix.len(), PRINTABLE_PREFIX_LEN);
        assert_eq!(prefix, aad);
        assert!(prefix.iter().all(|b| (0x21..=0x7e).contains(b)));

        let wire = wrap_client_init(CamouflageMode::Printable, &inner, &prefix, "").unwrap();
        let (decoded, aad2) = unwrap_client_init(CamouflageMode::Printable, &wire).unwrap();
        assert_eq!(decoded, inner);
        assert_eq!(aad2, aad);

        let mut bad = wire.clone();
        bad[0] = 0x00;
        assert!(unwrap_client_init(CamouflageMode::Printable, &bad).is_err());
    }

    #[test]
    fn tls_client_hello_round_trip_and_sni_aad() {
        let inner = random_bytes::<180>().unwrap().to_vec();
        let wire = wrap_client_init_tls(&inner, "cdn.example.org").unwrap();
        assert_eq!(&wire[..3], &[0x16, 0x03, 0x01]);
        let (decoded, aad) = unwrap_client_init_tls(&wire).unwrap();
        assert_eq!(decoded, inner);
        assert_eq!(aad, tls_client_hello_aad(b"cdn.example.org"));

        // Tampering with SNI changes the derived AAD.
        let mut tampered = wire.clone();
        let pos = tampered
            .windows(b"cdn.example.org".len())
            .position(|w| w == b"cdn.example.org")
            .unwrap();
        tampered[pos] = b'x';
        let (_, tampered_aad) = unwrap_client_init_tls(&tampered).unwrap();
        assert_ne!(tampered_aad, aad);
    }

    #[tokio::test]
    async fn tls_server_init_round_trip() {
        let inner = random_bytes::<140>().unwrap().to_vec();
        let sid = random_bytes::<32>().unwrap();
        let wire = wrap_server_init_tls(&inner, &sid).unwrap();
        assert_eq!(&wire[..3], &[0x16, 0x03, 0x03]);
        let mut cursor = std::io::Cursor::new(wire);
        let decoded = read_server_init_tls(&mut cursor).await.unwrap();
        assert_eq!(decoded, inner);
    }

    #[test]
    fn stochastic_profile_varies_across_sessions() {
        let cfg = ShapingConfig::default();
        let profiles: Vec<_> = (0..16)
            .map(|_| SessionMorphProfile::sample(&cfg).unwrap())
            .collect();
        let distinct_caps: std::collections::HashSet<_> =
            profiles.iter().map(|p| p.early_chunk_cap).collect();
        assert!(distinct_caps.len() > 1);
    }
}
