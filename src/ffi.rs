use std::ffi::{CStr, CString, c_char, c_int};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::client::tcp::MirageTcpClient;
use crate::client::udp::{MirageUdpClient, UdpReply};
use crate::config::{decode_psk, generate_psk};
use crate::protocol::{FLAG_TCP_STREAM, FrameType, MirageReader, MirageWriter, TargetAddr};
use crate::uri::MirageUri;

pub struct MirageClient {
    rt: Arc<Runtime>,
    tcp: Arc<MirageTcpClient>,
    udp: Arc<MirageUdpClient>,
    shutdown: CancellationToken,
}

struct StreamReadState {
    reader: MirageReader<OwnedReadHalf>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

pub struct MirageStream {
    rt: Arc<Runtime>,
    reader: Mutex<StreamReadState>,
    writer: Mutex<MirageWriter<OwnedWriteHalf>>,
}

pub struct MirageUdpSocket {
    rt: Arc<Runtime>,
    udp: Arc<MirageUdpClient>,
    scope_id: u64,
    local_addr: SocketAddr,
    reply_tx: mpsc::Sender<UdpReply>,
    reply_rx: Mutex<mpsc::Receiver<UdpReply>>,
}

fn clear_err(err_out: *mut *mut c_char) {
    if !err_out.is_null() {
        // SAFETY: caller guarantees `err_out` is a valid writable pointer when non-null.
        unsafe {
            *err_out = std::ptr::null_mut();
        }
    }
}

fn set_err(err_out: *mut *mut c_char, msg: impl std::fmt::Display) {
    if err_out.is_null() {
        return;
    }
    let clean = msg.to_string().replace('\0', " ");
    if let Ok(cstr) = CString::new(clean) {
        // SAFETY: caller guarantees `err_out` is a valid writable pointer when non-null.
        unsafe {
            *err_out = cstr.into_raw();
        }
    }
}

fn parse_target_addr(host: &str, port: u16) -> TargetAddr {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => TargetAddr::V4(v4, port),
        Ok(IpAddr::V6(v6)) => TargetAddr::V6(v6, port),
        Err(_) => TargetAddr::Domain(host.to_string(), port),
    }
}

async fn resolve_endpoint(endpoint: &str) -> crate::Result<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = tokio::net::lookup_host(endpoint)
        .await
        .map_err(|e| crate::MirageError::Config(format!("resolve '{endpoint}': {e}")))?;
    addrs
        .next()
        .ok_or_else(|| crate::MirageError::Config(format!("no addresses for '{endpoint}'")))
}

/// Generates a 256-bit base64url PSK string. Free with `mirage_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn mirage_keygen() -> *mut c_char {
    catch_unwind(|| match generate_psk() {
        Ok(psk) => CString::new(psk).map(CString::into_raw).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    })
    .unwrap_or(std::ptr::null_mut())
}

/// Frees a string returned by `mirage_keygen` or written to `err_out`.
///
/// # Safety
/// `s` must be null or a pointer previously returned by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `s` must have been allocated via `CString::into_raw` by this library.
        unsafe {
            drop(CString::from_raw(s));
        }
    }));
}

/// Creates a Mirage v2 client handle from a `mirage://` share URI.
///
/// # Safety
/// `uri` must be a valid NUL-terminated C string; `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_client_new_from_uri(
    uri: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut MirageClient {
    catch_unwind(AssertUnwindSafe(|| {
        clear_err(err_out);
        if uri.is_null() {
            set_err(err_out, "uri pointer is null");
            return std::ptr::null_mut();
        }
        // SAFETY: caller guarantees `uri` is a valid NUL-terminated C string.
        let uri_str = match unsafe { CStr::from_ptr(uri) }.to_str() {
            Ok(s) => s,
            Err(_) => {
                set_err(err_out, "uri is not valid UTF-8");
                return std::ptr::null_mut();
            }
        };
        let parsed = match MirageUri::parse(uri_str) {
            Ok(u) => u,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let cfg = parsed.into_client_config();
        let psk = match decode_psk(&cfg.psk) {
            Ok(k) => Arc::new(k),
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(r) => Arc::new(r),
            Err(e) => {
                set_err(err_out, format!("tokio runtime init failed: {e}"));
                return std::ptr::null_mut();
            }
        };
        let server_tcp = match rt.block_on(resolve_endpoint(&cfg.server_tcp)) {
            Ok(a) => a,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let server_udp = match rt.block_on(resolve_endpoint(cfg.effective_server_udp())) {
            Ok(a) => a,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };

        let shutdown = CancellationToken::new();
        let port_ranges = match cfg.effective_port_ranges() {
            Ok(r) => r,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let hop_interval = Duration::from_secs(cfg.hop_interval_secs.unwrap_or(30));
        let tcp = Arc::new(
            MirageTcpClient::new(
                server_tcp,
                Arc::clone(&psk),
                cfg.camouflage,
                cfg.tls_sni.clone(),
                cfg.shaping.clone(),
                None,
            )
            .with_port_ranges(port_ranges.clone()),
        );
        let udp_res = {
            let _guard = rt.enter();
            MirageUdpClient::with_port_rotation(
                server_udp,
                port_ranges,
                hop_interval,
                psk,
                cfg.udp_mode,
                cfg.max_clock_skew_secs,
                cfg.shaping,
                None,
                Arc::clone(&tcp),
                None,
                None,
                5,
                Duration::from_secs(5),
                Duration::from_secs(120),
                shutdown.clone(),
            )
        };
        let udp = match udp_res {
            Ok(u) => u,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };

        Box::into_raw(Box::new(MirageClient {
            rt,
            tcp,
            udp,
            shutdown,
        }))
    }))
    .unwrap_or_else(|_| {
        set_err(err_out, "panic in mirage_client_new_from_uri");
        std::ptr::null_mut()
    })
}

/// Frees a `MirageClient` handle and stops its background tasks.
///
/// # Safety
/// `client` must be null or a valid pointer returned by `mirage_client_new_from_uri`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_client_free(client: *mut MirageClient) {
    if client.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `client` was returned by `mirage_client_new_from_uri`.
        let boxed = unsafe { Box::from_raw(client) };
        boxed.shutdown.cancel();
        drop(boxed);
    }));
}

/// Opens a forward-secret Mirage v2 TCP tunnel stream to `host:port`.
///
/// # Safety
/// `client` must be valid, `host` must be a valid NUL-terminated C string, and `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_tcp_connect(
    client: *const MirageClient,
    host: *const c_char,
    port: u16,
    err_out: *mut *mut c_char,
) -> *mut MirageStream {
    catch_unwind(AssertUnwindSafe(|| {
        clear_err(err_out);
        if client.is_null() || host.is_null() || port == 0 {
            set_err(err_out, "invalid argument to mirage_tcp_connect");
            return std::ptr::null_mut();
        }
        // SAFETY: non-null pointers guaranteed valid by caller contract.
        let client_ref = unsafe { &*client };
        let host_str = match unsafe { CStr::from_ptr(host) }.to_str() {
            Ok(s) if !s.is_empty() => s,
            _ => {
                set_err(err_out, "invalid host string");
                return std::ptr::null_mut();
            }
        };
        let target = parse_target_addr(host_str, port);
        match client_ref
            .rt
            .block_on(client_ref.tcp.open_stream(FLAG_TCP_STREAM, target))
        {
            Ok((reader, writer)) => Box::into_raw(Box::new(MirageStream {
                rt: Arc::clone(&client_ref.rt),
                reader: Mutex::new(StreamReadState {
                    reader,
                    read_buf: Vec::new(),
                    read_pos: 0,
                    eof: false,
                }),
                writer: Mutex::new(writer),
            })),
            Err(e) => {
                set_err(err_out, e);
                std::ptr::null_mut()
            }
        }
    }))
    .unwrap_or_else(|_| {
        set_err(err_out, "panic in mirage_tcp_connect");
        std::ptr::null_mut()
    })
}

/// Writes `len` bytes into a Mirage TCP stream. Returns bytes written or -1 on error.
///
/// # Safety
/// `stream` must be valid and `data` must be readable for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_tcp_write(
    stream: *mut MirageStream,
    data: *const u8,
    len: usize,
) -> isize {
    catch_unwind(AssertUnwindSafe(|| {
        if stream.is_null() || (data.is_null() && len > 0) || len > isize::MAX as usize {
            return -1;
        }
        if len == 0 {
            return 0;
        }
        // SAFETY: non-null valid pointers guaranteed by caller contract; Mutex prevents aliasing.
        let s = unsafe { &*stream };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        match s.rt.block_on(async {
            let mut writer = s.writer.lock().await;
            writer.write_data_shaped(slice).await
        }) {
            Ok(()) => len as isize,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Reads up to `cap` bytes from a Mirage TCP stream (buffers partial frames).
/// Returns >0 bytes read, 0 on clean EOF/Close, or -1 on error.
///
/// # Safety
/// `stream` must be valid and `buf` must be writable for `cap` bytes when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_tcp_read(
    stream: *mut MirageStream,
    buf: *mut u8,
    cap: usize,
) -> isize {
    catch_unwind(AssertUnwindSafe(|| {
        if stream.is_null() || (buf.is_null() && cap > 0) || cap > isize::MAX as usize {
            return -1;
        }
        if cap == 0 {
            return 0;
        }
        // SAFETY: non-null valid pointers guaranteed by caller contract; Mutex prevents aliasing.
        let s = unsafe { &*stream };
        let copied = s.rt.block_on(async {
            let mut st = s.reader.lock().await;
            if st.read_pos < st.read_buf.len() {
                let n = (st.read_buf.len() - st.read_pos).min(cap);
                let dst = unsafe { std::slice::from_raw_parts_mut(buf, n) };
                dst.copy_from_slice(&st.read_buf[st.read_pos..st.read_pos + n]);
                st.read_pos += n;
                if st.read_pos >= st.read_buf.len() {
                    st.read_buf.clear();
                    st.read_pos = 0;
                }
                return Ok(n as isize);
            }
            if st.eof {
                return Ok(0);
            }
            loop {
                match st.reader.read_frame().await {
                    Ok(None) => {
                        st.eof = true;
                        return Ok(0);
                    }
                    Ok(Some((FrameType::Data, data))) => {
                        if data.is_empty() {
                            continue;
                        }
                        let n = data.len().min(cap);
                        let dst = unsafe { std::slice::from_raw_parts_mut(buf, n) };
                        dst.copy_from_slice(&data[..n]);
                        if n < data.len() {
                            st.read_buf = data;
                            st.read_pos = n;
                        }
                        return Ok(n as isize);
                    }
                    Ok(Some(_)) => continue,
                    Err(_) => return Err(()),
                }
            }
        });
        copied.unwrap_or(-1)
    }))
    .unwrap_or(-1)
}

/// Sends a Mirage `Close` frame (half-close write direction). Returns 0 on success, -1 on error.
///
/// # Safety
/// `stream` must be null or a valid pointer returned by `mirage_tcp_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_tcp_close_write(stream: *mut MirageStream) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if stream.is_null() {
            return -1;
        }
        // SAFETY: non-null valid pointer guaranteed by caller contract; Mutex prevents aliasing.
        let s = unsafe { &*stream };
        match s.rt.block_on(async {
            let mut writer = s.writer.lock().await;
            writer.write_close().await
        }) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Frees a `MirageStream` handle.
///
/// # Safety
/// `stream` must be null or a valid pointer returned by `mirage_tcp_connect`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_tcp_free(stream: *mut MirageStream) {
    if stream.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `stream` was returned by `mirage_tcp_connect`.
        unsafe {
            drop(Box::from_raw(stream));
        }
    }));
}

/// Opens a logical Mirage v2 UDP socket (supports native UDP & automatic UDP-over-TCP).
///
/// # Safety
/// `client` must be valid and `err_out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_udp_open(
    client: *const MirageClient,
    err_out: *mut *mut c_char,
) -> *mut MirageUdpSocket {
    catch_unwind(AssertUnwindSafe(|| {
        clear_err(err_out);
        if client.is_null() {
            set_err(err_out, "client pointer is null");
            return std::ptr::null_mut();
        }
        // SAFETY: caller guarantees `client` is valid.
        let c = unsafe { &*client };
        let scope_id = c.udp.alloc_scope_id();
        let (reply_tx, reply_rx) = mpsc::channel(256);
        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Box::into_raw(Box::new(MirageUdpSocket {
            rt: Arc::clone(&c.rt),
            udp: Arc::clone(&c.udp),
            scope_id,
            local_addr,
            reply_tx,
            reply_rx: Mutex::new(reply_rx),
        }))
    }))
    .unwrap_or_else(|_| {
        set_err(err_out, "panic in mirage_udp_open");
        std::ptr::null_mut()
    })
}

/// Sends a UDP datagram via Mirage v2 to `host:port`. Returns payload len or -1 on error.
///
/// # Safety
/// `sock` must be valid, `host` must be a valid NUL-terminated C string, and `data` must be readable for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_udp_send(
    sock: *mut MirageUdpSocket,
    host: *const c_char,
    port: u16,
    data: *const u8,
    len: usize,
) -> isize {
    catch_unwind(AssertUnwindSafe(|| {
        if sock.is_null()
            || host.is_null()
            || port == 0
            || (data.is_null() && len > 0)
            || len > isize::MAX as usize
        {
            return -1;
        }
        // SAFETY: caller guarantees non-null valid pointers.
        let s = unsafe { &*sock };
        let host_str = match unsafe { CStr::from_ptr(host) }.to_str() {
            Ok(h) if !h.is_empty() => h,
            _ => return -1,
        };
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        let dst = parse_target_addr(host_str, port);
        match s.rt.block_on(
            s.udp
                .send_datagram(s.scope_id, s.local_addr, dst, slice, &s.reply_tx),
        ) {
            Ok(()) => len as isize,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Receives a UDP reply with timeout (`timeout_ms`).
/// Returns payload length (>0), 0 on timeout, or -1 on error.
///
/// # Safety
/// `sock` must be valid; output buffers must be writable for their declared capacities when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_udp_recv(
    sock: *mut MirageUdpSocket,
    buf: *mut u8,
    cap: usize,
    timeout_ms: u32,
    src_host_buf: *mut c_char,
    src_host_cap: usize,
    src_port_out: *mut u16,
) -> isize {
    catch_unwind(AssertUnwindSafe(|| {
        if sock.is_null()
            || (buf.is_null() && cap > 0)
            || cap > isize::MAX as usize
            || src_host_cap > isize::MAX as usize
        {
            return -1;
        }
        // SAFETY: caller guarantees non-null valid pointers.
        let s = unsafe { &*sock };
        let recv_res = s.rt.block_on(async {
            let mut rx = s.reply_rx.lock().await;
            tokio::time::timeout(Duration::from_millis(timeout_ms as u64), rx.recv()).await
        });
        let reply = match recv_res {
            Ok(Some(r)) => r,
            Ok(None) => return -1,
            Err(_) => return 0, // timeout
        };
        let n = reply.payload.len().min(cap);
        if n > 0 {
            let dst = unsafe { std::slice::from_raw_parts_mut(buf, n) };
            dst.copy_from_slice(&reply.payload[..n]);
        }
        if !src_host_buf.is_null() && src_host_cap > 0 {
            let ip_str = reply.remote.ip().to_string();
            let bytes = ip_str.as_bytes();
            let copy_len = bytes.len().min(src_host_cap - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), src_host_buf.cast::<u8>(), copy_len);
                *src_host_buf.add(copy_len) = 0;
            }
        }
        if !src_port_out.is_null() {
            unsafe {
                *src_port_out = reply.remote.port();
            }
        }
        n as isize
    }))
    .unwrap_or(-1)
}

/// Closes a logical Mirage v2 UDP socket and releases its NAT table entries.
///
/// # Safety
/// `sock` must be null or a valid pointer returned by `mirage_udp_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mirage_udp_free(sock: *mut MirageUdpSocket) {
    if sock.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `sock` was returned by `mirage_udp_open`.
        let boxed = unsafe { Box::from_raw(sock) };
        boxed.rt.block_on(boxed.udp.clear_scope(boxed.scope_id));
        drop(boxed);
    }));
}
