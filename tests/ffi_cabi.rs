use std::ffi::{CStr, CString};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

use mirage::config::{CamouflageMode, CipherPreference, ServerConfig, ShapingConfig};
use mirage::ffi::{
    mirage_client_free, mirage_client_new_from_uri, mirage_keygen, mirage_string_free,
    mirage_tcp_close_write, mirage_tcp_connect, mirage_tcp_free, mirage_tcp_read, mirage_tcp_write,
    mirage_udp_free, mirage_udp_open, mirage_udp_recv, mirage_udp_send,
};
use mirage::server::start_server;

#[test]
fn c_abi_end_to_end_and_null_safety() {
    // Null safety checks.
    unsafe {
        assert!(mirage_client_new_from_uri(std::ptr::null(), std::ptr::null_mut()).is_null());
        mirage_client_free(std::ptr::null_mut());
        mirage_tcp_free(std::ptr::null_mut());
        mirage_udp_free(std::ptr::null_mut());
        mirage_string_free(std::ptr::null_mut());
        assert_eq!(mirage_tcp_write(std::ptr::null_mut(), std::ptr::null(), 0), -1);
        assert_eq!(mirage_tcp_read(std::ptr::null_mut(), std::ptr::null_mut(), 0), -1);
        assert_eq!(mirage_tcp_close_write(std::ptr::null_mut()), -1);
    }

    // Keygen via C-ABI.
    let key_ptr = mirage_keygen();
    assert!(!key_ptr.is_null());
    let psk = unsafe { CStr::from_ptr(key_ptr) }.to_str().unwrap().to_string();
    assert_eq!(psk.len(), 43);
    unsafe { mirage_string_free(key_ptr) };

    // Start local echo servers + Mirage server on a dedicated runtime (FFI owns its own runtime).
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (tcp_echo, udp_echo, srv) = rt.block_on(async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_echo = u.local_addr().unwrap();
        let ur = Arc::clone(&u);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = ur.recv_from(&mut buf).await {
                let _ = ur.send_to(&buf[..n], peer).await;
            }
        });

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
                max_probe_tasks: 16,
                max_idle_pool_sessions: 16,
                pool_idle_timeout_secs: 60,
                max_mux_sessions: 64,
                max_rudp_sessions: 32,
                rudp_max_down_mbps: 200,
                rudp_max_up_mbps: 100,
                cipher: CipherPreference::Auto,
                shaping_profile: None,
                shaping: ShapingConfig {
                    jitter_max_ms: 0,
                    chaff_prob: 0.0,
                    ..Default::default()
                },
                tailscale: mirage::config::TailscaleConfig::default(),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
        (tcp_echo, udp_echo, srv)
    });

    let uri = format!(
        "mirage://{}@127.0.0.1:{}?camo=tls&sni=www.example.com&udp=native&udp_port={}",
        psk,
        srv.tcp_addr.port(),
        srv.udp_addr.port()
    );
    let c_uri = CString::new(uri).unwrap();
    let mut err_ptr: *mut std::ffi::c_char = std::ptr::null_mut();
    let client = unsafe { mirage_client_new_from_uri(c_uri.as_ptr(), &mut err_ptr) };
    assert!(!client.is_null(), "mirage_client_new_from_uri returned null");
    assert!(err_ptr.is_null());

    // TCP connect + write + partial chunked read (proves internal frame buffering) + half-close.
    let c_host = CString::new("127.0.0.1").unwrap();
    let stream = unsafe { mirage_tcp_connect(client, c_host.as_ptr(), tcp_echo.port(), &mut err_ptr) };
    assert!(!stream.is_null());
    let payload: Vec<u8> = (0..1024usize).map(|i| (i % 199) as u8).collect();
    assert_eq!(
        unsafe { mirage_tcp_write(stream, payload.as_ptr(), payload.len()) },
        payload.len() as isize
    );
    assert_eq!(unsafe { mirage_tcp_close_write(stream) }, 0);

    let mut received = Vec::new();
    let mut chunk = [0u8; 73]; // intentionally odd small buffer
    loop {
        let n = unsafe { mirage_tcp_read(stream, chunk.as_mut_ptr(), chunk.len()) };
        assert!(n >= 0, "mirage_tcp_read failed");
        if n == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..n as usize]);
    }
    assert_eq!(received, payload);
    assert_eq!(
        unsafe { mirage_tcp_read(stream, chunk.as_mut_ptr(), usize::MAX) },
        -1
    );
    unsafe { mirage_tcp_free(stream) };

    // UDP open + send + recv.
    let sock = unsafe { mirage_udp_open(client, &mut err_ptr) };
    assert!(!sock.is_null());
    let msg = b"c-abi-udp-roundtrip";
    assert_eq!(
        unsafe { mirage_udp_send(sock, c_host.as_ptr(), udp_echo.port(), msg.as_ptr(), msg.len()) },
        msg.len() as isize
    );
    let mut ubuf = [0u8; 256];
    let mut src_ip = [0u8; 64];
    let mut src_port: u16 = 0;
    let rn = unsafe {
        mirage_udp_recv(
            sock,
            ubuf.as_mut_ptr(),
            ubuf.len(),
            3000,
            src_ip.as_mut_ptr().cast(),
            src_ip.len(),
            &mut src_port,
        )
    };
    assert_eq!(rn, msg.len() as isize);
    assert_eq!(&ubuf[..rn as usize], msg);
    assert_eq!(src_port, udp_echo.port());
    let src_str = unsafe { CStr::from_ptr(src_ip.as_ptr().cast()) }
        .to_str()
        .unwrap();
    assert_eq!(src_str, "127.0.0.1");
    assert_eq!(
        unsafe {
            mirage_udp_recv(
                sock,
                ubuf.as_mut_ptr(),
                usize::MAX,
                10,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
            )
        },
        -1
    );
    assert_eq!(
        unsafe {
            mirage_udp_recv(
                sock,
                ubuf.as_mut_ptr(),
                ubuf.len(),
                10,
                src_ip.as_mut_ptr().cast(),
                usize::MAX,
                std::ptr::null_mut(),
            )
        },
        -1
    );
    unsafe {
        mirage_udp_free(sock);
        mirage_client_free(client);
    }
    rt.block_on(srv.shutdown());
}

#[derive(Copy, Clone)]
struct SendPtr<T>(*mut T);
unsafe impl<T> Send for SendPtr<T> {}

#[test]
fn c_abi_concurrent_stream_and_udp_io() {
    let key_ptr = mirage_keygen();
    let psk = unsafe { CStr::from_ptr(key_ptr) }.to_str().unwrap().to_string();
    unsafe { mirage_string_free(key_ptr) };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (tcp_echo, srv) = rt.block_on(async {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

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
                max_probe_tasks: 16,
                max_idle_pool_sessions: 16,
                pool_idle_timeout_secs: 60,
                max_mux_sessions: 64,
                max_rudp_sessions: 32,
                rudp_max_down_mbps: 200,
                rudp_max_up_mbps: 100,
                cipher: CipherPreference::Auto,
                shaping_profile: None,
                shaping: ShapingConfig {
                    jitter_max_ms: 0,
                    chaff_prob: 0.0,
                    ..Default::default()
                },
                tailscale: mirage::config::TailscaleConfig::default(),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
        (tcp_echo, srv)
    });

    let uri = format!(
        "mirage://{}@127.0.0.1:{}?camo=tls&sni=www.example.com&udp=native&udp_port={}",
        psk,
        srv.tcp_addr.port(),
        srv.udp_addr.port()
    );
    let c_uri = CString::new(uri).unwrap();
    let client = unsafe { mirage_client_new_from_uri(c_uri.as_ptr(), std::ptr::null_mut()) };
    assert!(!client.is_null());

    let c_host = CString::new("127.0.0.1").unwrap();
    let stream =
        unsafe { mirage_tcp_connect(client, c_host.as_ptr(), tcp_echo.port(), std::ptr::null_mut()) };
    assert!(!stream.is_null());

    let payload: Vec<u8> = (0..(128 * 1024usize)).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let writer_ptr = SendPtr(stream);
    let reader_ptr = SendPtr(stream);

    let wt = std::thread::spawn(move || {
        let ptr = writer_ptr;
        for chunk in payload.chunks(4096) {
            assert_eq!(
                unsafe { mirage_tcp_write(ptr.0, chunk.as_ptr(), chunk.len()) },
                chunk.len() as isize
            );
        }
        assert_eq!(unsafe { mirage_tcp_close_write(ptr.0) }, 0);
    });

    let rt_thread = std::thread::spawn(move || {
        let ptr = reader_ptr;
        let mut out = Vec::new();
        let mut buf = [0u8; 3001];
        loop {
            let n = unsafe { mirage_tcp_read(ptr.0, buf.as_mut_ptr(), buf.len()) };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        out
    });

    wt.join().unwrap();
    let received = rt_thread.join().unwrap();
    assert_eq!(received, expected);

    unsafe {
        mirage_tcp_free(stream);
        mirage_client_free(client);
    }
    rt.block_on(srv.shutdown());
}
