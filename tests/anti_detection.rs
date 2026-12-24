use std::collections::HashSet;

use mirage::config::{CamouflageMode, CipherPreference, ShapingConfig};
use mirage::crypto::{CipherSuite, SecretKey, random_bytes};
use mirage::obfs::{PRINTABLE_PREFIX_LEN, TLS_CCS_RECORD, unwrap_client_init};
use mirage::protocol::{
    FLAG_TCP_STREAM, MirageWriter, TargetAddr, build_client_init, build_server_init,
    parse_client_init,
};
use mirage::replay::{ReplayCache, unix_now};

fn shannon_entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn chi_square_uniform(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let expected = data.len() as f64 / 256.0;
    counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            (diff * diff) / expected
        })
        .sum()
}

#[tokio::test]
async fn none_mode_high_entropy_and_uniformity() {
    let key1 = SecretKey::from_bytes(random_bytes().unwrap());
    let key2 = SecretKey::from_bytes(random_bytes().unwrap());
    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };

    let mut wire = Vec::new();
    let mut writer = MirageWriter::new(
        &mut wire,
        CipherSuite::Aes256Gcm,
        key1,
        key2,
        CamouflageMode::None,
        &shaping,
    )
    .unwrap();

    // Repetitive plaintext must produce uniform random wire ciphertext.
    let pattern = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let mut payload = Vec::with_capacity(262_144);
    while payload.len() < 262_144 {
        payload.extend_from_slice(pattern);
    }
    writer.write_data_shaped(&payload[..262_144]).await.unwrap();

    let entropy = shannon_entropy(&wire);
    let chi2 = chi_square_uniform(&wire);
    assert!(
        entropy >= 7.95,
        "expected Shannon entropy >= 7.95, got {entropy:.4}"
    );
    // For df=255, p=0.0001 critical value is ~331.
    assert!(
        chi2 < 350.0,
        "expected uniform chi-square < 350.0, got {chi2:.2}"
    );
}

#[tokio::test]
async fn identical_payloads_have_irregular_lengths_and_zero_shared_prefixes() {
    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        ..Default::default()
    };
    let payload = vec![0x42u8; 512];
    let mut prefixes = HashSet::new();
    let mut full_ciphertexts = HashSet::new();
    let mut lengths = Vec::new();

    for _ in 0..20 {
        let k1 = SecretKey::from_bytes(random_bytes().unwrap());
        let k2 = SecretKey::from_bytes(random_bytes().unwrap());
        let mut wire = Vec::new();
        let mut writer = MirageWriter::new(
            &mut wire,
            CipherSuite::Aes256Gcm,
            k1,
            k2,
            CamouflageMode::None,
            &shaping,
        )
        .unwrap();
        writer.write_data_shaped(&payload).await.unwrap();

        assert!(prefixes.insert(wire[..16].to_vec()), "repeated 16B prefix");
        assert!(full_ciphertexts.insert(wire.clone()), "repeated ciphertext");
        lengths.push(wire.len() as f64);
    }

    let mean = lengths.iter().sum::<f64>() / lengths.len() as f64;
    let var = lengths.iter().map(|l| (l - mean).powi(2)).sum::<f64>() / lengths.len() as f64;
    let std_dev = var.sqrt();
    assert!(
        std_dev > 10.0,
        "expected irregular length variance (std_dev > 10), got {std_dev:.2}"
    );
}

#[test]
fn printable_mode_passes_ex2_and_ex4_with_unique_prefixes() {
    let psk = SecretKey::from_bytes(random_bytes().unwrap());
    let target = TargetAddr::Domain("example.com".into(), 443);
    let mut prefixes = HashSet::new();

    for _ in 0..50 {
        let (wire, _) = build_client_init(
            &psk,
            FLAG_TCP_STREAM,
            &target,
            CamouflageMode::Printable,
            "www.example.com",
            CipherPreference::Auto,
        )
        .unwrap();
        let prefix = &wire[..PRINTABLE_PREFIX_LEN];
        assert!(
            prefix.iter().all(|b| (0x21..=0x7e).contains(b)),
            "non-printable byte in prefix"
        );
        assert!(
            prefixes.insert(prefix.to_vec()),
            "duplicate printable prefix detected"
        );
    }
}

#[tokio::test]
async fn tls_mode_produces_valid_tls13_structures_and_binds_sni_aad() {
    let psk = SecretKey::from_bytes(random_bytes().unwrap());
    let target = TargetAddr::Domain("example.com".into(), 443);
    let sni = "cdn.example.org";
    let (wire, _c_state) = build_client_init(
        &psk,
        FLAG_TCP_STREAM,
        &target,
        CamouflageMode::Tls,
        sni,
        CipherPreference::Auto,
    )
    .unwrap();

    // Parse TLS record header.
    assert_eq!(&wire[..3], &[0x16, 0x03, 0x01]);
    let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
    assert_eq!(wire.len(), 5 + rec_len);

    // Handshake ClientHello header.
    let hs = &wire[5..];
    assert_eq!(hs[0], 0x01);
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    assert_eq!(hs.len(), 4 + hs_len);

    // Legacy version, random, session_id.
    let body = &hs[4..];
    assert_eq!(&body[..2], &[0x03, 0x03]);
    assert_eq!(body[34], 32); // session_id length

    // Skip cipher suites & compression methods to inspect extensions.
    let cs_len = u16::from_be_bytes([body[67], body[68]]) as usize;
    let comp_off = 69 + cs_len;
    let comp_len = body[comp_off] as usize;
    let exts_off = comp_off + 1 + comp_len;
    let exts_len = u16::from_be_bytes([body[exts_off], body[exts_off + 1]]) as usize;
    let exts = &body[exts_off + 2..exts_off + 2 + exts_len];

    let mut pos = 0;
    let mut found_sni = None;
    let mut found_x25519_ks = false;
    let mut found_ticket = false;
    while pos < exts.len() {
        let etype = u16::from_be_bytes([exts[pos], exts[pos + 1]]);
        let elen = u16::from_be_bytes([exts[pos + 2], exts[pos + 3]]) as usize;
        let edata = &exts[pos + 4..pos + 4 + elen];
        pos += 4 + elen;
        match etype {
            0x0000 => {
                let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                found_sni = Some(std::str::from_utf8(&edata[5..5 + name_len]).unwrap().to_string());
            }
            0x0033 => {
                let group = u16::from_be_bytes([edata[2], edata[3]]);
                let klen = u16::from_be_bytes([edata[4], edata[5]]) as usize;
                found_x25519_ks = group == 0x001d && klen == 32;
            }
            0x0023 => found_ticket = !edata.is_empty(),
            _ => {}
        }
    }
    assert_eq!(found_sni.as_deref(), Some(sni));
    assert!(found_x25519_ks, "missing x25519 key_share");
    assert!(found_ticket, "missing session_ticket");

    // Tampering with SNI must fail AEAD authentication.
    let mut tampered = wire.clone();
    let idx = tampered
        .windows(sni.len())
        .position(|w| w == sni.as_bytes())
        .unwrap();
    tampered[idx] = b'z';
    let replay = ReplayCache::with_window_secs(60);
    let (t_inner, t_aad) = unwrap_client_init(CamouflageMode::Tls, &tampered).unwrap();
    assert!(parse_client_init(&t_inner, &t_aad, &psk, unix_now(), 60, &replay).is_err());

    // Valid ClientInit -> ServerInit must emit ServerHello + CCS + ApplicationData.
    let (inner, aad) = unwrap_client_init(CamouflageMode::Tls, &wire).unwrap();
    let parsed = parse_client_init(&inner, &aad, &psk, unix_now(), 60, &replay).unwrap();
    let (srv_wire, keys) =
        build_server_init(&parsed, &psk, CamouflageMode::Tls, CipherPreference::Auto).unwrap();
    assert_eq!(&srv_wire[..3], &[0x16, 0x03, 0x03]);
    let sh_len = u16::from_be_bytes([srv_wire[3], srv_wire[4]]) as usize;
    assert_eq!(&srv_wire[5 + sh_len..5 + sh_len + 6], &TLS_CCS_RECORD);
    let app_off = 5 + sh_len + 6;
    assert_eq!(&srv_wire[app_off..app_off + 3], &[0x17, 0x03, 0x03]);

    // Subsequent Mirage frames must use TLS ApplicationData framing.
    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };
    let mut frame_wire = Vec::new();
    let mut writer = MirageWriter::new(
        &mut frame_wire,
        keys.cipher,
        keys.c2s_data,
        keys.c2s_len,
        CamouflageMode::Tls,
        &shaping,
    )
    .unwrap();
    writer.write_data_shaped(b"test frame").await.unwrap();
    assert_eq!(&frame_wire[..3], &[0x17, 0x03, 0x03]);
    let flen = u16::from_be_bytes([frame_wire[3], frame_wire[4]]) as usize;
    assert_eq!(frame_wire.len(), 5 + flen);
}

#[tokio::test]
async fn flight0_inner_tls_client_hello_splits_across_multiple_frames() {
    let shaping = ShapingConfig {
        jitter_max_ms: 0,
        chaff_prob: 0.0,
        ..Default::default()
    };
    let inner_client_hello = vec![0x16u8; 517];

    for with_connect in [false, true] {
        let mut frame_lengths = HashSet::new();
        for _ in 0..16 {
            let dk = SecretKey::from_bytes(random_bytes().unwrap());
            let lk = SecretKey::from_bytes(random_bytes().unwrap());
            let mut wire = Vec::new();
            let mut writer = MirageWriter::new(
                &mut wire,
                CipherSuite::Aes256Gcm,
                dk,
                lk,
                CamouflageMode::Tls,
                &shaping,
            )
            .unwrap();
            if with_connect {
                writer
                    .write_connect(&TargetAddr::Domain("example.com".into(), 443))
                    .await
                    .unwrap();
            }
            writer.write_data_shaped(&inner_client_hello).await.unwrap();
            drop(writer);

            // Skip the single Connect TLS record when present, then count Data records.
            let mut pos = 0usize;
            if with_connect {
                assert_eq!(&wire[..3], &[0x17, 0x03, 0x03]);
                let conn_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
                pos = 5 + conn_len;
            }
            let mut rec_count = 0usize;
            let mut first_len = 0usize;
            while pos < wire.len() {
                assert_eq!(&wire[pos..pos + 3], &[0x17, 0x03, 0x03]);
                let rec_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                if rec_count == 0 {
                    first_len = rec_len;
                }
                rec_count += 1;
                pos += 5 + rec_len;
            }
            assert_eq!(pos, wire.len());
            assert!(
                rec_count >= 2,
                "517B flight-0 write must split into >=2 TLS records (with_connect={with_connect}, got {rec_count})"
            );
            frame_lengths.insert(first_len);
        }
        assert!(frame_lengths.len() > 1, "first split frame length must vary stochastically");
    }
}
