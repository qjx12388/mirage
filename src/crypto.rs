use std::sync::{Arc, Mutex};

use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use x25519_dalek::{EphemeralSecret, PublicKey};
use xaes_256_gcm::{Key as XaesKey, Nonce as XaesNonce, Xaes256Gcm};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::CipherPreference;
use crate::{MirageError, Result};

pub const AEAD_TAG_LEN: usize = 16;
pub const NONCE12_LEN: usize = 12;
pub const NONCE24_LEN: usize = 24;
pub const SALT16_LEN: usize = 16;

pub const CIPHER_BIT_AES_256_GCM: u8 = 1 << 0; // 0x01
pub const CIPHER_BIT_CHACHA20_POLY1305: u8 = 1 << 1; // 0x02

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherSuite {
    Aes256Gcm = 0x01,
    ChaCha20Poly1305 = 0x02,
}

impl CipherSuite {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(CipherSuite::Aes256Gcm),
            0x02 => Ok(CipherSuite::ChaCha20Poly1305),
            other => Err(MirageError::Protocol(format!(
                "unknown cipher suite: {other:#x}"
            ))),
        }
    }

    pub fn bit(self) -> u8 {
        match self {
            CipherSuite::Aes256Gcm => CIPHER_BIT_AES_256_GCM,
            CipherSuite::ChaCha20Poly1305 => CIPHER_BIT_CHACHA20_POLY1305,
        }
    }
}

pub fn has_hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        return std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq");
    }
    #[cfg(target_arch = "aarch64")]
    {
        return std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull");
    }
    #[allow(unreachable_code)]
    false
}

pub fn client_cipher_offer(pref: CipherPreference) -> (u8, CipherSuite) {
    match pref {
        CipherPreference::Auto => {
            let prefer = if has_hardware_aes() {
                CipherSuite::Aes256Gcm
            } else {
                CipherSuite::ChaCha20Poly1305
            };
            (
                CIPHER_BIT_AES_256_GCM | CIPHER_BIT_CHACHA20_POLY1305,
                prefer,
            )
        }
        CipherPreference::Aes256Gcm => (CIPHER_BIT_AES_256_GCM, CipherSuite::Aes256Gcm),
        CipherPreference::ChaCha20Poly1305 => {
            (CIPHER_BIT_CHACHA20_POLY1305, CipherSuite::ChaCha20Poly1305)
        }
    }
}

pub fn select_server_cipher(
    pref: CipherPreference,
    offer_mask: u8,
    client_prefer: CipherSuite,
) -> Result<CipherSuite> {
    if (offer_mask & client_prefer.bit()) == 0 {
        return Err(MirageError::AuthFailed);
    }
    match pref {
        CipherPreference::Aes256Gcm => {
            if (offer_mask & CIPHER_BIT_AES_256_GCM) != 0 {
                Ok(CipherSuite::Aes256Gcm)
            } else {
                Err(MirageError::AuthFailed)
            }
        }
        CipherPreference::ChaCha20Poly1305 => {
            if (offer_mask & CIPHER_BIT_CHACHA20_POLY1305) != 0 {
                Ok(CipherSuite::ChaCha20Poly1305)
            } else {
                Err(MirageError::AuthFailed)
            }
        }
        CipherPreference::Auto => {
            let known = offer_mask & (CIPHER_BIT_AES_256_GCM | CIPHER_BIT_CHACHA20_POLY1305);
            match known {
                CIPHER_BIT_AES_256_GCM => Ok(CipherSuite::Aes256Gcm),
                CIPHER_BIT_CHACHA20_POLY1305 => Ok(CipherSuite::ChaCha20Poly1305),
                x if x == (CIPHER_BIT_AES_256_GCM | CIPHER_BIT_CHACHA20_POLY1305) => {
                    if client_prefer == CipherSuite::Aes256Gcm && has_hardware_aes() {
                        Ok(CipherSuite::Aes256Gcm)
                    } else {
                        Ok(CipherSuite::ChaCha20Poly1305)
                    }
                }
                _ => Err(MirageError::AuthFailed),
            }
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub struct SessionKeys {
    pub cipher: CipherSuite,
    pub c2s_data: SecretKey,
    pub s2c_data: SecretKey,
    pub c2s_len: SecretKey,
    pub s2c_len: SecretKey,
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| MirageError::Crypto(format!("CSPRNG failed: {e}")))
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Uniform CSPRNG integer in inclusive range `[min, max]` using rejection sampling.
pub fn random_range_u64(min: u64, max: u64) -> Result<u64> {
    if min >= max {
        return Ok(min);
    }
    let span = max - min;
    if span == u64::MAX {
        return Ok(u64::from_le_bytes(random_bytes::<8>()?));
    }
    let bound = span + 1;
    let limit = u64::MAX - (u64::MAX % bound);
    loop {
        let v = u64::from_le_bytes(random_bytes::<8>()?);
        if v < limit {
            return Ok(min + (v % bound));
        }
    }
}

pub fn random_range_usize(min: usize, max: usize) -> Result<usize> {
    if min >= max {
        return Ok(min);
    }
    Ok(random_range_u64(min as u64, max as u64)? as usize)
}

pub fn random_bool(prob: f64) -> Result<bool> {
    if prob <= 0.0 {
        return Ok(false);
    }
    if prob >= 1.0 {
        return Ok(true);
    }
    let sample = u64::from_le_bytes(random_bytes::<8>()?) as f64 / (u64::MAX as f64 + 1.0);
    Ok(sample < prob)
}

pub fn derive_tcp_client_hdr_key(psk: &SecretKey, client_salt: &[u8; SALT16_LEN]) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 48]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..].copy_from_slice(client_salt);
    SecretKey(blake3::derive_key("mirage-v2-tcp-client-hdr", &*ikm))
}

pub fn derive_tcp_client_body_key(psk: &SecretKey, client_salt: &[u8; SALT16_LEN]) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 48]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..].copy_from_slice(client_salt);
    SecretKey(blake3::derive_key("mirage-v2-tcp-client-body", &*ikm))
}

pub fn derive_tcp_server_key(
    psk: &SecretKey,
    client_salt: &[u8; SALT16_LEN],
    server_salt: &[u8; SALT16_LEN],
) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..48].copy_from_slice(client_salt);
    ikm[48..64].copy_from_slice(server_salt);
    SecretKey(blake3::derive_key("mirage-v2-tcp-server-hdr", &*ikm))
}

#[allow(clippy::too_many_arguments)]
pub fn derive_session_keys(
    psk: &SecretKey,
    shared_secret: &[u8; 32],
    client_salt: &[u8; SALT16_LEN],
    server_salt: &[u8; SALT16_LEN],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
    protocol_version: u8,
    chosen_cipher: CipherSuite,
) -> SessionKeys {
    let mut hasher = blake3::Hasher::new();
    hasher.update(client_salt);
    hasher.update(server_salt);
    hasher.update(client_eph_pub);
    hasher.update(server_eph_pub);
    hasher.update(&[protocol_version, chosen_cipher as u8]);
    let transcript = hasher.finalize();

    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..64].copy_from_slice(shared_secret);
    ikm[64..96].copy_from_slice(transcript.as_bytes());

    let master = Zeroizing::new(blake3::derive_key("mirage-v2-session-master", &*ikm));

    SessionKeys {
        cipher: chosen_cipher,
        c2s_data: SecretKey(blake3::derive_key("mirage-v2-c2s-data", &*master)),
        s2c_data: SecretKey(blake3::derive_key("mirage-v2-s2c-data", &*master)),
        c2s_len: SecretKey(blake3::derive_key("mirage-v2-c2s-len", &*master)),
        s2c_len: SecretKey(blake3::derive_key("mirage-v2-s2c-len", &*master)),
    }
}

pub fn rekey_direction(data_key: &mut SecretKey, len_key: &mut SecretKey) {
    let new_data = blake3::derive_key("mirage-v2-rekey-data", data_key.as_bytes());
    let new_len = blake3::derive_key("mirage-v2-rekey-len", len_key.as_bytes());
    data_key.0 = new_data;
    len_key.0 = new_len;
}

pub fn derive_udp_epoch_key(psk: &SecretKey, epoch: u64) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 40]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..40].copy_from_slice(&epoch.to_be_bytes());
    SecretKey(blake3::derive_key("mirage-v2-udp-epoch", &*ikm))
}

pub fn seq_to_nonce(seq: u64) -> [u8; NONCE12_LEN] {
    let mut nonce = [0u8; NONCE12_LEN];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub enum DataCipher {
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl DataCipher {
    pub fn new(suite: CipherSuite, key: &SecretKey) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => {
                DataCipher::Aes256Gcm(Box::new(Aes256Gcm::new(&AesKey::<Aes256Gcm>::from(*key.as_bytes()))))
            }
            CipherSuite::ChaCha20Poly1305 => DataCipher::ChaCha20Poly1305(Box::new(
                ChaCha20Poly1305::new(&Key::from(*key.as_bytes())),
            )),
        }
    }

    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; NONCE12_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let tag: [u8; AEAD_TAG_LEN] = match self {
            DataCipher::Aes256Gcm(c) => c
                .encrypt_inout_detached(&AesNonce::from(*nonce), aad, buf.into())
                .map_err(|_| MirageError::Crypto("AEAD encryption failed".into()))?
                .into(),
            DataCipher::ChaCha20Poly1305(c) => c
                .encrypt_inout_detached(&Nonce::from(*nonce), aad, buf.into())
                .map_err(|_| MirageError::Crypto("AEAD encryption failed".into()))?
                .into(),
        };
        Ok(tag)
    }

    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; NONCE12_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        match self {
            DataCipher::Aes256Gcm(c) => c
                .decrypt_inout_detached(&AesNonce::from(*nonce), aad, buf.into(), &AesTag::from(*tag))
                .map_err(|_| MirageError::AuthFailed),
            DataCipher::ChaCha20Poly1305(c) => c
                .decrypt_inout_detached(&Nonce::from(*nonce), aad, buf.into(), &Tag::from(*tag))
                .map_err(|_| MirageError::AuthFailed),
        }
    }
}

/// Two-slot cache of hourly `XAES-256-GCM` UDP epoch ciphers so BLAKE3
/// key derivation and AES key schedule setup run once per hour rather than per datagram.
pub struct UdpEpochCipherCache {
    psk: SecretKey,
    slots: Mutex<[(u64, Option<Arc<Xaes256Gcm>>); 2]>,
}

impl UdpEpochCipherCache {
    pub fn new(psk: SecretKey) -> Self {
        Self {
            psk,
            slots: Mutex::new([(0, None), (0, None)]),
        }
    }

    fn get_or_init(&self, epoch: u64) -> Arc<Xaes256Gcm> {
        let mut guard = match self.slots.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (cached_epoch, cipher_opt) in guard.iter() {
            if *cached_epoch == epoch
                && let Some(cipher) = cipher_opt
            {
                return Arc::clone(cipher);
            }
        }
        let key = derive_udp_epoch_key(&self.psk, epoch);
        let cipher = Arc::new(Xaes256Gcm::new(&XaesKey::<Xaes256Gcm>::from(*key.as_bytes())));
        // Evict slot 0 by shifting slot 1 -> slot 0 and storing the newest epoch in slot 1.
        let prev = guard[1].clone();
        guard[0] = prev;
        guard[1] = (epoch, Some(Arc::clone(&cipher)));
        cipher
    }

    pub fn encrypt_detached(
        &self,
        epoch: u64,
        nonce: &[u8; NONCE24_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let cipher = self.get_or_init(epoch);
        let tag = cipher
            .encrypt_inout_detached(&XaesNonce::from(*nonce), aad, buf.into())
            .map_err(|_| MirageError::Crypto("XAEAD encryption failed".into()))?;
        Ok(tag.into())
    }

    pub fn decrypt_detached(
        &self,
        epoch: u64,
        nonce: &[u8; NONCE24_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        let cipher = self.get_or_init(epoch);
        cipher
            .decrypt_inout_detached(&XaesNonce::from(*nonce), aad, buf.into(), &AesTag::from(*tag))
            .map_err(|_| MirageError::AuthFailed)
    }
}

pub fn aead_encrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE12_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let nonce = Nonce::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| MirageError::Crypto("AEAD encryption failed".into()))
}

pub fn aead_decrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE12_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let nonce = Nonce::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| MirageError::AuthFailed)
}

pub fn xaead_encrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE24_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Xaes256Gcm::new(&XaesKey::<Xaes256Gcm>::from(*key.as_bytes()));
    let nonce = XaesNonce::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| MirageError::Crypto("XAEAD encryption failed".into()))
}

pub fn xaead_decrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE24_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Xaes256Gcm::new(&XaesKey::<Xaes256Gcm>::from(*key.as_bytes()));
    let nonce = XaesNonce::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| MirageError::AuthFailed)
}

pub fn x25519_keypair() -> (EphemeralSecret, [u8; 32]) {
    let secret = EphemeralSecret::random();
    let public = PublicKey::from(&secret).to_bytes();
    (secret, public)
}

pub fn x25519_dh(secret: EphemeralSecret, peer_pub: [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let peer = PublicKey::from(peer_pub);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(MirageError::AuthFailed);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_and_xaead_round_trip_and_tamper_rejection() {
        let key = SecretKey::from_bytes(random_bytes().unwrap());
        let nonce12 = seq_to_nonce(42);
        let ct = aead_encrypt(&key, &nonce12, b"aad", b"secret payload").unwrap();
        assert_eq!(ct.len(), b"secret payload".len() + AEAD_TAG_LEN);
        assert_eq!(
            aead_decrypt(&key, &nonce12, b"aad", &ct).unwrap(),
            b"secret payload"
        );
        assert!(aead_decrypt(&key, &nonce12, b"wrong-aad", &ct).is_err());
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        assert!(aead_decrypt(&key, &nonce12, b"aad", &tampered).is_err());

        let nonce24: [u8; 24] = random_bytes().unwrap();
        let xct = xaead_encrypt(&key, &nonce24, b"x", b"udp msg").unwrap();
        assert_eq!(xaead_decrypt(&key, &nonce24, b"x", &xct).unwrap(), b"udp msg");
        assert!(xaead_decrypt(&key, &nonce24, b"y", &xct).is_err());
    }

    #[test]
    fn x25519_contributory_check_rejects_low_order_point() {
        let (c_sec, c_pub) = x25519_keypair();
        let (s_sec, s_pub) = x25519_keypair();
        let c_shared = x25519_dh(c_sec, s_pub).unwrap();
        let s_shared = x25519_dh(s_sec, c_pub).unwrap();
        assert_eq!(*c_shared, *s_shared);

        let (sec, _) = x25519_keypair();
        assert!(x25519_dh(sec, [0u8; 32]).is_err());
    }

    #[test]
    fn rekey_and_domain_separation() {
        let psk = SecretKey::from_bytes(random_bytes().unwrap());
        let s1 = random_bytes().unwrap();
        let s2 = random_bytes().unwrap();
        let k_hdr = derive_tcp_client_hdr_key(&psk, &s1);
        let k_body = derive_tcp_client_body_key(&psk, &s1);
        assert_ne!(k_hdr.as_bytes(), k_body.as_bytes());

        let mut d1 = k_hdr.clone();
        let mut l1 = k_body.clone();
        let mut d2 = k_hdr.clone();
        let mut l2 = k_body.clone();
        rekey_direction(&mut d1, &mut l1);
        rekey_direction(&mut d2, &mut l2);
        assert_eq!(d1.as_bytes(), d2.as_bytes());
        assert_eq!(l1.as_bytes(), l2.as_bytes());
        assert_ne!(d1.as_bytes(), k_hdr.as_bytes());

        let keys = derive_session_keys(
            &psk,
            &[7u8; 32],
            &s1,
            &s2,
            &[1u8; 32],
            &[2u8; 32],
            0x02,
            CipherSuite::Aes256Gcm,
        );
        let keys_chacha = derive_session_keys(
            &psk,
            &[7u8; 32],
            &s1,
            &s2,
            &[1u8; 32],
            &[2u8; 32],
            0x02,
            CipherSuite::ChaCha20Poly1305,
        );
        assert_ne!(keys.c2s_data.as_bytes(), keys.s2c_data.as_bytes());
        assert_ne!(keys.c2s_data.as_bytes(), keys.c2s_len.as_bytes());
        assert_ne!(keys.c2s_data.as_bytes(), keys_chacha.c2s_data.as_bytes());
    }

    #[test]
    fn xaes_256_gcm_c2sp_test_vectors() {
        fn decode_hex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }

        let k1 = SecretKey::from_bytes([0x01; 32]);
        let nonce: [u8; 24] = *b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let pt = b"XAES-256-GCM";
        let expected1 =
            decode_hex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271");
        let ct1 = xaead_encrypt(&k1, &nonce, b"", pt).unwrap();
        assert_eq!(ct1, expected1);
        assert_eq!(xaead_decrypt(&k1, &nonce, b"", &ct1).unwrap(), pt);

        let k2 = SecretKey::from_bytes([0x03; 32]);
        let aad2 = b"c2sp.org/XAES-256-GCM";
        let expected2 =
            decode_hex("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d");
        let ct2 = xaead_encrypt(&k2, &nonce, aad2, pt).unwrap();
        assert_eq!(ct2, expected2);
        assert_eq!(xaead_decrypt(&k2, &nonce, aad2, &ct2).unwrap(), pt);
        assert!(xaead_decrypt(&k2, &nonce, b"wrong", &ct2).is_err());
    }

    #[test]
    fn data_cipher_round_trip_and_tamper_both_suites() {
        let key = SecretKey::from_bytes(random_bytes().unwrap());
        let nonce = seq_to_nonce(9);
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let cipher = DataCipher::new(suite, &key);
            let mut buf = b"mirage v2 data frame".to_vec();
            let orig = buf.clone();
            let tag = cipher
                .encrypt_in_place_detached(&nonce, b"\x17\x03\x03\x00\x24", &mut buf)
                .unwrap();
            assert_ne!(buf, orig);
            let mut bad_tag = tag;
            bad_tag[0] ^= 1;
            assert!(
                cipher
                    .decrypt_in_place_detached(
                        &nonce,
                        b"\x17\x03\x03\x00\x24",
                        &mut buf.clone(),
                        &bad_tag
                    )
                    .is_err()
            );
            assert!(
                cipher
                    .decrypt_in_place_detached(
                        &nonce,
                        b"\x17\x03\x03\x00\x25",
                        &mut buf.clone(),
                        &tag
                    )
                    .is_err()
            );
            cipher
                .decrypt_in_place_detached(&nonce, b"\x17\x03\x03\x00\x24", &mut buf, &tag)
                .unwrap();
            assert_eq!(buf, orig);
        }
    }

    #[test]
    fn cipher_negotiation_matrix() {
        let both = CIPHER_BIT_AES_256_GCM | CIPHER_BIT_CHACHA20_POLY1305;
        let expected_auto_aes = if has_hardware_aes() {
            CipherSuite::Aes256Gcm
        } else {
            CipherSuite::ChaCha20Poly1305
        };

        assert_eq!(
            select_server_cipher(CipherPreference::Auto, both, CipherSuite::Aes256Gcm).unwrap(),
            expected_auto_aes
        );
        assert_eq!(
            select_server_cipher(CipherPreference::Auto, both, CipherSuite::ChaCha20Poly1305)
                .unwrap(),
            CipherSuite::ChaCha20Poly1305
        );
        assert_eq!(
            select_server_cipher(
                CipherPreference::Auto,
                CIPHER_BIT_AES_256_GCM,
                CipherSuite::Aes256Gcm
            )
            .unwrap(),
            CipherSuite::Aes256Gcm
        );
        assert_eq!(
            select_server_cipher(
                CipherPreference::Auto,
                CIPHER_BIT_CHACHA20_POLY1305,
                CipherSuite::ChaCha20Poly1305
            )
            .unwrap(),
            CipherSuite::ChaCha20Poly1305
        );
        assert_eq!(
            select_server_cipher(CipherPreference::Aes256Gcm, both, CipherSuite::ChaCha20Poly1305)
                .unwrap(),
            CipherSuite::Aes256Gcm
        );
        assert_eq!(
            select_server_cipher(
                CipherPreference::ChaCha20Poly1305,
                both,
                CipherSuite::Aes256Gcm
            )
            .unwrap(),
            CipherSuite::ChaCha20Poly1305
        );

        // Incompatible pinned preferences & inconsistent offer/prefer must fail.
        assert!(
            select_server_cipher(
                CipherPreference::Aes256Gcm,
                CIPHER_BIT_CHACHA20_POLY1305,
                CipherSuite::ChaCha20Poly1305
            )
            .is_err()
        );
        assert!(
            select_server_cipher(
                CipherPreference::ChaCha20Poly1305,
                CIPHER_BIT_AES_256_GCM,
                CipherSuite::Aes256Gcm
            )
            .is_err()
        );
        assert!(
            select_server_cipher(
                CipherPreference::Auto,
                CIPHER_BIT_CHACHA20_POLY1305,
                CipherSuite::Aes256Gcm
            )
            .is_err()
        );
        assert!(select_server_cipher(CipherPreference::Auto, 0, CipherSuite::Aes256Gcm).is_err());
    }

    #[test]
    fn random_range_bounds() {
        for _ in 0..200 {
            let v = random_range_u64(10, 20).unwrap();
            assert!((10..=20).contains(&v));
        }
        assert_eq!(random_range_u64(7, 7).unwrap(), 7);
    }
}
