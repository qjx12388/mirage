use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{MirageError, Result};

pub const AEAD_TAG_LEN: usize = 16;
pub const NONCE12_LEN: usize = 12;
pub const NONCE24_LEN: usize = 24;
pub const SALT16_LEN: usize = 16;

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
    SecretKey(blake3::derive_key("mirage-v1-tcp-client-hdr", &*ikm))
}

pub fn derive_tcp_client_body_key(psk: &SecretKey, client_salt: &[u8; SALT16_LEN]) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 48]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..].copy_from_slice(client_salt);
    SecretKey(blake3::derive_key("mirage-v1-tcp-client-body", &*ikm))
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
    SecretKey(blake3::derive_key("mirage-v1-tcp-server-hdr", &*ikm))
}

pub fn derive_session_keys(
    psk: &SecretKey,
    shared_secret: &[u8; 32],
    client_salt: &[u8; SALT16_LEN],
    server_salt: &[u8; SALT16_LEN],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
) -> SessionKeys {
    let mut hasher = blake3::Hasher::new();
    hasher.update(client_salt);
    hasher.update(server_salt);
    hasher.update(client_eph_pub);
    hasher.update(server_eph_pub);
    let transcript = hasher.finalize();

    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..64].copy_from_slice(shared_secret);
    ikm[64..96].copy_from_slice(transcript.as_bytes());

    let master = Zeroizing::new(blake3::derive_key("mirage-v1-session-master", &*ikm));

    SessionKeys {
        c2s_data: SecretKey(blake3::derive_key("mirage-v1-c2s-data", &*master)),
        s2c_data: SecretKey(blake3::derive_key("mirage-v1-s2c-data", &*master)),
        c2s_len: SecretKey(blake3::derive_key("mirage-v1-c2s-len", &*master)),
        s2c_len: SecretKey(blake3::derive_key("mirage-v1-s2c-len", &*master)),
    }
}

pub fn rekey_direction(data_key: &mut SecretKey, len_key: &mut SecretKey) {
    let new_data = blake3::derive_key("mirage-v1-rekey-data", data_key.as_bytes());
    let new_len = blake3::derive_key("mirage-v1-rekey-len", len_key.as_bytes());
    data_key.0 = new_data;
    len_key.0 = new_len;
}

pub fn derive_udp_epoch_key(psk: &SecretKey, epoch: u64) -> SecretKey {
    let mut ikm = Zeroizing::new([0u8; 40]);
    ikm[..32].copy_from_slice(psk.as_bytes());
    ikm[32..40].copy_from_slice(&epoch.to_be_bytes());
    SecretKey(blake3::derive_key("mirage-v1-udp-epoch", &*ikm))
}

pub fn seq_to_nonce(seq: u64) -> [u8; NONCE12_LEN] {
    let mut nonce = [0u8; NONCE12_LEN];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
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
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let nonce = XNonce::from(*nonce);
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
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.as_bytes()));
    let nonce = XNonce::from(*nonce);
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

        let keys = derive_session_keys(&psk, &[7u8; 32], &s1, &s2, &[1u8; 32], &[2u8; 32]);
        assert_ne!(keys.c2s_data.as_bytes(), keys.s2c_data.as_bytes());
        assert_ne!(keys.c2s_data.as_bytes(), keys.c2s_len.as_bytes());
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
