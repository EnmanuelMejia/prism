//! `il-crypto` — shared crypto and key-hierarchy core for the Interstitium suite.
//!
//! Implemented (Wave 1 of the clone build, 2026-11-15): the primitive subset the
//! zero-knowledge components are built on —
//!
//! - **KDF:** Argon2id password key derivation with explicit, serializable cost
//!   parameters (spec §2.0 account key hierarchy).
//! - **Key hierarchy:** HKDF-SHA256 expansion for domain-separated subkeys
//!   (one master key stretches into purpose-bound keys by `info` label).
//! - **AEAD:** AES-256-GCM authenticated encryption; wire format is
//!   `nonce (12) || ciphertext || tag (16)`.
//! - **Randomness:** OS CSPRNG key/byte generation; key material is held in
//!   `zeroize`-on-drop containers.
//!
//! Crypto-agility + post-quantum migration inventory (W-16 / W-32..W-36) lands
//! in later waves; the algorithm identifiers below are versioned so stored
//! blobs name the suite they were sealed with.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length of every symmetric key in the suite, in bytes.
pub const KEY_LEN: usize = 32;
/// AES-GCM nonce length, in bytes.
pub const NONCE_LEN: usize = 12;
/// Recommended KDF salt length, in bytes.
pub const SALT_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("authenticated encryption or decryption failed")]
    Aead,
    #[error("key expansion failed")]
    Hkdf,
    #[error("malformed sealed blob")]
    Malformed,
}

/// Argon2id cost parameters. Stored alongside every derived key so costs can
/// ratchet up over time without invalidating existing vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost, KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// Suite default for account master keys (Argon2id, 64 MiB, t=3, p=4).
    pub fn suite_default() -> Self {
        Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 4 }
    }

    /// Reduced parameters for tests and constrained devices. Never a default.
    pub fn reduced() -> Self {
        Self { m_cost_kib: 8 * 1024, t_cost: 2, p_cost: 1 }
    }
}

/// Derive a 32-byte key from a password with Argon2id.
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut *out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Expand key material into a domain-separated 32-byte subkey via HKDF-SHA256.
/// The `info` label is the domain separator: distinct labels give independent
/// keys from one master (e.g. `"interstitium-pass/auth/v1"`).
pub fn hkdf_expand(ikm: &[u8], info: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = [0u8; KEY_LEN];
    hk.expand(info, &mut out).map_err(|_| CryptoError::Hkdf)?;
    Ok(out)
}

/// Fill a byte array from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Generate a fresh random 32-byte key.
pub fn generate_key() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

/// Seal `plaintext` under `key` with AES-256-GCM and a fresh random nonce.
/// Output: `nonce || ciphertext || tag`. `aad` is authenticated, not encrypted
/// — callers bind blobs to their context (account id, item id, format version).
pub fn aead_encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    aead_encrypt_with_nonce(key, &nonce_bytes, plaintext, aad)
        .expect("AES-256-GCM encryption with a valid key and nonce cannot fail")
}

fn aead_encrypt_with_nonce(
    key: &[u8; KEY_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Aead)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a blob produced by [`aead_encrypt`]. Fails on any tampering, wrong key,
/// or wrong `aad`.
pub fn aead_decrypt(
    key: &[u8; KEY_LEN],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(CryptoError::Malformed);
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::Aead)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        // RFC 5869 Test Case 1 (SHA-256): IKM 0x0b*22, salt 0x00..0x0c,
        // info 0xf0..0xf9, L=42 -> known OKM.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn aes_gcm_zero_vector() {
        // NIST-class vector: zero key, zero nonce, 16 zero plaintext bytes, no AAD.
        let key = [0u8; KEY_LEN];
        let nonce = [0u8; NONCE_LEN];
        let blob = aead_encrypt_with_nonce(&key, &nonce, &[0u8; 16], &[]).unwrap();
        assert_eq!(hex(&blob[..NONCE_LEN]), "000000000000000000000000");
        assert_eq!(
            hex(&blob[NONCE_LEN..]),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        let pt = aead_decrypt(&key, &blob, &[]).unwrap();
        assert_eq!(&*pt, &[0u8; 16]);
    }

    #[test]
    fn aead_round_trip_and_tamper() {
        let key = generate_key();
        let blob = aead_encrypt(&key, b"interstitium", b"ctx");
        let pt = aead_decrypt(&key, &blob, b"ctx").unwrap();
        assert_eq!(&*pt, b"interstitium");
        // Wrong AAD must fail.
        assert!(aead_decrypt(&key, &blob, b"other").is_err());
        // Bit-flip must fail.
        let mut bad = blob.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(aead_decrypt(&key, &bad, b"ctx").is_err());
        // Wrong key must fail.
        let other = generate_key();
        assert!(aead_decrypt(&other, &blob, b"ctx").is_err());
    }

    #[test]
    fn kdf_deterministic_and_salted() {
        let params = KdfParams::reduced();
        let a = derive_key(b"correct horse", &[7u8; SALT_LEN], &params).unwrap();
        let b = derive_key(b"correct horse", &[7u8; SALT_LEN], &params).unwrap();
        assert_eq!(&*a, &*b);
        let c = derive_key(b"correct horse", &[8u8; SALT_LEN], &params).unwrap();
        assert_ne!(&*a, &*c);
        let d = derive_key(b"wrong horse", &[7u8; SALT_LEN], &params).unwrap();
        assert_ne!(&*a, &*d);
    }

    #[test]
    fn hkdf_domain_separation() {
        let master = derive_key(b"pw", &[1u8; SALT_LEN], &KdfParams::reduced()).unwrap();
        let auth = hkdf_expand(&*master, b"interstitium-pass/auth/v1").unwrap();
        let stretch = hkdf_expand(&*master, b"interstitium-pass/stretch/v1").unwrap();
        assert_ne!(auth, stretch);
        assert_eq!(auth, hkdf_expand(&*master, b"interstitium-pass/auth/v1").unwrap());
    }
}
