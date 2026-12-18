//! `il-authenticator-core` — Interstitium Authenticator: the standalone
//! authenticator domain of the Interstitium suite (spec §2.10, register
//! entry G-S3, AU-1..AU-4).
//!
//! # Separate security domain (Q-21, binding)
//!
//! The authenticator is a **separate security domain** from the Pass vault
//! (`il-pass-core`). It must be able to hold the vault account's own 2FA, so
//! it must not — and does not — reuse the vault's keys, domain separators,
//! or store. This crate depends on `il-crypto` only for the shared
//! primitives (Argon2id, HKDF, AES-256-GCM); it never depends on
//! `il-pass-core`, and every label below is namespaced
//! `interstitium-authenticator/v1`, disjoint from every
//! `interstitium-pass/*` label.
//!
//! # Key hierarchy (all client-side; the server never sees a usable key)
//!
//! ```text
//! authenticator password
//!   └─ Argon2id(kdf_salt, KdfParams) ─────────────────► master key
//!        └─ HKDF(master, "interstitium-authenticator/stretch/v1")
//!              ─► stretched key
//!                    └─ AES-256-GCM wrap (AAD ".../store-key/v1")
//!                          ─► store key (random, per enrollment)
//!                                └─ AES-256-GCM (AAD ".../store/v1")
//!                                      ─► encrypted item-list blob
//! ```
//!
//! The sync/export format is that opaque blob: the server
//! (`il-authenticator-service`) stores the KDF salt + params, the wrapped
//! store key, and item-list blobs. Nothing it stores can produce a code.
//!
//! # OTP engine
//!
//! RFC 4226 HOTP and RFC 6238 TOTP are implemented in this crate over
//! HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512 ([`hotp`], [`totp_at`]), plus
//! `otpauth://` import ([`import_otpauth`], AU-4).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use il_crypto::{aead_decrypt, aead_encrypt, derive_key, generate_key, hkdf_expand, KdfParams};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub mod importers;

/// Domain namespace for this crate. Every HKDF info label and AEAD AAD
/// below carries it; no `interstitium-pass/*` string appears in this crate's
/// key hierarchy (Q-21).
pub const DOMAIN: &str = "interstitium-authenticator/v1";
/// HKDF info label for the stretched key (authenticator domain).
pub const STRETCH_INFO: &[u8] = b"interstitium-authenticator/stretch/v1";
/// AEAD AAD binding the wrapped store key to the authenticator domain.
pub const STORE_KEY_AAD: &[u8] = b"interstitium-authenticator/store-key/v1";
/// AEAD AAD binding an encrypted item-list blob to the authenticator domain.
pub const STORE_AAD: &[u8] = b"interstitium-authenticator/store/v1";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(transparent)]
    Crypto(#[from] il_crypto::CryptoError),
    #[error("serialization failed: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("base64 decoding failed")]
    Base64,
    #[error("invalid base32 OTP secret")]
    InvalidSecret,
    #[error("invalid digit count {0} (expected 4..=10)")]
    InvalidDigits(u32),
    #[error("invalid period {0} (expected at least 1 second)")]
    InvalidPeriod(u64),
    #[error("malformed otpauth URI: {0}")]
    InvalidUri(String),
    #[error("malformed store blob")]
    MalformedStore,
}

pub type Result<T> = std::result::Result<T, AuthError>;

/// Current unix time in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| AuthError::Base64)
}

// ---------------------------------------------------------------------------
// Base32 (RFC 4648) — OTP secrets travel in this encoding.
// ---------------------------------------------------------------------------

/// Decode a base32 (RFC 4648) OTP secret. Case-insensitive; whitespace,
/// hyphens and `=` padding are ignored, as is customary for otpauth secrets.
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    for ch in input.chars() {
        if ch == '=' || ch == '-' || ch.is_whitespace() {
            continue;
        }
        let val = alphabet
            .iter()
            .position(|&c| c == ch.to_ascii_uppercase() as u8)
            .ok_or(AuthError::InvalidSecret)? as u32;
        bits = (bits << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
        }
    }
    if out.is_empty() {
        return Err(AuthError::InvalidSecret);
    }
    Ok(out)
}

/// Encode bytes as unpadded uppercase base32 (the canonical otpauth form).
pub fn base32_encode(data: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    for &byte in data {
        bits = (bits << 8) | u32::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            out.push(alphabet[((bits >> bit_count) & 0x1f) as usize] as char);
        }
    }
    if bit_count > 0 {
        out.push(alphabet[((bits << (5 - bit_count)) & 0x1f) as usize] as char);
    }
    out
}

/// Normalize a user-supplied secret to canonical base32 (uppercase, no
/// whitespace/padding), validating it decodes to at least one byte.
fn normalize_secret(input: &str) -> Result<String> {
    let bytes = base32_decode(input)?;
    Ok(base32_encode(&bytes))
}

// ---------------------------------------------------------------------------
// OTP engine (AU-1): RFC 4226 HOTP + RFC 6238 TOTP, implemented in this crate
// ---------------------------------------------------------------------------

/// HMAC algorithm for OTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    /// The `algorithm` parameter spelling used in `otpauth://` URIs.
    pub fn otpauth_name(&self) -> &'static str {
        match self {
            OtpAlgorithm::Sha1 => "SHA1",
            OtpAlgorithm::Sha256 => "SHA256",
            OtpAlgorithm::Sha512 => "SHA512",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(OtpAlgorithm::Sha1),
            "SHA256" => Ok(OtpAlgorithm::Sha256),
            "SHA512" => Ok(OtpAlgorithm::Sha512),
            _ => Err(AuthError::InvalidUri(format!(
                "unsupported algorithm {s:?}"
            ))),
        }
    }
}

fn hmac_digest(algo: OtpAlgorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    match algo {
        OtpAlgorithm::Sha1 => {
            let mut mac =
                <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha256 => {
            let mut mac =
                <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        OtpAlgorithm::Sha512 => {
            let mut mac =
                <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn truncate_code(hash: &[u8], digits: u32) -> Result<String> {
    if !(4..=10).contains(&digits) {
        return Err(AuthError::InvalidDigits(digits));
    }
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let modulus = 10u64.pow(digits);
    Ok(format!(
        "{:0width$}",
        u64::from(binary) % modulus,
        width = digits as usize
    ))
}

/// RFC 4226 HOTP for a raw (already base32-decoded) `secret` at `counter`.
pub fn hotp(secret: &[u8], counter: u64, digits: u32, algo: OtpAlgorithm) -> Result<String> {
    if secret.is_empty() {
        return Err(AuthError::InvalidSecret);
    }
    let hash = hmac_digest(algo, secret, &counter.to_be_bytes());
    truncate_code(&hash, digits)
}

/// RFC 4226 HOTP for a base32-encoded secret.
pub fn hotp_base32(
    secret_base32: &str,
    counter: u64,
    digits: u32,
    algo: OtpAlgorithm,
) -> Result<String> {
    let secret = base32_decode(secret_base32)?;
    hotp(&secret, counter, digits, algo)
}

/// RFC 6238 TOTP for a raw `secret` at unix time `at_unix`: the HOTP of
/// `at_unix / period`.
pub fn totp_at(
    secret: &[u8],
    at_unix: u64,
    digits: u32,
    period: u64,
    algo: OtpAlgorithm,
) -> Result<String> {
    if period == 0 {
        return Err(AuthError::InvalidPeriod(period));
    }
    hotp(secret, at_unix / period, digits, algo)
}

/// RFC 6238 TOTP for a base32-encoded secret.
pub fn totp_at_base32(
    secret_base32: &str,
    at_unix: u64,
    digits: u32,
    period: u64,
    algo: OtpAlgorithm,
) -> Result<String> {
    let secret = base32_decode(secret_base32)?;
    totp_at(&secret, at_unix, digits, period, algo)
}

// ---------------------------------------------------------------------------
// Item model (AU-1/AU-3)
// ---------------------------------------------------------------------------

/// Whether an item is time-based (TOTP) or event-based (HOTP, carrying the
/// next counter value to use).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum OtpKind {
    Totp,
    Hotp { counter: u64 },
}

/// One authenticator entry. This is the plaintext model; it exists only
/// client-side and inside the AEAD store blob — the server stores
/// [`Enrollment`] plus opaque blobs, never items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatorItem {
    /// Issuer / service name, e.g. `Example Corp` (may be empty).
    pub issuer: String,
    /// Account label within the issuer, e.g. an account name.
    pub label: String,
    /// Base32-encoded shared secret (canonical form: uppercase, unpadded).
    pub secret_base32: String,
    pub algorithm: OtpAlgorithm,
    /// Code length, 4..=10 (customarily 6 or 8).
    pub digits: u32,
    /// TOTP step in seconds (customarily 30); unused for HOTP items.
    pub period: u64,
    pub kind: OtpKind,
}

impl AuthenticatorItem {
    /// A TOTP item with the customary defaults (SHA-1, 6 digits, 30 s).
    pub fn new_totp(
        issuer: impl Into<String>,
        label: impl Into<String>,
        secret_base32: &str,
    ) -> Result<Self> {
        Ok(AuthenticatorItem {
            issuer: issuer.into(),
            label: label.into(),
            secret_base32: normalize_secret(secret_base32)?,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            kind: OtpKind::Totp,
        })
    }

    /// An HOTP item starting at `counter` (SHA-1, 6 digits defaults).
    pub fn new_hotp(
        issuer: impl Into<String>,
        label: impl Into<String>,
        secret_base32: &str,
        counter: u64,
    ) -> Result<Self> {
        Ok(AuthenticatorItem {
            issuer: issuer.into(),
            label: label.into(),
            secret_base32: normalize_secret(secret_base32)?,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            kind: OtpKind::Hotp { counter },
        })
    }

    /// The code for this item at unix time `at_unix`. For HOTP items the
    /// timestamp is ignored and the stored counter is used (without
    /// advancing it — see [`AuthenticatorItem::next_hotp_code`]).
    pub fn code_at(&self, at_unix: u64) -> Result<String> {
        match self.kind {
            OtpKind::Totp => totp_at_base32(
                &self.secret_base32,
                at_unix,
                self.digits,
                self.period,
                self.algorithm,
            ),
            OtpKind::Hotp { counter } => {
                hotp_base32(&self.secret_base32, counter, self.digits, self.algorithm)
            }
        }
    }

    /// The code for this item right now.
    pub fn current_code(&self) -> Result<String> {
        self.code_at(now_unix().max(0) as u64)
    }

    /// For an HOTP item: return the current counter's code and advance the
    /// stored counter by one. For a TOTP item this is just
    /// [`AuthenticatorItem::current_code`] and nothing advances.
    pub fn next_hotp_code(&mut self) -> Result<String> {
        match self.kind {
            OtpKind::Hotp { counter } => {
                let code = hotp_base32(&self.secret_base32, counter, self.digits, self.algorithm)?;
                self.kind = OtpKind::Hotp {
                    counter: counter + 1,
                };
                Ok(code)
            }
            OtpKind::Totp => self.current_code(),
        }
    }

    /// Render this item as an `otpauth://` URI (the inverse of
    /// [`parse_otpauth_uri`]).
    pub fn to_otpauth_uri(&self) -> String {
        let type_name = match self.kind {
            OtpKind::Totp => "totp",
            OtpKind::Hotp { .. } => "hotp",
        };
        let label = if self.issuer.is_empty() {
            percent_encode(&self.label)
        } else {
            format!(
                "{}:{}",
                percent_encode(&self.issuer),
                percent_encode(&self.label)
            )
        };
        let mut uri = format!(
            "otpauth://{type_name}/{label}?secret={}&algorithm={}&digits={}",
            self.secret_base32,
            self.algorithm.otpauth_name(),
            self.digits
        );
        if !self.issuer.is_empty() {
            uri.push_str(&format!("&issuer={}", percent_encode(&self.issuer)));
        }
        match self.kind {
            OtpKind::Totp => uri.push_str(&format!("&period={}", self.period)),
            OtpKind::Hotp { counter } => uri.push_str(&format!("&counter={counter}")),
        }
        uri
    }
}

// ---------------------------------------------------------------------------
// Enrollment / unlock (AU-2): the authenticator's own key hierarchy
// ---------------------------------------------------------------------------

/// Everything a client must hand the server at enrollment. None of it can
/// decrypt anything or produce a code: the store key is wrapped under a
/// key derived from the authenticator password, in the authenticator
/// domain only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enrollment {
    /// Base64 Argon2id salt for the authenticator password.
    pub kdf_salt: String,
    /// KDF cost parameters used at enrollment.
    pub kdf_params: KdfParams,
    /// Base64 wrapped store key (AES-256-GCM under the stretched key,
    /// AAD [`STORE_KEY_AAD`]).
    pub protected_store_key: String,
}

/// An unlocked authenticator store. Held only in memory, only client-side;
/// seals and opens the item-list blobs that are the crate's sync format.
pub struct StoreKey {
    key: Zeroizing<[u8; il_crypto::KEY_LEN]>,
}

impl StoreKey {
    /// Enroll a new authenticator store from a password: derive the
    /// hierarchy and produce the server-bound [`Enrollment`].
    pub fn enroll(password: &str, kdf_params: KdfParams) -> Result<(StoreKey, Enrollment)> {
        let store_key = generate_key();
        Self::enroll_with_store_key(password, kdf_params, &store_key)
    }

    /// Enroll with a caller-supplied store key (tests / re-wrap on password
    /// change). Everything else is identical to [`StoreKey::enroll`].
    pub fn enroll_with_store_key(
        password: &str,
        kdf_params: KdfParams,
        store_key: &[u8; il_crypto::KEY_LEN],
    ) -> Result<(StoreKey, Enrollment)> {
        let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
        let master = derive_key(password.as_bytes(), &salt, &kdf_params)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = aead_encrypt(&stretched, store_key, STORE_KEY_AAD);
        let keys = StoreKey {
            key: Zeroizing::new(*store_key),
        };
        let enrollment = Enrollment {
            kdf_salt: b64_encode(&salt),
            kdf_params,
            protected_store_key: b64_encode(&protected),
        };
        Ok((keys, enrollment))
    }

    /// Unlock an existing store: re-derive from the password and unwrap the
    /// store key the server returned. A wrong password fails here, on the
    /// client, because the AEAD wrap will not open — as does any blob
    /// wrapped under a foreign domain (e.g. the Pass vault's), because the
    /// HKDF label and wrap AAD are the authenticator's own (Q-21).
    pub fn unlock(password: &str, enrollment: &Enrollment) -> Result<StoreKey> {
        let salt = b64_decode(&enrollment.kdf_salt)?;
        let master = derive_key(password.as_bytes(), &salt, &enrollment.kdf_params)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = b64_decode(&enrollment.protected_store_key)?;
        let key_bytes = aead_decrypt(&stretched, &protected, STORE_KEY_AAD)?;
        let mut key = [0u8; il_crypto::KEY_LEN];
        if key_bytes.len() != il_crypto::KEY_LEN {
            return Err(AuthError::MalformedStore);
        }
        key.copy_from_slice(&key_bytes);
        Ok(StoreKey {
            key: Zeroizing::new(key),
        })
    }

    /// The store key bytes (client-side only; never serialized, never sent
    /// anywhere).
    pub fn store_key_bytes(&self) -> &[u8; il_crypto::KEY_LEN] {
        &self.key
    }

    // -----------------------------------------------------------------------
    // Encrypted store (AU-2): the export / sync blob
    // -----------------------------------------------------------------------

    /// Seal the item list into the opaque sync blob: JSON-serialized items
    /// AEAD-encrypted under the store key with AAD [`STORE_AAD`]. The blob
    /// (`nonce || ciphertext || tag`) is the crate's export/sync format.
    pub fn export_blob(&self, items: &[AuthenticatorItem]) -> Result<Vec<u8>> {
        let plaintext = serde_json::to_vec(&items)?;
        Ok(aead_encrypt(&*self.key, &plaintext, STORE_AAD))
    }

    /// Open a blob produced by [`StoreKey::export_blob`]. Fails on any
    /// tampering, wrong store key, or foreign-domain blob.
    pub fn import_blob(&self, blob: &[u8]) -> Result<Vec<AuthenticatorItem>> {
        let pt = aead_decrypt(&*self.key, blob, STORE_AAD)?;
        Ok(serde_json::from_slice(&pt)?)
    }

    /// Base64 form of [`StoreKey::export_blob`], for text transports.
    pub fn export_blob_b64(&self, items: &[AuthenticatorItem]) -> Result<String> {
        Ok(b64_encode(&self.export_blob(items)?))
    }

    /// Inverse of [`StoreKey::export_blob_b64`].
    pub fn import_blob_b64(&self, blob_b64: &str) -> Result<Vec<AuthenticatorItem>> {
        let blob = b64_decode(blob_b64.trim())?;
        self.import_blob(&blob)
    }
}

// ---------------------------------------------------------------------------
// Store blob envelope validation (AU-2, server-side shape check)
// ---------------------------------------------------------------------------

/// The shortest blob [`StoreKey::export_blob`] can produce: nonce
/// (`il_crypto::NONCE_LEN`) + the 2-byte JSON encoding of an empty item
/// list (`[]`) + the 16-byte AES-GCM tag.
pub const MIN_STORE_BLOB_LEN: usize = il_crypto::NONCE_LEN + 2 + 16;

/// Validate the *envelope shape* of a store blob WITHOUT decrypting it:
/// the blob must be long enough to hold the AEAD framing
/// (`nonce || ciphertext || tag`) around at least an empty item list.
/// This is the only check a sync server may perform — it has no key and
/// must never attempt decryption (Q-21 separation). It deliberately does
/// NOT prove the blob is authentic or decryptable; only the owning
/// client's [`StoreKey::import_blob`] can prove that.
pub fn validate_store_blob_envelope(blob: &[u8]) -> Result<()> {
    if blob.len() < MIN_STORE_BLOB_LEN {
        return Err(AuthError::MalformedStore);
    }
    Ok(())
}

/// Base64 form of [`validate_store_blob_envelope`], for text transports:
/// the input must be valid base64 whose decoding is envelope-shaped.
pub fn validate_store_blob_envelope_b64(blob_b64: &str) -> Result<Vec<u8>> {
    let blob = b64_decode(blob_b64.trim())?;
    validate_store_blob_envelope(&blob)?;
    Ok(blob)
}

// ---------------------------------------------------------------------------
// otpauth:// import (AU-4)
// ---------------------------------------------------------------------------

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |c: u8| -> Option<u8> {
                    match c {
                        b'0'..=b'9' => Some(c - b'0'),
                        b'a'..=b'f' => Some(c - b'a' + 10),
                        b'A'..=b'F' => Some(c - b'A' + 10),
                        _ => None,
                    }
                };
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi << 4) | lo);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse one `otpauth://totp/...` or `otpauth://hotp/...` URI into an
/// [`AuthenticatorItem`].
///
/// Label form is `Issuer:account`; the `issuer` query parameter, when
/// present, is authoritative for the issuer. Defaults: SHA-1, 6 digits,
/// 30 s period. HOTP URIs must carry a `counter` parameter.
pub fn parse_otpauth_uri(uri: &str) -> Result<AuthenticatorItem> {
    let rest = uri
        .trim()
        .strip_prefix("otpauth://")
        .ok_or_else(|| AuthError::InvalidUri("missing otpauth:// scheme".into()))?;
    let (type_and_label, query) = match rest.split_once('?') {
        Some((head, q)) => (head, q),
        None => (rest, ""),
    };
    let (type_name, raw_label) = type_and_label
        .split_once('/')
        .ok_or_else(|| AuthError::InvalidUri("missing type/label".into()))?;
    let is_hotp = match type_name.to_ascii_lowercase().as_str() {
        "totp" => false,
        "hotp" => true,
        other => return Err(AuthError::InvalidUri(format!("unsupported type {other:?}"))),
    };

    let decoded_label = percent_decode(raw_label, false);
    let (label_issuer, label) = match decoded_label.split_once(':') {
        Some((iss, acct)) => (Some(iss.trim().to_string()), acct.trim().to_string()),
        None => (None, decoded_label.trim().to_string()),
    };
    if label.is_empty() {
        return Err(AuthError::InvalidUri("empty label".into()));
    }

    let mut secret: Option<String> = None;
    let mut issuer_param: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut counter: Option<u64> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(v, true);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(value),
            "issuer" => issuer_param = Some(value),
            "algorithm" => algorithm = OtpAlgorithm::parse(&value)?,
            "digits" => {
                digits = value
                    .parse()
                    .map_err(|_| AuthError::InvalidUri(format!("bad digits {value:?}")))?
            }
            "period" => {
                period = value
                    .parse()
                    .map_err(|_| AuthError::InvalidUri(format!("bad period {value:?}")))?
            }
            "counter" => {
                counter = Some(
                    value
                        .parse()
                        .map_err(|_| AuthError::InvalidUri(format!("bad counter {value:?}")))?,
                )
            }
            _ => {} // Unknown parameters are ignored, per the otpauth spec.
        }
    }

    let secret_raw = secret.ok_or_else(|| AuthError::InvalidUri("missing secret".into()))?;
    let secret_base32 = normalize_secret(&secret_raw)
        .map_err(|_| AuthError::InvalidUri("secret is not valid base32".into()))?;
    if !(4..=10).contains(&digits) {
        return Err(AuthError::InvalidUri(format!("bad digits {digits}")));
    }
    if period == 0 {
        return Err(AuthError::InvalidUri("period must be at least 1".into()));
    }
    let kind = if is_hotp {
        let c = counter.ok_or_else(|| AuthError::InvalidUri("hotp URI missing counter".into()))?;
        OtpKind::Hotp { counter: c }
    } else {
        OtpKind::Totp
    };
    let issuer = issuer_param.or(label_issuer).unwrap_or_default();
    Ok(AuthenticatorItem {
        issuer,
        label,
        secret_base32,
        algorithm,
        digits,
        period,
        kind,
    })
}

/// The outcome of an [`import_otpauth`] batch: the items that parsed, and
/// how many non-blank lines were skipped as malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub items: Vec<AuthenticatorItem>,
    pub skipped: usize,
}

/// Import a newline-separated list of `otpauth://` URIs. Blank lines are
/// ignored (not counted); every other line that fails to parse is skipped
/// and counted in [`ImportReport::skipped`].
pub fn import_otpauth(text: &str) -> ImportReport {
    let mut items = Vec::new();
    let mut skipped = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_otpauth_uri(line) {
            Ok(item) => items.push(item),
            Err(_) => skipped += 1,
        }
    }
    ImportReport { items, skipped }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- (a) RFC 4226 HOTP ---------------------------------------------------

    #[test]
    fn hotp_rfc4226_vectors() {
        // RFC 4226 Appendix D: secret = ASCII "12345678901234567890",
        // HMAC-SHA1, 6 digits.
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, want) in expected.iter().enumerate() {
            assert_eq!(
                &hotp(secret, counter as u64, 6, OtpAlgorithm::Sha1).unwrap(),
                want,
                "counter {counter}"
            );
        }
        // The base32 entry point must agree (secret in its otpauth form).
        let b32 = base32_encode(secret);
        assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            hotp_base32(&b32, 0, 6, OtpAlgorithm::Sha1).unwrap(),
            "755224"
        );
        assert_eq!(
            hotp_base32(&b32, 9, 6, OtpAlgorithm::Sha1).unwrap(),
            "520489"
        );
    }

    // -- (b) RFC 6238 TOTP ---------------------------------------------------

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 Appendix B: 8 digits, 30 s step; the seed differs per
        // algorithm (ASCII "1234..." of 20 / 32 / 64 bytes).
        let seed1 = b"12345678901234567890";
        let seed256 = b"12345678901234567890123456789012";
        let seed512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        // (time, SHA-1, SHA-256, SHA-512)
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (t, sha1, sha256, sha512) in vectors {
            assert_eq!(
                &totp_at(seed1, t, 8, 30, OtpAlgorithm::Sha1).unwrap(),
                sha1,
                "SHA1 t={t}"
            );
            assert_eq!(
                &totp_at(seed256, t, 8, 30, OtpAlgorithm::Sha256).unwrap(),
                sha256,
                "SHA256 t={t}"
            );
            assert_eq!(
                &totp_at(seed512, t, 8, 30, OtpAlgorithm::Sha512).unwrap(),
                sha512,
                "SHA512 t={t}"
            );
        }
    }

    // -- (c) enroll -> export -> unlock round trip ---------------------------

    fn sample_items() -> Vec<AuthenticatorItem> {
        let mut totp = AuthenticatorItem::new_totp(
            "Example Corp",
            "enmanuel@example.invalid",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .unwrap();
        totp.algorithm = OtpAlgorithm::Sha256;
        totp.digits = 8;
        let hotp_item =
            AuthenticatorItem::new_hotp("Bank", "checking", "JBSWY3DPEHPK3PXP", 42).unwrap();
        vec![totp, hotp_item]
    }

    #[test]
    fn enroll_export_unlock_round_trip() {
        let (store, enrollment) =
            StoreKey::enroll("authenticator password", KdfParams::reduced()).unwrap();
        let items = sample_items();
        let blob = store.export_blob(&items).unwrap();
        // The blob must not leak plaintext secrets or labels.
        let blob_text = String::from_utf8_lossy(&blob).into_owned();
        assert!(!blob_text.contains("GEZDGNBV"));
        assert!(!blob_text.contains("enmanuel"));

        // Simulate the server round trip: only the enrollment + blob cross.
        let unlocked = StoreKey::unlock("authenticator password", &enrollment).unwrap();
        assert_eq!(unlocked.store_key_bytes(), store.store_key_bytes());
        let back = unlocked.import_blob(&blob).unwrap();
        assert_eq!(back, items);

        // Base64 transport form round-trips identically.
        let b64 = store.export_blob_b64(&items).unwrap();
        assert_eq!(unlocked.import_blob_b64(&b64).unwrap(), items);
    }

    #[test]
    fn unlock_wrong_password_fails() {
        let (_store, enrollment) =
            StoreKey::enroll("right password", KdfParams::reduced()).unwrap();
        assert!(StoreKey::unlock("wrong password", &enrollment).is_err());
    }

    #[test]
    fn tampered_blob_fails() {
        let (store, _enrollment) = StoreKey::enroll("pw", KdfParams::reduced()).unwrap();
        let blob = store.export_blob(&sample_items()).unwrap();
        let mut bad = blob.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(store.import_blob(&bad).is_err());
        // A different store key cannot open the blob either.
        let (other, _e2) = StoreKey::enroll("pw", KdfParams::reduced()).unwrap();
        assert!(other.import_blob(&blob).is_err());
    }

    // -- (d) domain separation (Q-21) ----------------------------------------

    #[test]
    fn pass_domain_blob_cannot_be_opened() {
        // Simulate a Pass-domain enrollment for the SAME password: derive
        // the master key exactly as il-pass-core does, stretch it under the
        // Pass HKDF label, and wrap a key under the Pass AAD — all via
        // il-crypto directly, as a foreign domain would.
        let password = "shared human password";
        let params = KdfParams::reduced();
        let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
        let master = derive_key(password.as_bytes(), &salt, &params).unwrap();
        let pass_stretched = hkdf_expand(&*master, b"interstitium-pass/stretch/v1").unwrap();
        let foreign_key = generate_key();
        let protected = aead_encrypt(
            &pass_stretched,
            &*foreign_key,
            b"interstitium-pass/account-key/v1",
        );
        let foreign_enrollment = Enrollment {
            kdf_salt: b64_encode(&salt),
            kdf_params: params,
            protected_store_key: b64_encode(&protected),
        };
        // The authenticator unlock must refuse it: different HKDF label and
        // different wrap AAD mean the AEAD wrap cannot open.
        assert!(StoreKey::unlock(password, &foreign_enrollment).is_err());

        // And the labels themselves are disjoint by construction.
        assert_ne!(STRETCH_INFO, b"interstitium-pass/stretch/v1".as_slice());
        assert_ne!(
            STORE_KEY_AAD,
            b"interstitium-pass/account-key/v1".as_slice()
        );
        assert!(DOMAIN.starts_with("interstitium-authenticator/"));
    }

    // -- (e) otpauth import ----------------------------------------------------

    #[test]
    fn otpauth_import_valid_and_malformed() {
        let text = "\
otpauth://totp/Example%20Corp:enmanuel%40example.invalid?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Corp&algorithm=SHA256&digits=8&period=60
otpauth://hotp/Bank:checking?secret=JBSWY3DPEHPK3PXP&counter=42&digits=7
this is not a URI at all
otpauth://totp/Missing:secret?issuer=Missing

";
        let report = import_otpauth(text);
        assert_eq!(report.skipped, 2);
        assert_eq!(report.items.len(), 2);

        let totp = &report.items[0];
        assert_eq!(totp.issuer, "Example Corp");
        assert_eq!(totp.label, "enmanuel@example.invalid");
        assert_eq!(totp.secret_base32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(totp.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.kind, OtpKind::Totp);

        let hotp_item = &report.items[1];
        assert_eq!(hotp_item.issuer, "Bank");
        assert_eq!(hotp_item.label, "checking");
        assert_eq!(hotp_item.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(hotp_item.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(hotp_item.digits, 7);
        assert_eq!(hotp_item.kind, OtpKind::Hotp { counter: 42 });
    }

    #[test]
    fn otpauth_uri_round_trip_and_item_codes() {
        let items = sample_items();
        for item in &items {
            let parsed = parse_otpauth_uri(&item.to_otpauth_uri()).unwrap();
            assert_eq!(&parsed, item);
        }
        // Item codes agree with the raw engine: the SHA-256 TOTP item at
        // t=59 uses the RFC seed, so its code is the RFC 6238 value.
        let mut rfc_item = AuthenticatorItem::new_totp(
            "RFC",
            "test",
            &base32_encode(b"12345678901234567890123456789012"),
        )
        .unwrap();
        rfc_item.algorithm = OtpAlgorithm::Sha256;
        rfc_item.digits = 8;
        assert_eq!(rfc_item.code_at(59).unwrap(), "46119246");

        // HOTP items advance their counter when a code is taken.
        let mut hotp_item = AuthenticatorItem::new_hotp(
            "Bank",
            "checking",
            &base32_encode(b"12345678901234567890"),
            0,
        )
        .unwrap();
        assert_eq!(hotp_item.next_hotp_code().unwrap(), "755224");
        assert_eq!(hotp_item.kind, OtpKind::Hotp { counter: 1 });
        assert_eq!(hotp_item.next_hotp_code().unwrap(), "287082");
    }

    #[test]
    fn envelope_validator_accepts_real_blobs_without_decrypting() {
        let (store, _e) = StoreKey::enroll("pw", KdfParams::reduced()).unwrap();
        let blob = store.export_blob(&sample_items()).unwrap();
        assert!(validate_store_blob_envelope(&blob).is_ok());
        // Even an empty item list produces a valid envelope.
        let empty = store.export_blob(&[]).unwrap();
        assert_eq!(empty.len(), MIN_STORE_BLOB_LEN);
        assert!(validate_store_blob_envelope(&empty).is_ok());
        // Truncated / garbage inputs are not envelope-shaped.
        assert!(validate_store_blob_envelope(&[]).is_err());
        assert!(validate_store_blob_envelope(&blob[..MIN_STORE_BLOB_LEN - 1]).is_err());
        assert!(validate_store_blob_envelope_b64("!!!not-base64!!!").is_err());
        let b64 = b64_encode(&blob);
        assert_eq!(validate_store_blob_envelope_b64(&b64).unwrap(), blob);
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        assert!(hotp(b"", 0, 6, OtpAlgorithm::Sha1).is_err());
        assert!(hotp(b"secret", 0, 3, OtpAlgorithm::Sha1).is_err());
        assert!(totp_at(b"secret", 59, 6, 0, OtpAlgorithm::Sha1).is_err());
        assert!(base32_decode("!!!not-base32!!!").is_err());
        assert!(parse_otpauth_uri("https://example.invalid/totp").is_err());
        // HOTP without a counter is malformed.
        assert!(parse_otpauth_uri("otpauth://hotp/Bank:checking?secret=JBSWY3DPEHPK3PXP").is_err());
    }
}
