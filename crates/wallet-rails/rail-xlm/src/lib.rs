//! `rail-xlm` — Stellar StrKey codec core (pure, no I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default — ISO 20022-aligned
//! rails** *(owner extension, order 2026-10-22 00:34)*: XRP + XLM
//! (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where supportable;
//! per-chain accounts/addresses inside the same wallet". XLM is one of
//! the two owner-named chains in that row, and the row's build column
//! names "Stellar crates" as this rail's stack. Those crates are not
//! used here: this crate builds the part that needs no external stack
//! — the complete Stellar address codec layer (StrKey) with REAL
//! checksum verification, implemented in-crate (Base32 + CRC16-XModem),
//! the same in-crate precedent the landed `rail-evm` (Keccak-256) and
//! `rail-sol` (Base58) codecs set. No manifest change, no new
//! dependency; the `il-iso20022` dependency stays for the future
//! ISO 20022 wiring, as in every other rail.
//!
//! # StrKey format (SEP-23)
//!
//! A Stellar account address is a 56-character StrKey string:
//! Base32 (RFC 4648, uppercase alphabet `A-Z2-7`, NO padding) of
//! 35 bytes = 1 version byte + 32 payload bytes + 2 checksum bytes.
//! The version byte for an ed25519 public key is `0x30`, which renders
//! as the leading `G`. The checksum is CRC16-XModem (polynomial
//! `0x1021`, initial value `0x0000`) over the version byte + payload,
//! appended LITTLE-ENDIAN. StrKey is UPPERCASE ONLY: lowercase input
//! is rejected as invalid characters, never case-folded — the same
//! rule `il-wallet-core`'s uppercase `BASE32` charset applies.
//!
//! Relationship to `il-wallet-core`: the core validates XLM
//! destinations by SHAPE ONLY — in `validate_address_for_rail`,
//! `Rail::Xlm` accepts exactly `G` + 55 more chars from the uppercase
//! Base32 charset (56 chars total) after trimming, and the core header
//! records that checksum verification exists for no rail. This crate
//! is the strict successor for XLM: every address it accepts has its
//! version byte AND its CRC16 checksum verified. It is consistent
//! with the core's shape (every genuinely valid address passes both),
//! but it REJECTS classes the core's shape rule ACCEPTS:
//!
//! - a 56-char `G…` Base32 string whose CRC does not match its
//!   payload (`BadChecksum`) — e.g. the core's own test fixture
//!   `G` + `A`×55 passes the core's shape rule but fails here;
//! - a checksummed string carrying a non-`G` version byte at the
//!   56-char size, e.g. an `S…` secret seed (`BadVersion`) — the
//!   shape rule's `G` prefix check and this codec agree it is not an
//!   account address, but only this codec can say WHY (it is a valid
//!   StrKey of a different, secret, class — see
//!   [`decode_strkey`], which reads it as its true class);
//! - any string the shape rule accepts for OTHER rails is irrelevant
//!   here: this codec is XLM-only.
//!
//! Conversely, nothing this codec accepts fails the core's shape
//! rule: `Valid` implies `G`-prefixed, 56 chars, uppercase Base32.
//! The core is unchanged by this lane; wiring it to this codec is a
//! follow-up.
//!
//! NOT built here (remains for the XLM rail): keys, signing, chain /
//! Horizon interaction — none built. `il-wallet-core` wiring is a
//! follow-up, not this lane.

use std::fmt;

// ===========================================================================
// CRC16-XModem (in-crate; proven against the standard check value)
// ===========================================================================

/// CRC16-XModem: polynomial `0x1021`, initial value `0x0000`, no
/// reflection, no final XOR. The standard check value — the CRC of
/// the ASCII string `"123456789"` — is `0x31C3` (pinned by test).
pub fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

// ===========================================================================
// Base32 (RFC 4648, uppercase alphabet, no padding — in-crate)
// ===========================================================================

/// The RFC 4648 Base32 alphabet. StrKey uses it UPPERCASE ONLY, with
/// no `=` padding: `0`, `1`, `8`, `9`, `=` and every lowercase letter
/// are invalid characters in a StrKey string.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_value(c: char) -> Option<u8> {
    match c {
        'A'..='Z' => Some(c as u8 - b'A'),
        '2'..='7' => Some(c as u8 - b'2' + 26),
        _ => None,
    }
}

/// Base32-encode `data` (RFC 4648, uppercase, no padding).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u32;
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            out.push(BASE32_ALPHABET[((acc >> nbits) & 0x1f) as usize] as char);
        }
        acc &= (1 << nbits) - 1;
    }
    if nbits > 0 {
        out.push(BASE32_ALPHABET[((acc << (5 - nbits)) & 0x1f) as usize] as char);
    }
    out
}

/// Base32-decode an unpadded uppercase string. Rejects any character
/// outside `A-Z2-7` (lowercase included — no case-folding) and any
/// length whose character count mod 8 is 1, 3 or 6 (counts that
/// cannot encode a whole number of bytes). Leftover bits in the
/// final character are not required to be zero at this layer; the
/// StrKey layer above it is unaffected, because a 35-byte StrKey
/// payload is exactly 280 bits = 56 characters with no leftover.
pub fn base32_decode(s: &str) -> Result<Vec<u8>, AddressError> {
    if s.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    // Charset is validated BEFORE length: an invalid character is
    // the more fundamental error and is reported even in a string
    // whose length is also impossible.
    let mut values = Vec::with_capacity(s.len());
    for c in s.chars() {
        let val = base32_value(c).ok_or(AddressError(InvalidReason::InvalidChar(c)))?;
        values.push(val);
    }
    match values.len() % 8 {
        0 | 2 | 4 | 5 | 7 => {}
        _ => {
            return Err(AddressError(InvalidReason::BadLength {
                decoded_bytes: values.len() * 5 / 8,
            }))
        }
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for val in values {
        acc = (acc << 5) | val as u32;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
        acc &= (1 << nbits) - 1;
    }
    Ok(out)
}

// ===========================================================================
// StrKey (SEP-23): version byte + payload + CRC16-XModem (little-endian)
// ===========================================================================

/// Version byte of an ed25519 public key (renders as `G…`).
pub const VERSION_ED25519_PUBLIC_KEY: u8 = 0x30;
/// Version byte of an ed25519 secret seed (renders as `S…`).
pub const VERSION_ED25519_SECRET_SEED: u8 = 0x90;
/// Total decoded length of a 32-byte-payload StrKey: 1 + 32 + 2.
pub const STRKEY_DECODED_BYTES: usize = 35;
/// Character length of a 32-byte-payload StrKey string.
pub const STRKEY_CHARS: usize = 56;
/// Payload length of an ed25519 public key StrKey.
pub const PUBKEY_BYTES: usize = 32;

/// The class of a StrKey string, from its version byte (SEP-23; the
/// values are `class << 3`, so the low three bits are always zero and
/// the first Base32 character is fixed per class). Only
/// [`StrKeyVersion::Ed25519PublicKey`] is an account address; the
/// other classes are NAMED so a rejection can say what the string
/// actually is — above all a secret seed, which must never be
/// mistaken for (or accepted as) an account address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrKeyVersion {
    /// `0x30` — ed25519 public key, `G…`, 32-byte payload.
    Ed25519PublicKey,
    /// `0x90` — ed25519 secret seed, `S…`, 32-byte payload. SECRET:
    /// naming it exists so it can be refused by class, never handled
    /// as an address.
    Ed25519SecretSeed,
    /// `0x60` — muxed account (public key + 64-bit ID), `M…`,
    /// 40-byte payload, 69 chars.
    MuxedAccount,
    /// `0x98` — pre-authorised transaction hash signer, `T…`.
    PreAuthTx,
    /// `0xB8` — hash(x) signer, `X…`.
    HashX,
    /// `0x78` — signed payload signer (SEP-40), `P…`.
    SignedPayload,
    /// `0x10` — Soroban contract ID, `C…`, 32-byte payload.
    Contract,
    /// `0x58` — liquidity pool ID, `L…`.
    LiquidityPool,
    /// `0x08` — claimable balance ID, `B…`.
    ClaimableBalance,
    /// `0xB0` — muxed contract, `W…`.
    MuxedContract,
    /// Any other version byte, carried raw.
    Unknown(u8),
}

impl StrKeyVersion {
    /// Classify a raw version byte.
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x30 => Self::Ed25519PublicKey,
            0x90 => Self::Ed25519SecretSeed,
            0x60 => Self::MuxedAccount,
            0x98 => Self::PreAuthTx,
            0xb8 => Self::HashX,
            0x78 => Self::SignedPayload,
            0x10 => Self::Contract,
            0x58 => Self::LiquidityPool,
            0x08 => Self::ClaimableBalance,
            0xb0 => Self::MuxedContract,
            other => Self::Unknown(other),
        }
    }

    /// The raw version byte of this class.
    pub fn byte(self) -> u8 {
        match self {
            Self::Ed25519PublicKey => 0x30,
            Self::Ed25519SecretSeed => 0x90,
            Self::MuxedAccount => 0x60,
            Self::PreAuthTx => 0x98,
            Self::HashX => 0xb8,
            Self::SignedPayload => 0x78,
            Self::Contract => 0x10,
            Self::LiquidityPool => 0x58,
            Self::ClaimableBalance => 0x08,
            Self::MuxedContract => 0xb0,
            Self::Unknown(b) => b,
        }
    }

    /// The fixed first character a StrKey of this class renders with
    /// (`None` for an `Unknown` byte whose low three bits are set —
    /// such a byte has no single fixed prefix character).
    pub fn prefix(self) -> Option<char> {
        let b = self.byte();
        if b & 0x07 == 0 {
            Some(BASE32_ALPHABET[(b >> 3) as usize] as char)
        } else {
            None
        }
    }
}

impl fmt::Display for StrKeyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519PublicKey => write!(f, "ed25519 public key (G…, version 0x30)"),
            Self::Ed25519SecretSeed => write!(f, "ed25519 secret seed (S…, version 0x90)"),
            Self::MuxedAccount => write!(f, "muxed account (M…, version 0x60)"),
            Self::PreAuthTx => write!(f, "pre-auth tx hash (T…, version 0x98)"),
            Self::HashX => write!(f, "hash(x) signer (X…, version 0xB8)"),
            Self::SignedPayload => write!(f, "signed payload (P…, version 0x78)"),
            Self::Contract => write!(f, "contract ID (C…, version 0x10)"),
            Self::LiquidityPool => write!(f, "liquidity pool ID (L…, version 0x58)"),
            Self::ClaimableBalance => write!(f, "claimable balance ID (B…, version 0x08)"),
            Self::MuxedContract => write!(f, "muxed contract (W…, version 0xB0)"),
            Self::Unknown(b) => write!(f, "unknown StrKey version byte 0x{b:02X}"),
        }
    }
}

/// Typed failure reasons for a Stellar address string (mirrors the
/// typed-reason classify API shape of the landed `rail-evm` /
/// `rail-sol` crates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// A character outside the uppercase Base32 alphabet `A-Z2-7`
    /// (includes lowercase letters, `0`, `1`, `8`, `9`, `=` padding).
    InvalidChar(char),
    /// The string does not decode to exactly 35 bytes (1 version +
    /// 32 payload + 2 checksum); carries the decoded byte count.
    BadLength { decoded_bytes: usize },
    /// The string is a checksummed StrKey of a different class than
    /// an ed25519 public key; carries the actual class.
    BadVersion { version: StrKeyVersion },
    /// The trailing CRC16-XModem does not match the version byte +
    /// payload it covers.
    BadChecksum,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty address"),
            Self::InvalidChar(c) => write!(f, "invalid base32 character {c:?}"),
            Self::BadLength { decoded_bytes } => write!(
                f,
                "decoded to {decoded_bytes} bytes, expected exactly {STRKEY_DECODED_BYTES}"
            ),
            Self::BadVersion { version } => {
                write!(f, "StrKey is a {version}, not an ed25519 public key")
            }
            Self::BadChecksum => write!(f, "CRC16-XModem checksum mismatch"),
        }
    }
}

/// Error type for the strict decode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Stellar address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

/// Shared decode: trim-side raw bytes with the checksum VERIFIED.
/// Returns the full decoded bytes (version + payload + checksum).
/// Length and version rules live in the callers.
fn decode_strkey_checked(trimmed: &str) -> Result<Vec<u8>, AddressError> {
    let raw = base32_decode(trimmed)?;
    if raw.len() < 3 {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (body, crc_bytes) = raw.split_at(raw.len() - 2);
    let stored = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    if crc16_xmodem(body) != stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    Ok(raw)
}

/// Decode ANY StrKey string, verifying its checksum, and report its
/// true class and payload. This layer does NOT require the public-key
/// class — it exists so callers (and tests) can identify what a
/// string actually is, e.g. recognise an `S…` secret seed as a seed.
/// It enforces no per-class payload length beyond the StrKey minimum
/// (version + checksum); the account rule lives in [`decode_pubkey`].
pub fn decode_strkey(address: &str) -> Result<(StrKeyVersion, Vec<u8>), AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = decode_strkey_checked(a)?;
    let version = StrKeyVersion::from_byte(raw[0]);
    let payload = raw[1..raw.len() - 2].to_vec();
    Ok((version, payload))
}

/// Encode a payload as a StrKey string of the given class: version
/// byte + payload + little-endian CRC16-XModem, Base32-encoded.
pub fn encode_strkey(version: StrKeyVersion, payload: &[u8]) -> String {
    let mut body = Vec::with_capacity(1 + payload.len() + 2);
    body.push(version.byte());
    body.extend_from_slice(payload);
    let crc = crc16_xmodem(&body);
    body.extend_from_slice(&crc.to_le_bytes());
    base32_encode(&body)
}

/// Decode a Stellar ACCOUNT address to its 32 ed25519 public-key
/// bytes. The input is trimmed first (mirroring `il-wallet-core`).
/// Verification is FULL: Base32 charset (uppercase only), exactly
/// 35 decoded bytes, CRC16-XModem checksum, and the `0x30` public-key
/// version byte — any other StrKey class is `BadVersion`, naming the
/// class found.
pub fn decode_pubkey(address: &str) -> Result<[u8; PUBKEY_BYTES], AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = base32_decode(a)?;
    if raw.len() != STRKEY_DECODED_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (body, crc_bytes) = raw.split_at(raw.len() - 2);
    let stored = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    if crc16_xmodem(body) != stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    let version = StrKeyVersion::from_byte(raw[0]);
    if version != StrKeyVersion::Ed25519PublicKey {
        return Err(AddressError(InvalidReason::BadVersion { version }));
    }
    let mut out = [0u8; PUBKEY_BYTES];
    out.copy_from_slice(&raw[1..1 + PUBKEY_BYTES]);
    Ok(out)
}

/// Encode 32 public-key bytes as a Stellar account address; the
/// exact inverse of [`decode_pubkey`].
pub fn encode_pubkey(pubkey: &[u8; PUBKEY_BYTES]) -> String {
    encode_strkey(StrKeyVersion::Ed25519PublicKey, pubkey)
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-evm)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully verified ed25519 public-key StrKey: shape, version
    /// byte AND CRC16 checksum all checked.
    Valid,
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification of a Stellar account address.
pub fn classify(address: &str) -> Classification {
    match decode_pubkey(address) {
        Ok(_) => Classification::Valid,
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

/// Convenience boolean: is this a fully valid Stellar account
/// address (version + checksum verified, not shape alone)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid)
}

// ===========================================================================
// Tests — every expected string below was computed INDEPENDENTLY of
// this crate (a from-spec Python reimplementation: stdlib Base32 +
// a bitwise CRC16-XModem written from the polynomial definition) and
// cross-checked there before being pinned here; the zero-account
// string is additionally the network's well-known burn address,
// published in Stellar SDK documentation as the all-zero account.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The all-zero account (the network's known burn address):
    /// version 0x30 + 32 zero bytes + CRC16-XModem, Base32-encoded.
    const ZERO_ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    /// Payload bytes 0x00..=0x1F as a public-key StrKey.
    const SEQ_ACCOUNT: &str = "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX";
    /// The SAME payload (0x00..=0x1F) as a secret-seed StrKey:
    /// identical except the version byte (0x90) and hence the CRC.
    const SEQ_SECRET: &str = "SAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6NKI";
    /// Payload bytes 0x00..=0x1F as a pre-auth-tx StrKey (0x98).
    const SEQ_PREAUTH: &str = "TAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6ULG";
    /// The all-0xFF payload as a public-key StrKey.
    const FF_ACCOUNT: &str = "GD7777777777777777777777777777777777777777777777777773DB";

    fn seq_payload() -> [u8; 32] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn crc16_xmodem_check_value() {
        // THE standard CRC16-XModem check value.
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
        // Empty input leaves the initial value untouched.
        assert_eq!(crc16_xmodem(b""), 0x0000);
        assert_eq!(crc16_xmodem(&[]), 0x0000);
        // Deterministic and input-sensitive.
        assert_eq!(crc16_xmodem(b"stellar"), crc16_xmodem(b"stellar"));
        assert_ne!(crc16_xmodem(b"stellar"), crc16_xmodem(b"stellaR"));
    }

    #[test]
    fn base32_rfc4648_vectors() {
        // RFC 4648 §10 Base32 test vectors, padding removed (StrKey
        // is unpadded).
        let vectors: [(&[u8], &str); 6] = [
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ];
        for (raw, enc) in vectors {
            assert_eq!(base32_encode(raw), enc);
            assert_eq!(base32_decode(enc).unwrap(), raw);
        }
        // Round-trip every byte value and the StrKey byte length.
        let all: Vec<u8> = (0u8..=255).collect();
        assert_eq!(base32_decode(&base32_encode(&all)).unwrap(), all);
        let b35 = vec![0xabu8; 35];
        let enc35 = base32_encode(&b35);
        assert_eq!(enc35.len(), 56);
        assert_eq!(base32_decode(&enc35).unwrap(), b35);
        assert_eq!(base32_decode(""), Err(AddressError(InvalidReason::Empty)));
    }

    #[test]
    fn strkey_round_trip_and_version_classification() {
        // Encode is the exact inverse of decode, on known vectors.
        assert_eq!(encode_pubkey(&[0u8; 32]), ZERO_ACCOUNT);
        assert_eq!(decode_pubkey(ZERO_ACCOUNT).unwrap(), [0u8; 32]);
        assert_eq!(encode_pubkey(&seq_payload()), SEQ_ACCOUNT);
        assert_eq!(decode_pubkey(SEQ_ACCOUNT).unwrap(), seq_payload());
        assert_eq!(encode_pubkey(&[0xffu8; 32]), FF_ACCOUNT);
        assert_eq!(decode_pubkey(FF_ACCOUNT).unwrap(), [0xffu8; 32]);
        for a in [ZERO_ACCOUNT, SEQ_ACCOUNT, FF_ACCOUNT] {
            assert_eq!(a.len(), STRKEY_CHARS, "{a}");
            assert_eq!(encode_pubkey(&decode_pubkey(a).unwrap()), a, "{a}");
        }
        // The generic layer classifies each version class by name,
        // and encode_strkey reproduces each class's string exactly.
        let (v, p) = decode_strkey(SEQ_ACCOUNT).unwrap();
        assert_eq!(v, StrKeyVersion::Ed25519PublicKey);
        assert_eq!(p, seq_payload());
        let (v, p) = decode_strkey(SEQ_SECRET).unwrap();
        assert_eq!(v, StrKeyVersion::Ed25519SecretSeed);
        assert_eq!(p, seq_payload());
        assert_eq!(encode_strkey(StrKeyVersion::Ed25519SecretSeed, &seq_payload()), SEQ_SECRET);
        let (v, _) = decode_strkey(SEQ_PREAUTH).unwrap();
        assert_eq!(v, StrKeyVersion::PreAuthTx);
        // Version byte <-> class <-> prefix are mutually consistent
        // for every named class.
        for v in [
            StrKeyVersion::Ed25519PublicKey,
            StrKeyVersion::Ed25519SecretSeed,
            StrKeyVersion::MuxedAccount,
            StrKeyVersion::PreAuthTx,
            StrKeyVersion::HashX,
            StrKeyVersion::SignedPayload,
            StrKeyVersion::Contract,
            StrKeyVersion::LiquidityPool,
            StrKeyVersion::ClaimableBalance,
            StrKeyVersion::MuxedContract,
        ] {
            assert_eq!(StrKeyVersion::from_byte(v.byte()), v);
            assert!(v.prefix().is_some());
        }
        assert_eq!(StrKeyVersion::Ed25519PublicKey.prefix(), Some('G'));
        assert_eq!(StrKeyVersion::Ed25519SecretSeed.prefix(), Some('S'));
        assert_eq!(StrKeyVersion::MuxedAccount.prefix(), Some('M'));
        assert_eq!(StrKeyVersion::Contract.prefix(), Some('C'));
        assert_eq!(StrKeyVersion::Unknown(0x07).prefix(), None);
        // Every named 32-byte-payload class encodes to 56 chars whose
        // first character is the class prefix.
        for v in [
            StrKeyVersion::Ed25519PublicKey,
            StrKeyVersion::Ed25519SecretSeed,
            StrKeyVersion::PreAuthTx,
            StrKeyVersion::Contract,
        ] {
            let s = encode_strkey(v, &seq_payload());
            assert_eq!(s.len(), STRKEY_CHARS);
            assert!(s.starts_with(v.prefix().unwrap()), "{s}");
            assert_eq!(decode_strkey(&s).unwrap().0, v);
        }
    }

    #[test]
    fn strkey_bad_checksum_rejected() {
        // Flip the LAST character of the zero account (F -> E): the
        // payload is untouched, the stored checksum changes, and the
        // recomputed CRC no longer matches it.
        let bad_tail = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHE";
        assert_eq!(
            classify(bad_tail),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            decode_pubkey(bad_tail),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        assert!(!is_valid(bad_tail));
        // Flip a PAYLOAD character (position 10, A -> B): the stored
        // checksum is untouched, the payload changed, CRC mismatch.
        let mut bad_mid = ZERO_ACCOUNT.to_string();
        bad_mid.replace_range(10..11, "B");
        assert_eq!(
            classify(&bad_mid),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        // The generic layer verifies the checksum too.
        assert_eq!(
            decode_strkey(bad_tail),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        // Sanity: the unmodified originals verify.
        assert!(is_valid(ZERO_ACCOUNT));
        assert!(is_valid(SEQ_ACCOUNT));
    }

    #[test]
    fn strkey_rejects_secret_seed_version_for_account_classify() {
        // A secret seed is a VALID StrKey — of the wrong, secret
        // class. Account classification must refuse it BY CLASS:
        // accepting an S… string as an account address would treat a
        // spend-capable secret as a public destination.
        assert_eq!(
            classify(SEQ_SECRET),
            Classification::Invalid {
                reason: InvalidReason::BadVersion {
                    version: StrKeyVersion::Ed25519SecretSeed
                }
            }
        );
        assert_eq!(
            decode_pubkey(SEQ_SECRET),
            Err(AddressError(InvalidReason::BadVersion {
                version: StrKeyVersion::Ed25519SecretSeed
            }))
        );
        assert!(!is_valid(SEQ_SECRET));
        // Other named classes are refused by class too.
        assert_eq!(
            classify(SEQ_PREAUTH),
            Classification::Invalid {
                reason: InvalidReason::BadVersion {
                    version: StrKeyVersion::PreAuthTx
                }
            }
        );
        // …while the generic layer still identifies the seed as a
        // seed (classification is refusal with knowledge, not a
        // parse failure).
        let (v, p) = decode_strkey(SEQ_SECRET).unwrap();
        assert_eq!(v, StrKeyVersion::Ed25519SecretSeed);
        assert_eq!(p, seq_payload());
    }

    #[test]
    fn base32_invalid_characters_rejected() {
        // Characters the Base32 alphabet deliberately omits, plus
        // padding: each is refused as InvalidChar at the raw layer.
        for c in ['0', '1', '8', '9', '='] {
            assert_eq!(
                base32_decode(&c.to_string()),
                Err(AddressError(InvalidReason::InvalidChar(c))),
                "{c}"
            );
        }
        // A valid address with one character swapped for a forbidden
        // one fails on that character.
        let mut bad = SEQ_ACCOUNT.to_string();
        bad.replace_range(5..6, "0");
        assert_eq!(
            decode_pubkey(&bad),
            Err(AddressError(InvalidReason::InvalidChar('0')))
        );
        assert_eq!(
            classify(&bad),
            Classification::Invalid { reason: InvalidReason::InvalidChar('0') }
        );
        // StrKey is UPPERCASE ONLY: lowercase is rejected, never
        // case-folded — the lowercased zero account fails on its
        // first character, and a single lowercase letter anywhere
        // fails on that letter.
        let lower = ZERO_ACCOUNT.to_lowercase();
        assert_eq!(
            classify(&lower),
            Classification::Invalid { reason: InvalidReason::InvalidChar('g') }
        );
        assert!(!is_valid(&lower));
        let mut mixed = SEQ_ACCOUNT.to_string();
        mixed.replace_range(5..6, "a");
        assert_eq!(
            decode_pubkey(&mixed),
            Err(AddressError(InvalidReason::InvalidChar('a')))
        );
    }

    #[test]
    fn classify_covers_valid_and_invalid_forms() {
        // Valid forms.
        for a in [ZERO_ACCOUNT, SEQ_ACCOUNT, FF_ACCOUNT] {
            assert_eq!(classify(a), Classification::Valid, "{a}");
            assert!(is_valid(a), "{a}");
        }
        // Surrounding whitespace is trimmed (mirrors il-wallet-core).
        assert_eq!(
            classify("  GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX  "),
            Classification::Valid
        );
        // Invalid forms, one per typed reason.
        assert_eq!(
            classify(""),
            Classification::Invalid { reason: InvalidReason::Empty }
        );
        assert_eq!(
            classify("   "),
            Classification::Invalid { reason: InvalidReason::Empty }
        );
        // 55 chars decode to 34 bytes; 4 chars to 2 bytes (the core's
        // own "GABC" rejection case, here with the byte count named).
        let short55 = &ZERO_ACCOUNT[..55];
        assert_eq!(
            classify(short55),
            Classification::Invalid {
                reason: InvalidReason::BadLength { decoded_bytes: 34 }
            }
        );
        assert_eq!(
            classify("GABC"),
            Classification::Invalid {
                reason: InvalidReason::BadLength { decoded_bytes: 2 }
            }
        );
        assert_eq!(
            classify("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHE"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify(SEQ_SECRET),
            Classification::Invalid {
                reason: InvalidReason::BadVersion {
                    version: StrKeyVersion::Ed25519SecretSeed
                }
            }
        );
        // The shape-only fixture il-wallet-core ACCEPTS — `G` + `A`×55
        // — is rejected here: its CRC does not verify. This is the
        // exact gap this codec closes.
        let shape_only = format!("G{}", "A".repeat(55));
        assert_eq!(shape_only.len(), 56);
        assert_eq!(
            classify(&shape_only),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert!(!is_valid(&shape_only));
    }
}
