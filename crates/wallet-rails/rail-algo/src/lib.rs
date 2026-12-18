//! `rail-algo` — Algorand address codec core (pure, no I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default — ISO 20022-aligned
//! rails** *(owner extension, order 2026-10-22 00:34)*: XRP + XLM
//! (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where supportable;
//! per-chain accounts/addresses inside the same wallet". ALGO is
//! spec-named in that row. This crate builds the part that needs no
//! external stack — the complete Algorand address codec layer with
//! REAL checksum verification. The hash comes from the `sha2` crate
//! (already in the workspace lock at 0.10.9 and used by the other
//! landed rails), whose `Sha512_256` type is proven below against the
//! published SHA-512/256 test vectors. Base32 is implemented in-crate,
//! deliberately duplicating `rail-xlm`'s — rails stay independent, as
//! with every landed rail codec. The `il-iso20022` dependency stays
//! for the future ISO 20022 wiring, as in every other rail.
//!
//! # Algorand address format
//!
//! An Algorand account address is a 58-character string: Base32
//! (RFC 4648, uppercase alphabet `A-Z2-7`, NO padding) of 36 bytes =
//! a 32-byte ed25519 public key + a 4-byte checksum. The checksum is
//! the LAST 4 bytes of the SHA-512/256 hash of the public key.
//! Addresses are UPPERCASE ONLY: lowercase input is rejected as
//! invalid characters, never case-folded — the same rule
//! `il-wallet-core`'s uppercase `BASE32` charset applies.
//!
//! Relationship to `il-wallet-core` (this tree's older shape-only
//! copy, read as context): the core validates ALGO destinations by
//! SHAPE ONLY — in `validate_address_for_rail`, `Rail::Algo` accepts
//! exactly 58 chars from the uppercase Base32 charset
//! (`ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`) after trimming, with no
//! checksum verification (the core header records that checksum
//! verification exists for no rail). Its asset entry gives ALGO
//! 6 decimals (microAlgo) and `Rail::Algo::crate_name()` is
//! `"rail-algo"` — both consistent with this crate. This codec is
//! the strict successor for ALGO: every address it accepts has its
//! SHA-512/256 checksum VERIFIED. It is consistent with the core's
//! shape (every genuinely valid address passes both), but it
//! REJECTS classes the core's shape rule ACCEPTS:
//!
//! - a 58-char Base32 string whose checksum does not match its
//!   public key (`BadChecksum`) — e.g. the core's own test fixture
//!   `"A"` × 58 passes the core's shape rule but fails here (it
//!   decodes to 32 zero bytes + a zero checksum, while the real
//!   checksum of the zero key is `0c74e554`);
//! - strings of any other decoded length (`BadLength`).
//!
//! Conversely, nothing this codec accepts fails the core's shape
//! rule: `Valid` implies exactly 58 chars, uppercase Base32.
//! Divergences beyond strictness: none in charset or length — the
//! core's 58-char / uppercase-Base32 shape is exactly this format's
//! shape. The core is unchanged by this lane; wiring it to this
//! codec is a follow-up.
//!
//! NOT built here (remains for the ALGO rail): keys, signing, chain
//! interaction — none built. `il-wallet-core` wiring is a follow-up,
//! not this lane.

use std::fmt;

use sha2::{Digest, Sha512_256};

// ===========================================================================
// SHA-512/256 (via the sha2 crate; proven against published vectors)
// ===========================================================================

/// SHA-512/256 hash of `data` (FIPS 180-4 SHA-512 with the SHA-512/256
/// initial values, output truncated to 32 bytes). Provided by the
/// `sha2` crate's `Sha512_256` type (sha2 0.10.9, already in the
/// workspace lock); proven by test against the published vectors for
/// the empty string and `"abc"` — the hash is verified, not assumed.
pub fn sha512_256(data: &[u8]) -> [u8; 32] {
    let digest = Sha512_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// The Algorand address checksum of a public key: the LAST 4 bytes
/// of its SHA-512/256 hash.
pub fn address_checksum(pubkey: &[u8; PUBKEY_BYTES]) -> [u8; CHECKSUM_BYTES] {
    let hash = sha512_256(pubkey);
    let mut out = [0u8; CHECKSUM_BYTES];
    out.copy_from_slice(&hash[28..32]);
    out
}

// ===========================================================================
// Base32 (RFC 4648, uppercase alphabet, no padding — in-crate)
// ===========================================================================

/// The RFC 4648 Base32 alphabet. Algorand addresses use it UPPERCASE
/// ONLY, with no `=` padding: `0`, `1`, `8`, `9`, `=` and every
/// lowercase letter are invalid characters in an address string.
/// (Deliberate duplication of `rail-xlm`'s Base32: rails stay
/// independent and share no codec crate.)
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
/// address layer above it is unaffected in practice because the
/// checksum covers the decoded bytes exactly.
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
// Algorand address: 32-byte public key + 4-byte checksum, Base32
// ===========================================================================

/// Public-key length of an Algorand account.
pub const PUBKEY_BYTES: usize = 32;
/// Checksum length: the last 4 bytes of the key's SHA-512/256 hash.
pub const CHECKSUM_BYTES: usize = 4;
/// Total decoded length of an Algorand address: 32 + 4.
pub const ADDRESS_DECODED_BYTES: usize = 36;
/// Character length of an Algorand address string.
pub const ADDRESS_CHARS: usize = 58;

/// Typed failure reasons for an Algorand address string (mirrors the
/// typed-reason classify API shape of the landed `rail-xlm` /
/// `rail-xrp` / `rail-evm` crates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// A character outside the uppercase Base32 alphabet `A-Z2-7`
    /// (includes lowercase letters, `0`, `1`, `8`, `9`, `=` padding).
    InvalidChar(char),
    /// The string does not decode to exactly 36 bytes (32 public key
    /// + 4 checksum); carries the decoded byte count.
    BadLength { decoded_bytes: usize },
    /// The trailing 4-byte checksum is not the last 4 bytes of the
    /// SHA-512/256 hash of the decoded public key.
    BadChecksum,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty address"),
            Self::InvalidChar(c) => write!(f, "invalid base32 character {c:?}"),
            Self::BadLength { decoded_bytes } => write!(
                f,
                "decoded to {decoded_bytes} bytes, expected exactly {ADDRESS_DECODED_BYTES}"
            ),
            Self::BadChecksum => write!(f, "SHA-512/256 checksum mismatch"),
        }
    }
}

/// Error type for the strict decode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Algorand address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

/// Decode an Algorand ACCOUNT address to its 32 public-key bytes.
/// The input is trimmed first (mirroring `il-wallet-core`).
/// Verification is FULL: Base32 charset (uppercase only), exactly
/// 36 decoded bytes, and the 4-byte checksum VERIFIED as the last
/// 4 bytes of the SHA-512/256 hash of the public key.
pub fn decode_pubkey(address: &str) -> Result<[u8; PUBKEY_BYTES], AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = base32_decode(a)?;
    if raw.len() != ADDRESS_DECODED_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (key, stored) = raw.split_at(PUBKEY_BYTES);
    let mut pubkey = [0u8; PUBKEY_BYTES];
    pubkey.copy_from_slice(key);
    if address_checksum(&pubkey).as_slice() != stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    Ok(pubkey)
}

/// Encode 32 public-key bytes as an Algorand account address: the
/// key + its 4-byte SHA-512/256 checksum, Base32-encoded to exactly
/// 58 characters; the exact inverse of [`decode_pubkey`].
pub fn encode_pubkey(pubkey: &[u8; PUBKEY_BYTES]) -> String {
    let mut raw = Vec::with_capacity(ADDRESS_DECODED_BYTES);
    raw.extend_from_slice(pubkey);
    raw.extend_from_slice(&address_checksum(pubkey));
    base32_encode(&raw)
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-xlm)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully verified Algorand address: charset, length AND
    /// SHA-512/256 checksum all checked.
    Valid,
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification of an Algorand address.
pub fn classify(address: &str) -> Classification {
    match decode_pubkey(address) {
        Ok(_) => Classification::Valid,
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

/// Convenience boolean: is this a fully valid Algorand address
/// (checksum verified, not shape alone)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid)
}

// ===========================================================================
// Tests — every expected string below was computed INDEPENDENTLY of
// this crate (a from-spec Python reimplementation: hashlib.new(
// 'sha512_256') + stdlib Base32, in verify-vectors.py) and
// cross-checked there before being pinned here; the zero address is
// additionally the Algorand network's well-known zero address,
// reproduced byte-for-byte by that independent computation.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The Algorand zero address: 32 zero bytes + checksum 0c74e554.
    const ZERO_ADDRESS: &str =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ";
    /// Public key bytes 0x00..=0x1F.
    const SEQ_ADDRESS: &str =
        "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP7MUPJQE";
    /// The all-0xFF public key.
    const FF_ADDRESS: &str =
        "7777777777777777777777777777777777777777777777777774MSJUVU";

    fn seq_pubkey() -> [u8; 32] {
        core::array::from_fn(|i| i as u8)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha512_256_known_vector() {
        // Published SHA-512/256 vectors (FIPS 180-4 / NIST examples),
        // reproduced independently with hashlib.new('sha512_256').
        assert_eq!(
            hex(&sha512_256(b"")),
            "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"
        );
        assert_eq!(
            hex(&sha512_256(b"abc")),
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
        );
        // The checksum is the LAST 4 bytes of that hash.
        assert_eq!(address_checksum(&[0u8; 32]), [0x0c, 0x74, 0xe5, 0x54]);
        // Deterministic and input-sensitive.
        assert_eq!(sha512_256(b"algorand"), sha512_256(b"algorand"));
        assert_ne!(sha512_256(b"algorand"), sha512_256(b"algoranD"));
    }

    #[test]
    fn algo_address_checksum_verified_and_rejects_bad() {
        // The pinned vectors verify.
        for a in [ZERO_ADDRESS, SEQ_ADDRESS, FF_ADDRESS] {
            assert!(is_valid(a), "{a}");
        }
        // The zero address with its last character altered decodes to
        // a wrong checksum (0c74e550 instead of 0c74e554): rejected
        // specifically as BadChecksum, not merely "invalid".
        let bad = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKA";
        assert_eq!(
            decode_pubkey(bad),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        assert_eq!(
            classify(bad),
            Classification::Invalid {
                reason: InvalidReason::BadChecksum
            }
        );
        // A single-character change in the key region also breaks the
        // checksum (the stored checksum no longer covers the key).
        let mut chars: Vec<char> = SEQ_ADDRESS.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        let mutated: String = chars.into_iter().collect();
        assert_eq!(
            decode_pubkey(&mutated),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        // il-wallet-core's own ALGO shape fixture — "A" x 58 — passes
        // the core's shape rule but is NOT a checksummed address.
        assert_eq!(
            decode_pubkey(&"A".repeat(58)),
            Err(AddressError(InvalidReason::BadChecksum))
        );
    }

    #[test]
    fn base32_invalid_characters_rejected() {
        // Digits 0/1/8/9, padding, lowercase and symbols are all
        // outside the RFC 4648 uppercase alphabet.
        for bad in ['0', '1', '8', '9', '=', 'a', 'z', '-', ' '] {
            let s = format!("AAA{bad}AAA");
            assert_eq!(
                base32_decode(&s),
                Err(AddressError(InvalidReason::InvalidChar(bad))),
                "{s:?}"
            );
        }
        // Lowercase is rejected at the address layer too, never
        // case-folded: the zero address lowercased is InvalidChar.
        let lower = ZERO_ADDRESS.to_lowercase();
        assert_eq!(
            decode_pubkey(&lower),
            Err(AddressError(InvalidReason::InvalidChar('a')))
        );
        assert!(!is_valid(&lower));
        // RFC 4648 section 10 vectors (padding removed) still work.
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
        assert_eq!(
            base32_decode(""),
            Err(AddressError(InvalidReason::Empty))
        );
    }

    #[test]
    fn algo_address_requires_exactly_36_decoded_bytes() {
        // 35 decoded bytes (56 chars) and 37 decoded bytes (60 chars)
        // are both BadLength carrying the true decoded count.
        let short = base32_encode(&[0u8; 35]);
        assert_eq!(short.len(), 56);
        assert_eq!(
            decode_pubkey(&short),
            Err(AddressError(InvalidReason::BadLength {
                decoded_bytes: 35
            }))
        );
        let long = base32_encode(&[0u8; 37]);
        assert_eq!(
            decode_pubkey(&long),
            Err(AddressError(InvalidReason::BadLength {
                decoded_bytes: 37
            }))
        );
        // A short string and the empty string.
        assert_eq!(
            decode_pubkey("AAAA"),
            Err(AddressError(InvalidReason::BadLength {
                decoded_bytes: 2
            }))
        );
        assert_eq!(
            decode_pubkey(""),
            Err(AddressError(InvalidReason::Empty))
        );
        assert_eq!(
            decode_pubkey("   "),
            Err(AddressError(InvalidReason::Empty))
        );
        // A 57-char string cannot even Base32-decode to whole bytes
        // (57 mod 8 = 1) and surfaces as BadLength at the codec layer.
        assert!(matches!(
            decode_pubkey(&"A".repeat(57)),
            Err(AddressError(InvalidReason::BadLength { .. }))
        ));
        // Exactly 36 bytes is the only accepted size.
        assert_eq!(base32_decode(ZERO_ADDRESS).unwrap().len(), 36);
    }

    #[test]
    fn encode_decode_pubkey_identity() {
        assert_eq!(encode_pubkey(&[0u8; 32]), ZERO_ADDRESS);
        assert_eq!(decode_pubkey(ZERO_ADDRESS).unwrap(), [0u8; 32]);
        assert_eq!(encode_pubkey(&seq_pubkey()), SEQ_ADDRESS);
        assert_eq!(decode_pubkey(SEQ_ADDRESS).unwrap(), seq_pubkey());
        assert_eq!(encode_pubkey(&[0xffu8; 32]), FF_ADDRESS);
        assert_eq!(decode_pubkey(FF_ADDRESS).unwrap(), [0xffu8; 32]);
        for a in [ZERO_ADDRESS, SEQ_ADDRESS, FF_ADDRESS] {
            assert_eq!(a.len(), ADDRESS_CHARS, "{a}");
            assert_eq!(encode_pubkey(&decode_pubkey(a).unwrap()), a, "{a}");
        }
        // Deterministic pseudo-random keys round-trip exactly.
        let mut state: u8 = 0x42;
        for _ in 0..16 {
            let mut key = [0u8; 32];
            for b in key.iter_mut() {
                state = state.wrapping_mul(37).wrapping_add(11);
                *b = state;
            }
            let addr = encode_pubkey(&key);
            assert_eq!(addr.len(), ADDRESS_CHARS);
            assert_eq!(decode_pubkey(&addr).unwrap(), key);
        }
        // Surrounding whitespace is trimmed, mirroring il-wallet-core.
        assert_eq!(
            decode_pubkey(&format!("  {ZERO_ADDRESS}  ")).unwrap(),
            [0u8; 32]
        );
    }

    #[test]
    fn classify_covers_valid_and_invalid_forms() {
        for a in [ZERO_ADDRESS, SEQ_ADDRESS, FF_ADDRESS] {
            assert_eq!(classify(a), Classification::Valid, "{a}");
            assert!(is_valid(a), "{a}");
        }
        let cases: &[(&str, InvalidReason)] = &[
            ("", InvalidReason::Empty),
            (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKA",
                InvalidReason::BadChecksum,
            ),
            (
                "aaaaqeayeAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP7MUPJQE",
                InvalidReason::InvalidChar('a'),
            ),
        ];
        for (addr, reason) in cases {
            assert_eq!(
                classify(addr),
                Classification::Invalid { reason: *reason },
                "{addr:?}"
            );
            assert!(!is_valid(addr), "{addr:?}");
        }
        // Length failures classify as BadLength with the count.
        assert_eq!(
            classify(&base32_encode(&[0u8; 35])),
            Classification::Invalid {
                reason: InvalidReason::BadLength {
                    decoded_bytes: 35
                }
            }
        );
        // Every Valid result also passes il-wallet-core's shape rule
        // (58 chars, uppercase Base32) by construction.
        for a in [ZERO_ADDRESS, SEQ_ADDRESS, FF_ADDRESS] {
            assert_eq!(a.len(), 58);
            assert!(a
                .chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)));
        }
    }
}
