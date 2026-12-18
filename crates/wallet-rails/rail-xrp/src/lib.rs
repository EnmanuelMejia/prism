//! `rail-xrp` -- XRP (XRPL) classic-address + X-address codec core
//! (pure, no I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default -- ISO 20022-aligned
//! rails** *(owner extension, order 2026-10-22 00:34)*: XRP + XLM
//! (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where supportable;
//! per-chain accounts/addresses inside the same wallet". XRP is one of
//! the two owner-named chains in that row, and the row's build column
//! names "XRPL crates" as this rail's stack. Those crates are not used
//! here: this crate builds the part that needs no external stack -- the
//! complete XRP address codec layer (classic addresses AND tagged
//! X-addresses) with REAL checksum verification, following the landed
//! `rail-evm` / `rail-xlm` pattern (typed classify API, in-module tests
//! named after behaviours, every pinned vector independently verified
//! before it was pinned). The only dependency added is `sha2` (already
//! in the workspace `Cargo.lock` at 0.10.9 and in the offline registry
//! cache; the same sourcing `rail-btc` used for its Base58Check layer).
//!
//! # Classic address format
//!
//! A classic address is Base58Check (Ripple alphabet, see below) of
//! 25 bytes = 1 version byte (`0x00`) + 20-byte AccountID + 4-byte
//! checksum. The checksum is the first 4 bytes of the double-SHA256 of
//! the version byte + AccountID, and it is VERIFIED on every decode.
//! The `0x00` version byte is a leading zero byte, which renders as
//! the alphabet's first character -- so classic addresses start `r`.
//!
//! # X-address format (XLS-5d tagged addresses)
//!
//! An X-address is Base58Check (Ripple alphabet) of 35 bytes =
//! 2 prefix bytes + 20-byte AccountID + 9 tag bytes + 4-byte checksum
//! (double-SHA256, verified on decode, same as classic). The prefix is
//! `[0x05, 0x44]` for mainnet (renders `X...`) or `[0x04, 0x93]` for
//! testnet (renders `T...`). The 9 tag bytes are, exactly per spec:
//!
//! - byte 0: the FLAG byte;
//! - flag `0`: NO tag. The remaining 8 bytes MUST all be zero; a
//!   non-zero remainder is malformed (`BadTagBytes`), not a tag;
//! - flag `1`: a 32-bit tag follows as a LITTLE-ENDIAN `u32` in bytes
//!   1..5, and bytes 5..9 are reserved and MUST be zero
//!   (`BadTagBytes` otherwise). The tag is surfaced as `u64` (the
//!   wider type the conversion APIs in the ecosystem use), but its
//!   value is always a 32-bit tag -- encoding a tag above
//!   `u32::MAX` is `TagTooLarge`;
//! - flag `>= 2`: unsupported (`BadTagFlag`) -- a future 64-bit-tag
//!   form this codec does not claim.
//!
//! # The alphabet question (vs `il-wallet-core`)
//!
//! XRPL Base58 uses the RIPPLE alphabet, in this exact order:
//! `rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`.
//! `il-wallet-core`'s `BASE58` constant is the BITCOIN alphabet string
//! (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`).
//! The relationship, stated exactly: the two strings are PERMUTATIONS
//! of the same 58 characters -- the character SETS are identical, the
//! ORDER differs completely. Consequences:
//!
//! - The core's XRP shape rule (`starts_with('r')`, 25..=35 chars,
//!   `all_in(a, BASE58)`) tests character MEMBERSHIP only, and
//!   membership in a set does not depend on order -- so, by that
//!   coincidence, its charset acceptance is the same set this codec
//!   accepts. Its shape rule is NOT wrong about which characters may
//!   appear.
//! - But the core's constant must NEVER be used as an ordered codec
//!   alphabet: Base58 digit VALUES are positions in the string, so
//!   encoding or decoding with the Bitcoin order produces entirely
//!   different bytes/strings. Any future wiring that reuses that
//!   constant as an alphabet (rather than as a set) would be wrong.
//!   This crate therefore implements the Ripple order in-crate; rails
//!   stay independent.
//!
//! What the core's shape rule accepts that this codec REJECTS:
//!
//! - any `r...` string of 25..=35 set-valid chars whose double-SHA256
//!   checksum does not match (`BadChecksum`) -- e.g. the genesis
//!   classic address with its last character altered (pinned in tests);
//! - shape-valid strings that do not decode to exactly 25 bytes
//!   (`BadLength`) or whose version byte is not `0x00` (`BadVersion`).
//!
//! Conversely the core REJECTS every X-address outright (its XRP arm
//! requires a leading `r`), while this codec accepts mainnet and
//! testnet X-addresses as first-class valid forms with their tags.
//! Nothing this codec accepts as classic fails the core's shape rule
//! (valid classic implies `r` + 25..=35 chars + set membership).
//! The core is unchanged by this lane; wiring it to this codec is a
//! follow-up.
//!
//! NOT built here (remains for the XRP rail): keys, signing, chain /
//! XRPL interaction, and destination-tag POLICY at the wallet layer
//! (when a tag is required, what a missing tag means for a payment) --
//! none built. `il-wallet-core` wiring is a follow-up, not this lane.

use sha2::{Digest, Sha256};
use std::fmt;

// ===========================================================================
// Base58 (Ripple alphabet, in-crate) + Base58Check (double-SHA256, sha2)
// ===========================================================================

/// The Ripple Base58 alphabet, in spec order. Digit value = position
/// in this string; the first character (`r`) is also the rendering of
/// a leading zero byte, which is why classic addresses (version byte
/// `0x00`) start with `r`, mainnet X-addresses with `X`, and testnet
/// X-addresses with `T`.
pub const RIPPLE_ALPHABET: &[u8; 58] =
    b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

fn base58_value(c: char) -> Option<u8> {
    RIPPLE_ALPHABET.iter().position(|&a| a as char == c).map(|p| p as u8)
}

/// Raw Base58 encoding with the Ripple alphabet (no checksum at this
/// layer). Leading zero bytes render as leading `r` characters.
pub fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new(); // little-endian digit vec
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push(RIPPLE_ALPHABET[0] as char);
    }
    for d in digits.iter().rev() {
        out.push(RIPPLE_ALPHABET[*d as usize] as char);
    }
    out
}

/// Raw Base58 decoding with the Ripple alphabet (no checksum or
/// length rule at this layer). Rejects any character outside the
/// alphabet -- note `0`, `O`, `I` and `l` are not in EITHER the Ripple
/// or the Bitcoin Base58 set.
pub fn base58_decode(s: &str) -> Result<Vec<u8>, AddressError> {
    if s.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let zeros = s.bytes().take_while(|&b| b == RIPPLE_ALPHABET[0]).count();
    let mut bytes: Vec<u8> = Vec::new(); // little-endian accumulator
    for c in s.chars() {
        let val = base58_value(c).ok_or(AddressError(InvalidReason::InvalidChar(c)))? as u32;
        let mut carry = val;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// Double-SHA256 (SHA256 of SHA256) -- the Base58Check hash.
fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Base58Check-encode a payload: payload + first 4 bytes of its
/// double-SHA256, Base58-encoded with the Ripple alphabet.
pub fn base58check_encode(payload: &[u8]) -> String {
    let checksum = sha256d(payload);
    let mut body = Vec::with_capacity(payload.len() + 4);
    body.extend_from_slice(payload);
    body.extend_from_slice(&checksum[..4]);
    base58_encode(&body)
}

/// Base58Check-decode a string, VERIFYING the 4-byte double-SHA256
/// checksum. Returns the payload (everything before the checksum).
pub fn base58check_decode(s: &str) -> Result<Vec<u8>, AddressError> {
    let raw = base58_decode(s)?;
    if raw.len() < 5 {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (payload, stored) = raw.split_at(raw.len() - 4);
    if sha256d(payload)[..4] != *stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    Ok(payload.to_vec())
}

// ===========================================================================
// Typed errors (mirrors the landed rail-evm / rail-xlm classify shape)
// ===========================================================================

/// Typed failure reasons for an XRP address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// A character outside the Ripple Base58 alphabet.
    InvalidChar(char),
    /// The string does not decode to the byte count its form
    /// requires (25 for classic, 35 for X-address); carries the
    /// decoded byte count.
    BadLength { decoded_bytes: usize },
    /// The version / prefix is not one this form allows; carries the
    /// first decoded byte (the classic version byte, or the first
    /// X-address prefix byte).
    BadVersion { version: u8 },
    /// The trailing 4-byte double-SHA256 checksum does not match the
    /// payload it covers.
    BadChecksum,
    /// An X-address tag flag byte of 2 or more (unsupported form).
    BadTagFlag { flag: u8 },
    /// An X-address whose tag bytes violate the spec layout: flag 0
    /// with a non-zero remainder, or flag 1 with non-zero reserved
    /// bytes.
    BadTagBytes,
    /// Encoding was asked for a tag above the 32-bit maximum.
    TagTooLarge { tag: u64 },
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty address"),
            Self::InvalidChar(c) => write!(f, "invalid base58 (Ripple alphabet) character {c:?}"),
            Self::BadLength { decoded_bytes } => {
                write!(f, "decoded to {decoded_bytes} bytes, expected 25 (classic) or 35 (X-address)")
            }
            Self::BadVersion { version } => {
                write!(f, "unexpected version/prefix first byte 0x{version:02X}")
            }
            Self::BadChecksum => write!(f, "Base58Check double-SHA256 checksum mismatch"),
            Self::BadTagFlag { flag } => write!(f, "unsupported X-address tag flag {flag}"),
            Self::BadTagBytes => write!(f, "X-address tag bytes violate the spec layout (non-zero remainder/reserved)"),
            Self::TagTooLarge { tag } => write!(f, "tag {tag} exceeds the 32-bit maximum 4294967295"),
        }
    }
}

/// Error type for the strict decode / encode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid XRP address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

// ===========================================================================
// Classic addresses: version 0x00 + 20-byte AccountID + 4-byte checksum
// ===========================================================================

/// Version byte of a classic account address.
pub const CLASSIC_VERSION: u8 = 0x00;
/// AccountID length in bytes.
pub const ACCOUNT_ID_BYTES: usize = 20;
/// Total decoded length of a classic address: 1 + 20 + 4.
pub const CLASSIC_DECODED_BYTES: usize = 25;

/// Encode a 20-byte AccountID as a classic address; the exact inverse
/// of [`decode_classic_address`].
pub fn encode_classic_address(account_id: &[u8; ACCOUNT_ID_BYTES]) -> String {
    let mut payload = Vec::with_capacity(1 + ACCOUNT_ID_BYTES);
    payload.push(CLASSIC_VERSION);
    payload.extend_from_slice(account_id);
    base58check_encode(&payload)
}

fn classic_from_payload(payload: &[u8]) -> Result<[u8; ACCOUNT_ID_BYTES], AddressError> {
    // `payload` here is version + AccountID (checksum already removed
    // and verified by the caller layering below).
    if payload.len() != 1 + ACCOUNT_ID_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: payload.len() + 4,
        }));
    }
    if payload[0] != CLASSIC_VERSION {
        return Err(AddressError(InvalidReason::BadVersion { version: payload[0] }));
    }
    let mut out = [0u8; ACCOUNT_ID_BYTES];
    out.copy_from_slice(&payload[1..]);
    Ok(out)
}

fn classic_from_raw(raw: &[u8]) -> Result<[u8; ACCOUNT_ID_BYTES], AddressError> {
    if raw.len() != CLASSIC_DECODED_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (payload, stored) = raw.split_at(raw.len() - 4);
    if sha256d(payload)[..4] != *stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    classic_from_payload(payload)
}

/// Decode a classic address to its 20-byte AccountID. The input is
/// trimmed first (mirroring `il-wallet-core`). Verification is FULL:
/// Ripple charset, exactly 25 decoded bytes, double-SHA256 checksum
/// VERIFIED, version byte `0x00`.
pub fn decode_classic_address(address: &str) -> Result<[u8; ACCOUNT_ID_BYTES], AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = base58_decode(a)?;
    classic_from_raw(&raw)
}

// ===========================================================================
// X-addresses (XLS-5d): prefix + AccountID + flag/tag + checksum
// ===========================================================================

/// Mainnet X-address prefix bytes (renders `X...`).
pub const X_MAINNET_PREFIX: [u8; 2] = [0x05, 0x44];
/// Testnet X-address prefix bytes (renders `T...`).
pub const X_TESTNET_PREFIX: [u8; 2] = [0x04, 0x93];
/// Total decoded length of an X-address: 2 + 20 + 9 + 4.
pub const X_DECODED_BYTES: usize = 35;
/// The largest encodable destination tag (32-bit).
pub const MAX_TAG: u64 = u32::MAX as u64;

/// The network an X-address is intended for, from its prefix bytes.
/// (Classic addresses carry no network marker.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Network {
    /// The 2 prefix bytes for this network.
    pub fn prefix(self) -> [u8; 2] {
        match self {
            Self::Mainnet => X_MAINNET_PREFIX,
            Self::Testnet => X_TESTNET_PREFIX,
        }
    }
    fn from_prefix(prefix: &[u8]) -> Option<Self> {
        if prefix == X_MAINNET_PREFIX {
            Some(Self::Mainnet)
        } else if prefix == X_TESTNET_PREFIX {
            Some(Self::Testnet)
        } else {
            None
        }
    }
    /// True for test networks (Testnet / Devnet intent).
    pub fn is_test(self) -> bool {
        matches!(self, Self::Testnet)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mainnet => write!(f, "mainnet"),
            Self::Testnet => write!(f, "testnet"),
        }
    }
}

/// A decoded X-address: the AccountID, the destination tag it packs
/// (`None` when the flag byte is 0 -- no tag; `Some(0)` is a real,
/// present tag of value 0 and is NOT the same as `None`), and the
/// network its prefix names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecodedXAddress {
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    pub tag: Option<u64>,
    pub network: Network,
}

impl DecodedXAddress {
    /// The classic address for this X-address's AccountID.
    pub fn classic_address(&self) -> String {
        encode_classic_address(&self.account_id)
    }
}

/// Encode an AccountID, optional tag and network as an X-address;
/// the exact inverse of [`decode_xaddress`]. A tag above the 32-bit
/// maximum is refused with `TagTooLarge`.
pub fn encode_xaddress(
    account_id: &[u8; ACCOUNT_ID_BYTES],
    tag: Option<u64>,
    network: Network,
) -> Result<String, AddressError> {
    if let Some(t) = tag {
        if t > MAX_TAG {
            return Err(AddressError(InvalidReason::TagTooLarge { tag: t }));
        }
    }
    let mut payload = Vec::with_capacity(2 + ACCOUNT_ID_BYTES + 9);
    payload.extend_from_slice(&network.prefix());
    payload.extend_from_slice(account_id);
    match tag {
        None => payload.extend_from_slice(&[0u8; 9]),
        Some(t) => {
            payload.push(1u8);
            payload.extend_from_slice(&(t as u32).to_le_bytes());
            payload.extend_from_slice(&[0u8; 4]);
        }
    }
    Ok(base58check_encode(&payload))
}

fn x_from_raw(raw: &[u8]) -> Result<DecodedXAddress, AddressError> {
    if raw.len() != X_DECODED_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (payload, stored) = raw.split_at(raw.len() - 4);
    if sha256d(payload)[..4] != *stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    let network = Network::from_prefix(&payload[0..2]).ok_or(AddressError(
        InvalidReason::BadVersion { version: payload[0] },
    ))?;
    let mut account_id = [0u8; ACCOUNT_ID_BYTES];
    account_id.copy_from_slice(&payload[2..22]);
    let tag_bytes = &payload[22..31];
    let flag = tag_bytes[0];
    let tag = match flag {
        0 => {
            if tag_bytes[1..] != [0u8; 8] {
                return Err(AddressError(InvalidReason::BadTagBytes));
            }
            None
        }
        1 => {
            if tag_bytes[5..] != [0u8; 4] {
                return Err(AddressError(InvalidReason::BadTagBytes));
            }
            Some(u32::from_le_bytes([tag_bytes[1], tag_bytes[2], tag_bytes[3], tag_bytes[4]]) as u64)
        }
        other => return Err(AddressError(InvalidReason::BadTagFlag { flag: other })),
    };
    Ok(DecodedXAddress { account_id, tag, network })
}

/// Decode an X-address, VERIFYING its checksum and its tag-byte
/// layout exactly per spec. See the module docs for the flag
/// semantics.
pub fn decode_xaddress(address: &str) -> Result<DecodedXAddress, AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = base58_decode(a)?;
    x_from_raw(&raw)
}

/// Convert a classic address plus an optional tag and network into
/// its X-address form.
pub fn to_x_address(
    classic: &str,
    tag: Option<u64>,
    network: Network,
) -> Result<String, AddressError> {
    let account_id = decode_classic_address(classic)?;
    encode_xaddress(&account_id, tag, network)
}

/// Convert an X-address back to its classic address, tag and network.
pub fn x_address_to_classic_address(
    x_address: &str,
) -> Result<(String, Option<u64>, Network), AddressError> {
    let decoded = decode_xaddress(x_address)?;
    Ok((decoded.classic_address(), decoded.tag, decoded.network))
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-evm)
// ===========================================================================

/// Which valid form an address string is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// A verified classic address (`r...`).
    Classic,
    /// A verified X-address, with the network and tag it packs.
    XAddress { network: Network, tag: Option<u64> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully verified address: charset, length, version/prefix AND
    /// double-SHA256 checksum all checked.
    Valid { kind: AddressKind },
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification of an XRP address string (classic
/// or X-address). The form is decided by the decoded byte count
/// (25 = classic, 35 = X-address); any other count is `BadLength`.
pub fn classify(address: &str) -> Classification {
    let a = address.trim();
    if a.is_empty() {
        return Classification::Invalid { reason: InvalidReason::Empty };
    }
    let raw = match base58_decode(a) {
        Ok(r) => r,
        Err(e) => return Classification::Invalid { reason: e.0 },
    };
    match raw.len() {
        CLASSIC_DECODED_BYTES => match classic_from_raw(&raw) {
            Ok(_) => Classification::Valid { kind: AddressKind::Classic },
            Err(e) => Classification::Invalid { reason: e.0 },
        },
        X_DECODED_BYTES => match x_from_raw(&raw) {
            Ok(d) => Classification::Valid {
                kind: AddressKind::XAddress { network: d.network, tag: d.tag },
            },
            Err(e) => Classification::Invalid { reason: e.0 },
        },
        n => Classification::Invalid {
            reason: InvalidReason::BadLength { decoded_bytes: n },
        },
    }
}

/// Convenience boolean: is this a fully valid XRP address (classic
/// or X-address, checksum verified -- not shape alone)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests -- every expected string below was computed INDEPENDENTLY of
// this crate (a from-spec Python reimplementation: Ripple-alphabet
// Base58 + hashlib double-SHA256, written from the classic and
// X-address spec layouts) and cross-checked there before being
// pinned here. The three main X-address vectors are additionally the
// PUBLISHED examples of the X-address specification /
// ripple-address-codec documentation (classic <-> X pairs, mainnet
// and testnet, with and without tags), each reproduced byte-for-byte
// by the independent Python implementation before pinning.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The genesis account (the first XRPL account), classic form.
    const GENESIS_CLASSIC: &str = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59";
    /// The genesis AccountID bytes (also published in the xrpl-rust
    /// addresscodec examples for this same classic address).
    const GENESIS_ACCT: [u8; 20] = [
        0x5e, 0x7b, 0x11, 0x25, 0x23, 0xf6, 0x8d, 0x2f, 0x5e, 0x87, 0x9d, 0xb4, 0xea, 0xc5, 0x1c,
        0x66, 0x98, 0xa6, 0x93, 0x04,
    ];
    /// Published: genesis classic, NO tag, mainnet.
    const GENESIS_X_MAINNET_NOTAG: &str = "X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ";
    /// Python-computed: genesis, NO tag, testnet.
    const GENESIS_X_TESTNET_NOTAG: &str = "T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ";
    /// Python-computed: genesis, tag 12345, mainnet.
    const GENESIS_X_MAINNET_TAG12345: &str = "X7AcgcsBL6XDcUb289X4mJ8djcdyKaHcqA3bkjhpzdaYpQr";
    /// Python-computed: genesis, tag 0 (present, value zero), mainnet.
    const GENESIS_X_MAINNET_TAG0: &str = "X7AcgcsBL6XDcUb289X4mJ8djcdyKaGYE2g3sXRpLuiwxaX";

    #[test]
    fn ripple_alphabet_base58check_round_trip() {
        // The alphabet is exactly the spec string, in spec order.
        assert_eq!(
            std::str::from_utf8(RIPPLE_ALPHABET).unwrap(),
            "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
        );
        assert_eq!(RIPPLE_ALPHABET.len(), 58);
        // Raw Base58: leading zero bytes render as the first alphabet
        // character (`r` in the Ripple order, NOT `1` as in Bitcoin).
        assert_eq!(base58_encode(&[0u8]), "r");
        assert_eq!(base58_encode(&[0u8, 0u8, 1u8]), "rrp");
        assert_eq!(base58_decode("rrp").unwrap(), vec![0u8, 0u8, 1u8]);
        assert_eq!(base58_encode(&[]), "");
        // Round-trip every byte value and assorted payloads.
        let all: Vec<u8> = (0u8..=255).collect();
        assert_eq!(base58_decode(&base58_encode(&all)).unwrap(), all);
        // Characters excluded from Base58 in any order are rejected.
        for bad in ['0', 'O', 'I', 'l'] {
            assert_eq!(
                base58_decode(&bad.to_string()),
                Err(AddressError(InvalidReason::InvalidChar(bad))),
                "{bad}"
            );
        }
        // Base58Check round-trips, and its checksum is really checked:
        // flipping the final character of an encoding breaks it.
        let payload = b"\x00genesis-payload-20by";
        let enc = base58check_encode(payload);
        assert_eq!(base58check_decode(&enc).unwrap(), payload.to_vec());
        let mut flipped = enc.clone();
        let last = flipped.pop().unwrap();
        flipped.push(if last == 'r' { 'p' } else { 'r' });
        assert_eq!(
            base58check_decode(&flipped),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        assert_eq!(base58_decode(""), Err(AddressError(InvalidReason::Empty)));
    }

    #[test]
    fn classic_address_checksum_verified_and_rejects_bad() {
        // Known vector: the genesis account, both directions.
        assert_eq!(encode_classic_address(&GENESIS_ACCT), GENESIS_CLASSIC);
        assert_eq!(decode_classic_address(GENESIS_CLASSIC).unwrap(), GENESIS_ACCT);
        // Python-computed classic strings for edge payloads.
        assert_eq!(encode_classic_address(&[0u8; 20]), "rrrrrrrrrrrrrrrrrrrrrhoLvTp");
        assert_eq!(
            decode_classic_address("rrrrrrrrrrrrrrrrrrrrrhoLvTp").unwrap(),
            [0u8; 20]
        );
        let seq: [u8; 20] = core::array::from_fn(|i| i as u8);
        assert_eq!(encode_classic_address(&seq), "rrpDp2dLMs7KyhZhg5RbReRagjWuvH7qB");
        assert_eq!(decode_classic_address("rrpDp2dLMs7KyhZhg5RbReRagjWuvH7qB").unwrap(), seq);
        assert_eq!(encode_classic_address(&[0xffu8; 20]), "rQLbzfJH5BT1FS9apRLKV3G8dWEA5njaQi");
        // Checksum VERIFIED: the genesis address with its last
        // character altered is shape-valid (il-wallet-core's shape
        // rule accepts it: `r`, 34 chars, all in the set) but fails
        // here with BadChecksum (Python-verified).
        let bad_checksum = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk58";
        assert_eq!(
            decode_classic_address(bad_checksum),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        // Version byte: a checksummed string carrying version 0x01
        // (Python-computed over the genesis AccountID) is BadVersion.
        let bad_version = "YxwvzhdpttbmU5oxRSiJufTiCzW4YdEvs";
        assert_eq!(
            decode_classic_address(bad_version),
            Err(AddressError(InvalidReason::BadVersion { version: 0x01 }))
        );
        // Length: the core-shape string `r` + `A` * 31 decodes to 24
        // bytes (Python-verified), so it is BadLength here.
        let shape_only = format!("r{}", "A".repeat(31));
        assert_eq!(
            decode_classic_address(&shape_only),
            Err(AddressError(InvalidReason::BadLength { decoded_bytes: 24 }))
        );
        assert_eq!(decode_classic_address(""), Err(AddressError(InvalidReason::Empty)));
        assert_eq!(decode_classic_address("   "), Err(AddressError(InvalidReason::Empty)));
        // Trimming mirrors the core.
        assert_eq!(
            decode_classic_address(&format!("  {GENESIS_CLASSIC}  ")).unwrap(),
            GENESIS_ACCT
        );
    }

    #[test]
    fn xaddress_published_vectors_decode_and_encode() {
        // Published classic <-> X pairs (ripple-address-codec /
        // X-address spec examples), each reproduced byte-for-byte by
        // the independent Python implementation before pinning:
        // (classic, tag, network, X-address)
        let vectors: [(&str, Option<u64>, Network, &str); 4] = [
            (GENESIS_CLASSIC, None, Network::Mainnet, GENESIS_X_MAINNET_NOTAG),
            (
                "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf",
                Some(4_294_967_295),
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV18pX8yuPT7y4xaEHi",
            ),
            (
                "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf",
                None,
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb",
            ),
            (
                "r3SVzk8ApofDJuVBPKdmbbLjWGCCXpBQ2g",
                Some(123),
                Network::Testnet,
                "T7oKJ3q7s94kDH6tpkBowhetT1JKfcfdSCmAXbS75iATyLD",
            ),
        ];
        for (classic, tag, network, x) in vectors {
            let acct = decode_classic_address(classic).unwrap();
            // Encode direction reproduces the published string.
            assert_eq!(encode_xaddress(&acct, tag, network).unwrap(), x, "{classic}");
            assert_eq!(to_x_address(classic, tag, network).unwrap(), x, "{classic}");
            // Decode direction recovers exactly the inputs.
            let d = decode_xaddress(x).unwrap();
            assert_eq!(d.account_id, acct, "{x}");
            assert_eq!(d.tag, tag, "{x}");
            assert_eq!(d.network, network, "{x}");
            assert_eq!(d.classic_address(), classic, "{x}");
            assert_eq!(
                x_address_to_classic_address(x).unwrap(),
                (classic.to_string(), tag, network),
                "{x}"
            );
            // Mainnet renders X..., testnet renders T...
            assert_eq!(x.starts_with('X'), network == Network::Mainnet, "{x}");
            assert_eq!(x.starts_with('T'), network == Network::Testnet, "{x}");
        }
    }

    #[test]
    fn xaddress_tag_flag_semantics() {
        // Flag 0 = NO tag: tag is None (absent), not Some(0).
        let d = decode_xaddress(GENESIS_X_MAINNET_NOTAG).unwrap();
        assert_eq!(d.tag, None);
        assert_eq!(d.network, Network::Mainnet);
        // Flag 1 with value 0 = a PRESENT tag of zero: Some(0), a
        // different encoding and a different meaning from None.
        let d0 = decode_xaddress(GENESIS_X_MAINNET_TAG0).unwrap();
        assert_eq!(d0.tag, Some(0));
        assert_ne!(GENESIS_X_MAINNET_TAG0, GENESIS_X_MAINNET_NOTAG);
        assert_eq!(
            encode_xaddress(&GENESIS_ACCT, Some(0), Network::Mainnet).unwrap(),
            GENESIS_X_MAINNET_TAG0
        );
        // Flag 1 carries a 32-bit LITTLE-ENDIAN tag (12345 pinned).
        let d = decode_xaddress(GENESIS_X_MAINNET_TAG12345).unwrap();
        assert_eq!(d.tag, Some(12345));
        // Tag above the 32-bit maximum cannot be encoded.
        assert_eq!(
            encode_xaddress(&GENESIS_ACCT, Some(4_294_967_296), Network::Mainnet),
            Err(AddressError(InvalidReason::TagTooLarge { tag: 4_294_967_296 }))
        );
        assert!(encode_xaddress(&GENESIS_ACCT, Some(MAX_TAG), Network::Mainnet).is_ok());
        // Flag >= 2 is unsupported, even with a valid checksum
        // (Python-computed string over the genesis AccountID).
        assert_eq!(
            decode_xaddress("X7AcgcsBL6XDcUb289X4mJ8djcdyKaM4S13jjfFywqGyHZn"),
            Err(AddressError(InvalidReason::BadTagFlag { flag: 2 }))
        );
        // Flag 0 with a non-zero remainder is malformed (Python-
        // computed, valid checksum).
        assert_eq!(
            decode_xaddress("X7AcgcsBL6XDcUb289X4mJ8djcdyKaBj989XiiqUk5erupz"),
            Err(AddressError(InvalidReason::BadTagBytes))
        );
        // Flag 1 with non-zero reserved bytes is malformed (Python-
        // computed, valid checksum, tag 7).
        assert_eq!(
            decode_xaddress("X7AcgcsBL6XDcUb289X4mJ8djcdyKaGCuxUJYpDupP3Si77"),
            Err(AddressError(InvalidReason::BadTagBytes))
        );
        // Unknown prefix (Python-computed [0x05, 0x45], valid
        // checksum) is BadVersion naming the first prefix byte.
        assert_eq!(
            decode_xaddress("XWECTgvEH9aTgyKbtcTXgkgwNx9AjFvRL4RKQ3ERLNurGL4"),
            Err(AddressError(InvalidReason::BadVersion { version: 0x05 }))
        );
        // A classic address is not an X-address (25 != 35 bytes).
        assert_eq!(
            decode_xaddress(GENESIS_CLASSIC),
            Err(AddressError(InvalidReason::BadLength { decoded_bytes: 25 }))
        );
        // ...and an X-address is not a classic address.
        assert_eq!(
            decode_classic_address(GENESIS_X_MAINNET_NOTAG),
            Err(AddressError(InvalidReason::BadLength { decoded_bytes: 35 }))
        );
    }

    #[test]
    fn classic_to_x_address_conversion_identity() {
        // classic -> X -> classic is the identity on the AccountID,
        // for both networks and for absent / zero / maximal tags.
        for (tag, network, x) in [
            (None, Network::Mainnet, GENESIS_X_MAINNET_NOTAG),
            (None, Network::Testnet, GENESIS_X_TESTNET_NOTAG),
            (Some(12345), Network::Mainnet, GENESIS_X_MAINNET_TAG12345),
            (Some(0), Network::Mainnet, GENESIS_X_MAINNET_TAG0),
        ] {
            let converted = to_x_address(GENESIS_CLASSIC, tag, network).unwrap();
            assert_eq!(converted, x);
            let (back, back_tag, back_network) = x_address_to_classic_address(&converted).unwrap();
            assert_eq!(back, GENESIS_CLASSIC);
            assert_eq!(back_tag, tag);
            assert_eq!(back_network, network);
            assert_eq!(decode_xaddress(&converted).unwrap().account_id, GENESIS_ACCT);
        }
        // Conversion refuses a bad classic address and a too-big tag
        // instead of laundering them into an X-address.
        assert_eq!(
            to_x_address("r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk58", None, Network::Mainnet),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        assert_eq!(
            to_x_address(GENESIS_CLASSIC, Some(u64::MAX), Network::Mainnet),
            Err(AddressError(InvalidReason::TagTooLarge { tag: u64::MAX }))
        );
    }

    #[test]
    fn classify_covers_classic_xaddress_and_invalid_forms() {
        // Valid forms, with their kinds.
        assert_eq!(
            classify(GENESIS_CLASSIC),
            Classification::Valid { kind: AddressKind::Classic }
        );
        assert_eq!(
            classify(GENESIS_X_MAINNET_NOTAG),
            Classification::Valid {
                kind: AddressKind::XAddress { network: Network::Mainnet, tag: None }
            }
        );
        assert_eq!(
            classify(GENESIS_X_TESTNET_NOTAG),
            Classification::Valid {
                kind: AddressKind::XAddress { network: Network::Testnet, tag: None }
            }
        );
        assert_eq!(
            classify("T7oKJ3q7s94kDH6tpkBowhetT1JKfcfdSCmAXbS75iATyLD"),
            Classification::Valid {
                kind: AddressKind::XAddress { network: Network::Testnet, tag: Some(123) }
            }
        );
        assert!(is_valid(GENESIS_CLASSIC));
        assert!(is_valid(GENESIS_X_MAINNET_TAG12345));
        // Invalid forms, each with its typed reason.
        assert_eq!(classify(""), Classification::Invalid { reason: InvalidReason::Empty });
        assert_eq!(
            classify("r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk50"),
            Classification::Invalid { reason: InvalidReason::InvalidChar('0') }
        );
        assert_eq!(
            classify("r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk58"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify("YxwvzhdpttbmU5oxRSiJufTiCzW4YdEvs"),
            Classification::Invalid { reason: InvalidReason::BadVersion { version: 0x01 } }
        );
        assert_eq!(
            classify("rABC"),
            Classification::Invalid {
                reason: InvalidReason::BadLength { decoded_bytes: 4 }
            }
        );
        assert_eq!(
            classify("X7AcgcsBL6XDcUb289X4mJ8djcdyKaM4S13jjfFywqGyHZn"),
            Classification::Invalid { reason: InvalidReason::BadTagFlag { flag: 2 } }
        );
        // The core's invalid fixture for XRP (an `x...` string) is
        // invalid here too -- as an invalid character (`x` IS in the
        // alphabet; the string decodes short), so check what it
        // actually yields rather than assuming: its first char `x`
        // is a valid Ripple character, so this is a length failure
        // after decoding, not a charset failure.
        assert!(matches!(
            classify("x9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"),
            Classification::Invalid { .. }
        ));
        assert!(!is_valid("x9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"));
        assert!(!is_valid("not-an-address"));
    }
}
