//! `rail-btc` — Bitcoin address codec core (pure, no I/O, no network).
//!
//! Charter: "Wallet rail adapter: Bitcoin on BDK. Parity floor W-1..W-6."
//! BDK is not resolvable in this offline environment, so this crate builds
//! the part that needs no external wallet crate: the complete address codec
//! layer with REAL checksum verification — Base58Check (double-SHA256),
//! Bech32 (BIP-173) and Bech32m (BIP-350), the segwit address layer on top
//! of them, and a full-validation [`classify`] API.
//!
//! Relationship to `il-wallet-core`: the core now CONSUMES this codec
//! for BTC. In `validate_address_for_rail`, the `Rail::Btc` arm delegates
//! to [`classify`] — full validation, not shape-only: every address the
//! core accepts as a BTC destination has passed this codec's verified
//! checksum, known version byte / witness version, and rule-checked
//! program length, and a codec `Invalid` maps to the core's
//! `InvalidAddress` carrying the codec's reason.
//!
//! Layering on top of the codec, the core adds its own documented
//! mainnet-only / supported-kind POLICY. This codec itself stays
//! network-agnostic — it classifies testnet, regtest, and future witness
//! versions on their cryptographic merits — and that separation is
//! deliberate: policy lives at the core layer, not in the codec. The
//! codec-vs-core divergence list is therefore exactly the core's policy
//! rejections, and nothing else:
//!
//! - codec-valid testnet or regtest addresses (any kind) are REJECTED
//!   by the core: it is mainnet-only;
//! - codec-valid segwit addresses with an unknown HRP (`network: None`,
//!   so mainnet cannot be established) are REJECTED by the core;
//! - codec-valid future witness versions (v2..=16, `OtherSegwit`) are
//!   REJECTED by the core as unsupported destination kinds, until the
//!   core can actually spend to them.
//!
//! Otherwise codec and core agree: a codec-valid mainnet address of a
//! supported kind (P2PKH, P2SH, segwit v0, taproot) is accepted by the
//! core, and anything this codec rejects is rejected by the core too.
//!
//! SHA-256 sourcing: the `sha2` crate (0.10.9, already in the workspace
//! `Cargo.lock` via other crates and present in the offline registry
//! cache). No in-crate SHA-256 reimplementation was needed.
//!
//! NOT built here (remains for W-1..W-6): BDK wallets/keys/seeds (W-1/W-2),
//! signing, chain sync, Bitcoin-via-Email (W-3), address-rotation policy
//! (W-4), encrypted metadata / account protection (W-5), on-ramp (W-6).

use std::fmt;

use sha2::{Digest, Sha256};

// ===========================================================================
// SHA-256 helpers
// ===========================================================================

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

// ===========================================================================
// Networks
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    /// Testnet and signet share the `tb` HRP and the 0x6f/0xc4 version
    /// bytes; they are indistinguishable from an address alone.
    Testnet,
    /// Regtest: HRP `bcrt` (base58 version bytes are the testnet ones).
    Regtest,
}

// ===========================================================================
// Base58 + Base58Check
// ===========================================================================

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base58CheckError {
    InvalidChar(char),
    InvalidLength,
    BadChecksum,
    /// Version byte is not one of the four recognised address versions.
    BadVersion(u8),
    Empty,
}

impl fmt::Display for Base58CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChar(c) => write!(f, "invalid base58 character {c:?}"),
            Self::InvalidLength => write!(f, "invalid base58check length"),
            Self::BadChecksum => write!(f, "base58check checksum mismatch"),
            Self::BadVersion(v) => write!(f, "unrecognised address version byte 0x{v:02x}"),
            Self::Empty => write!(f, "empty base58 string"),
        }
    }
}
impl std::error::Error for Base58CheckError {}

/// Raw Base58 encoding (no checksum). Leading zero bytes become '1's.
pub fn base58_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Convert big-endian bytes to base58 digits (little-endian digit vec).
    let mut digits: Vec<u8> = Vec::new();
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
        out.push('1');
    }
    for d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[*d as usize] as char);
    }
    out
}

/// Raw Base58 decoding (no checksum verification).
pub fn base58_decode(s: &str) -> Result<Vec<u8>, Base58CheckError> {
    if s.is_empty() {
        return Err(Base58CheckError::Empty);
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::new(); // little-endian accumulator
    for c in s.chars() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&a| a as char == c)
            .ok_or(Base58CheckError::InvalidChar(c))? as u32;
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

/// Base58Check encode: `version || payload || first4(double_sha256(version||payload))`.
pub fn base58check_encode(version: u8, payload: &[u8]) -> String {
    let mut body = Vec::with_capacity(1 + payload.len() + 4);
    body.push(version);
    body.extend_from_slice(payload);
    let checksum = double_sha256(&body);
    body.extend_from_slice(&checksum[..4]);
    base58_encode(&body)
}

/// Base58Check decode with the checksum VERIFIED.
/// Returns `(version, payload)`. Any payload length is accepted at this
/// generic layer (checksum is over whatever precedes it); the address
/// layer additionally enforces the 20-byte hash length.
pub fn base58check_decode(s: &str) -> Result<(u8, Vec<u8>), Base58CheckError> {
    let raw = base58_decode(s)?;
    if raw.len() < 5 {
        return Err(Base58CheckError::InvalidLength);
    }
    let (body, check) = raw.split_at(raw.len() - 4);
    let expected = double_sha256(body);
    if check != &expected[..4] {
        return Err(Base58CheckError::BadChecksum);
    }
    Ok((body[0], body[1..].to_vec()))
}

/// Recognised address version bytes.
pub fn version_class(version: u8) -> Option<(AddressKind, Network)> {
    match version {
        0x00 => Some((AddressKind::P2pkh, Network::Mainnet)),
        0x05 => Some((AddressKind::P2sh, Network::Mainnet)),
        0x6f => Some((AddressKind::P2pkh, Network::Testnet)),
        0xc4 => Some((AddressKind::P2sh, Network::Testnet)),
        _ => None,
    }
}

/// A fully decoded legacy (Base58Check) address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyAddress {
    pub version: u8,
    pub hash160: [u8; 20],
    pub kind: AddressKind,
    pub network: Network,
}

/// Decode a legacy address: Base58Check checksum verified, payload must
/// be exactly 20 bytes, version must be a recognised address version.
pub fn decode_legacy_address(s: &str) -> Result<LegacyAddress, Base58CheckError> {
    let (version, payload) = base58check_decode(s)?;
    if payload.len() != 20 {
        return Err(Base58CheckError::InvalidLength);
    }
    let (kind, network) = version_class(version).ok_or(Base58CheckError::BadVersion(version))?;
    let mut hash160 = [0u8; 20];
    hash160.copy_from_slice(&payload);
    Ok(LegacyAddress { version, hash160, kind, network })
}

// ===========================================================================
// Bech32 (BIP-173) + Bech32m (BIP-350)
// ===========================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CONST: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    Bech32,
    Bech32m,
}

impl Variant {
    fn checksum_const(self) -> u32 {
        match self {
            Variant::Bech32 => BECH32_CONST,
            Variant::Bech32m => BECH32M_CONST,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bech32Error {
    InvalidChar(char),
    InvalidLength,
    MixedCase,
    MissingSeparator,
    EmptyHrp,
    BadChecksum,
    /// Checksum is valid but for the wrong variant for the witness version.
    WrongVariant { expected: Variant, found: Variant },
    InvalidWitnessVersion(u8),
    InvalidProgramLength { version: u8, len: usize },
    InvalidPadding,
    InvalidDataValue(u8),
}

impl fmt::Display for Bech32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChar(c) => write!(f, "invalid bech32 character {c:?}"),
            Self::InvalidLength => write!(f, "invalid bech32 length"),
            Self::MixedCase => write!(f, "bech32 string mixes upper and lower case"),
            Self::MissingSeparator => write!(f, "bech32 string has no '1' separator"),
            Self::EmptyHrp => write!(f, "bech32 human-readable part is empty"),
            Self::BadChecksum => write!(f, "bech32 checksum mismatch"),
            Self::WrongVariant { expected, found } => {
                write!(f, "wrong checksum variant: expected {expected:?}, found {found:?}")
            }
            Self::InvalidWitnessVersion(v) => write!(f, "invalid witness version {v}"),
            Self::InvalidProgramLength { version, len } => {
                write!(f, "invalid witness program length {len} for version {version}")
            }
            Self::InvalidPadding => write!(f, "invalid convertbits padding"),
            Self::InvalidDataValue(v) => write!(f, "invalid 5-bit data value {v}"),
        }
    }
}
impl std::error::Error for Bech32Error {}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ (v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    out.push(0);
    out.extend(hrp.bytes().map(|b| b & 31));
    out
}

fn bech32_create_checksum(hrp: &str, data: &[u8], variant: Variant) -> Vec<u8> {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; 6]);
    let polymod = bech32_polymod(&values) ^ variant.checksum_const();
    (0..6).map(|i| ((polymod >> (5 * (5 - i))) & 31) as u8).collect()
}

/// Bech32/Bech32m encode from 5-bit data values.
pub fn bech32_encode(hrp: &str, data: &[u8], variant: Variant) -> Result<String, Bech32Error> {
    if hrp.is_empty() {
        return Err(Bech32Error::EmptyHrp);
    }
    if hrp.chars().any(|c| !(33..=126).contains(&(c as u32))) {
        return Err(Bech32Error::InvalidChar(hrp.chars().next().unwrap()));
    }
    let hrp = hrp.to_ascii_lowercase();
    for &d in data {
        if d > 31 {
            return Err(Bech32Error::InvalidDataValue(d));
        }
    }
    let checksum = bech32_create_checksum(&hrp, data, variant);
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(&hrp);
    out.push('1');
    for &d in data.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    Ok(out)
}

/// Bech32/Bech32m decode: returns `(hrp, data_without_checksum, variant)`.
/// The variant is determined by the verified polymod constant, so a bad
/// checksum and a wrong-variant checksum are distinguishable downstream.
pub fn bech32_decode(s: &str) -> Result<(String, Vec<u8>, Variant), Bech32Error> {
    if s.len() < 8 || s.len() > 90 {
        // BIP-173 overall length limit for segwit addresses is 90; the raw
        // bech32 layer enforces it (addresses are this layer's purpose).
        return Err(Bech32Error::InvalidLength);
    }
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(Bech32Error::MixedCase);
    }
    for c in s.chars() {
        if !(33..=126).contains(&(c as u32)) {
            return Err(Bech32Error::InvalidChar(c));
        }
    }
    let lower = s.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or(Bech32Error::MissingSeparator)?;
    if pos == 0 {
        return Err(Bech32Error::EmptyHrp);
    }
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    if data_part.len() < 6 {
        return Err(Bech32Error::InvalidLength);
    }
    let mut data: Vec<u8> = Vec::with_capacity(data_part.len());
    for c in data_part.chars() {
        let v = BECH32_CHARSET
            .iter()
            .position(|&a| a as char == c)
            .ok_or(Bech32Error::InvalidChar(c))? as u8;
        data.push(v);
    }
    let mut check_values = hrp_expand(hrp);
    check_values.extend_from_slice(&data);
    let polymod = bech32_polymod(&check_values);
    let variant = if polymod == BECH32_CONST {
        Variant::Bech32
    } else if polymod == BECH32M_CONST {
        Variant::Bech32m
    } else {
        return Err(Bech32Error::BadChecksum);
    };
    data.truncate(data.len() - 6);
    Ok((hrp.to_string(), data, variant))
}

/// Convert between bit widths (BIP-173 reference `convertbits`).
/// With `pad = true` (encoding) leftover bits are zero-padded; with
/// `pad = false` (decoding) non-zero or excessive padding is rejected.
pub fn convertbits(
    data: &[u8],
    from: u32,
    to: u32,
    pad: bool,
) -> Result<Vec<u8>, Bech32Error> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret: Vec<u8> = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    let max_acc: u32 = (1 << (from + to - 1)) - 1;
    for &value in data {
        let v = value as u32;
        if (v >> from) != 0 {
            return Err(Bech32Error::InvalidDataValue(value));
        }
        acc = ((acc << from) | v) & max_acc;
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(Bech32Error::InvalidPadding);
    }
    Ok(ret)
}

// ===========================================================================
// Segwit address layer (BIP-173 + BIP-350)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegwitAddress {
    pub hrp: String,
    pub witness_version: u8,
    pub program: Vec<u8>,
    pub network: Option<Network>,
}

pub fn network_for_hrp(hrp: &str) -> Option<Network> {
    match hrp {
        "bc" => Some(Network::Mainnet),
        "tb" => Some(Network::Testnet), // testnet + signet share "tb"
        "bcrt" => Some(Network::Regtest),
        _ => None,
    }
}

pub fn hrp_for_network(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "bc",
        Network::Testnet => "tb",
        Network::Regtest => "bcrt",
    }
}

fn expected_variant(version: u8) -> Variant {
    if version == 0 {
        Variant::Bech32
    } else {
        Variant::Bech32m
    }
}

fn check_program(version: u8, program: &[u8]) -> Result<(), Bech32Error> {
    let len = program.len();
    let ok = match version {
        0 => len == 20 || len == 32,
        1 => len == 32,
        2..=16 => (2..=40).contains(&len),
        _ => false,
    };
    if version > 16 {
        return Err(Bech32Error::InvalidWitnessVersion(version));
    }
    if !ok || !(2..=40).contains(&len) {
        return Err(Bech32Error::InvalidProgramLength { version, len });
    }
    Ok(())
}

/// Decode a segwit (bech32/bech32m) address with ALL BIP-173/BIP-350
/// rules enforced: checksum verified, variant matched to the witness
/// version, version and program-length rules checked.
pub fn decode_address(s: &str) -> Result<SegwitAddress, Bech32Error> {
    let (hrp, data, variant) = bech32_decode(s)?;
    if data.is_empty() {
        return Err(Bech32Error::InvalidLength);
    }
    let version = data[0];
    if version > 16 {
        return Err(Bech32Error::InvalidWitnessVersion(version));
    }
    let expected = expected_variant(version);
    if variant != expected {
        return Err(Bech32Error::WrongVariant { expected, found: variant });
    }
    let program = convertbits(&data[1..], 5, 8, false)?;
    check_program(version, &program)?;
    Ok(SegwitAddress {
        network: network_for_hrp(&hrp),
        hrp,
        witness_version: version,
        program,
    })
}

/// Encode a segwit address; the inverse of [`decode_address`]. The
/// checksum variant is chosen from the witness version (0 → Bech32,
/// 1..=16 → Bech32m) and the same program rules are enforced.
pub fn encode_address(
    hrp: &str,
    witness_version: u8,
    program: &[u8],
) -> Result<String, Bech32Error> {
    if witness_version > 16 {
        return Err(Bech32Error::InvalidWitnessVersion(witness_version));
    }
    check_program(witness_version, program)?;
    let mut data = vec![witness_version];
    data.extend(convertbits(program, 8, 5, true)?);
    bech32_encode(hrp, &data, expected_variant(witness_version))
}

// ===========================================================================
// Classification API (for il-wallet-core consumption)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressKind {
    P2pkh,
    P2sh,
    SegwitV0,
    Taproot,
    OtherSegwit { version: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Valid {
        kind: AddressKind,
        network: Option<Network>,
    },
    Invalid {
        reason: String,
    },
}

/// Fully-validating classification: checksums verified, versions and
/// program rules enforced. Unknown-HRP segwit addresses decode as
/// `Valid` with `network: None` if all cryptographic rules pass (the HRP
/// is not a checksum input failure); legacy addresses with unknown
/// version bytes are `Invalid`.
pub fn classify(address: &str) -> Classification {
    let a = address.trim();
    if a.is_empty() {
        return Classification::Invalid { reason: "empty address".to_string() };
    }
    // Segwit path: contains a '1' separator with a plausible HRP and the
    // data part is bech32-charset shaped. Route by attempting segwit
    // decode when the string looks bech32-ish (all data after the last
    // '1' in the bech32 charset); otherwise fall through to base58.
    let lower = a.to_ascii_lowercase();
    // Bech32 strings are single-case; a mixed-case string containing '1'
    // (e.g. a testnet base58 address) must NOT be routed here.
    let uniform_case = !a.chars().any(|c| c.is_ascii_lowercase())
        || !a.chars().any(|c| c.is_ascii_uppercase());
    let looks_segwit = uniform_case && lower.rfind('1').map(|pos| {
        pos > 0
            && lower[pos + 1..]
                .chars()
                .all(|c| BECH32_CHARSET.contains(&(c as u8)))
            && lower[..pos].chars().all(|c| c.is_ascii_alphanumeric())
    }).unwrap_or(false);
    if looks_segwit {
        return match decode_address(a) {
            Ok(sa) => {
                let kind = match sa.witness_version {
                    0 => AddressKind::SegwitV0,
                    1 => AddressKind::Taproot,
                    v => AddressKind::OtherSegwit { version: v },
                };
                Classification::Valid { kind, network: sa.network }
            }
            Err(e) => Classification::Invalid { reason: e.to_string() },
        };
    }
    match decode_legacy_address(a) {
        Ok(la) => Classification::Valid { kind: la.kind, network: Some(la.network) },
        Err(e) => Classification::Invalid { reason: e.to_string() },
    }
}

/// Convenience boolean: is this a fully valid BTC address?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests — vectors are the PUBLISHED BIP-173 / BIP-350 examples and
// well-known Base58Check examples, cited per test.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn base58check_round_trip_and_checksum_verified() {
        // Well-known example: genesis-block coinbase address
        // 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, version 0x00, hash160 below.
        let hash = hex_bytes("62e907b15cbf27d5425399ebf6f0fb50ebb88f18");
        let encoded = base58check_encode(0x00, &hash);
        assert_eq!(encoded, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        let (version, payload) = base58check_decode(&encoded).unwrap();
        assert_eq!(version, 0x00);
        assert_eq!(payload, hash);
        // Round-trip every recognised version.
        for v in [0x00u8, 0x05, 0x6f, 0xc4] {
            let s = base58check_encode(v, &hash);
            assert_eq!(base58check_decode(&s).unwrap(), (v, hash.clone()));
            let la = decode_legacy_address(&s).unwrap();
            assert_eq!(la.version, v);
            assert_eq!(la.hash160.as_slice(), hash.as_slice());
        }
        // Known P2SH mainnet example.
        let la = decode_legacy_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap();
        assert_eq!(la.kind, AddressKind::P2sh);
        assert_eq!(la.network, Network::Mainnet);
        // Raw base58 round-trip incl. leading zeros.
        assert_eq!(base58_encode(&[0, 0, 1]), "112");
        assert_eq!(base58_decode("112").unwrap(), vec![0, 0, 1]);
    }

    #[test]
    fn base58check_rejects_bad_checksum_and_version() {
        // Last character altered -> checksum must fail.
        assert_eq!(
            base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            Err(Base58CheckError::BadChecksum)
        );
        // '0' and 'O' are not in the base58 alphabet.
        assert!(matches!(
            base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0"),
            Err(Base58CheckError::InvalidChar('0'))
        ));
        // Valid checksum but an unrecognised version byte -> BadVersion
        // at the address layer.
        let hash = hex_bytes("62e907b15cbf27d5425399ebf6f0fb50ebb88f18");
        let weird = base58check_encode(0x42, &hash);
        assert_eq!(
            decode_legacy_address(&weird),
            Err(Base58CheckError::BadVersion(0x42))
        );
        // Wrong payload length at the address layer.
        let short = base58check_encode(0x00, &[1, 2, 3]);
        assert_eq!(
            decode_legacy_address(&short),
            Err(Base58CheckError::InvalidLength)
        );
        assert_eq!(base58check_decode("1"), Err(Base58CheckError::InvalidLength));
        assert_eq!(base58_decode(""), Err(Base58CheckError::Empty));
    }

    #[test]
    fn bech32_bip173_valid_vectors_decode() {
        // BIP-173 published valid segwit addresses.
        let v0 = decode_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        assert_eq!(v0.hrp, "bc");
        assert_eq!(v0.witness_version, 0);
        assert_eq!(v0.program, hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6"));
        assert_eq!(v0.network, Some(Network::Mainnet));
        // All-uppercase form is equally valid (BIP-173).
        let upper = decode_address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap();
        assert_eq!(upper, v0);
        // BIP-173 testnet v0 example (32-byte program).
        let tb = decode_address("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7").unwrap();
        assert_eq!(tb.witness_version, 0);
        assert_eq!(tb.program.len(), 32);
        assert_eq!(tb.network, Some(Network::Testnet));
        // BIP-173-era future-version examples, as re-read under BIP-350:
        // bc1sw50qa3jx3s (v16, 2-byte program) carries a bech32 checksum
        // (raw layer verifies; segwit layer rejects the variant — see the
        // taproot-variant test), while bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs
        // (v2, 16-byte program) carries a bech32m checksum and is a fully
        // valid BIP-350 segwit address.
        let (hrp, _d, variant) = bech32_decode("bc1sw50qa3jx3s").unwrap();
        assert_eq!((hrp.as_str(), variant), ("bc", Variant::Bech32));
        let v2 = decode_address("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs").unwrap();
        assert_eq!(v2.witness_version, 2);
        assert_eq!(v2.program.len(), 16);
    }

    #[test]
    fn bech32_bip173_invalid_vectors_rejected() {
        // BIP-173 published invalid segwit addresses / bech32 strings.
        let invalid = [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty", // bad checksum
            "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", // mixed case
            "x1b4n0q5v",                                  // invalid data char 'b'
            "li1dgmt3",                                   // checksum too short
            "A1G7SGD8",                                   // invalid checksum
            "1pzry9x0s0muk",                              // empty HRP
            "pzry9x0s0muk",                               // no separator
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3to", // invalid char 'o'
        ];
        for s in invalid {
            assert!(bech32_decode(s).is_err(), "BIP-173 invalid vector must fail: {s}");
            assert_eq!(
                classify(s),
                match classify(s) {
                    c @ Classification::Invalid { .. } => c,
                    other => panic!("{s} classified {other:?}"),
                }
            );
        }
        // BIP-173 lists tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty as an
        // invalid *segwit* address: its bech32 checksum IS valid for HRP
        // "tc", but "tc" is not a Bitcoin network HRP, so it maps to no
        // network (and is never a mainnet/testnet address).
        let tc = decode_address("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty").unwrap();
        assert_eq!(tc.network, None);
        // Segwit-layer invalid: a v0 payload with a 16-byte program and a
        // valid checksum still fails the program-length rule.
        let mut d = vec![0u8];
        d.extend(convertbits(&[1u8; 16], 8, 5, true).unwrap());
        let bad_len = bech32_encode("bc", &d, Variant::Bech32).unwrap();
        assert!(matches!(
            decode_address(&bad_len),
            Err(Bech32Error::InvalidProgramLength { version: 0, len: 16 })
        ));
    }

    #[test]
    fn taproot_bech32m_variant_enforced() {
        // BIP-350 published valid taproot (v1, bech32m) address.
        let tap = decode_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0").unwrap();
        assert_eq!(tap.witness_version, 1);
        assert_eq!(tap.program.len(), 32);
        assert_eq!(classify("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
                   Classification::Valid { kind: AddressKind::Taproot, network: Some(Network::Mainnet) });
        // The same v1 payload encoded with the WRONG variant (bech32)
        // has a valid bech32 checksum but MUST fail the segwit layer.
        let mut data = vec![1u8];
        data.extend(convertbits(&tap.program, 8, 5, true).unwrap());
        let wrong = bech32_encode("bc", &data, Variant::Bech32).unwrap();
        assert_eq!(
            decode_address(&wrong),
            Err(Bech32Error::WrongVariant { expected: Variant::Bech32m, found: Variant::Bech32 })
        );
        // And a v0 payload encoded as bech32m must fail symmetrically.
        let prog20 = hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6");
        let mut data0 = vec![0u8];
        data0.extend(convertbits(&prog20, 8, 5, true).unwrap());
        let wrong0 = bech32_encode("bc", &data0, Variant::Bech32m).unwrap();
        assert_eq!(
            decode_address(&wrong0),
            Err(Bech32Error::WrongVariant { expected: Variant::Bech32, found: Variant::Bech32m })
        );
        // BIP-173-era future-version strings (bech32) are wrong-variant
        // under BIP-350 segwit rules.
        assert!(matches!(
            decode_address("bc1sw50qa3jx3s"),
            Err(Bech32Error::WrongVariant { .. })
        ));
    }

    #[test]
    fn segwit_program_length_rules() {
        // v0: exactly 20 or 32.
        assert!(encode_address("bc", 0, &[0u8; 20]).is_ok());
        assert!(encode_address("bc", 0, &[0u8; 32]).is_ok());
        assert!(matches!(
            encode_address("bc", 0, &[0u8; 21]),
            Err(Bech32Error::InvalidProgramLength { version: 0, len: 21 })
        ));
        assert!(matches!(
            encode_address("bc", 0, &[0u8; 2]),
            Err(Bech32Error::InvalidProgramLength { .. })
        ));
        // v1 (taproot): exactly 32.
        assert!(encode_address("bc", 1, &[0u8; 32]).is_ok());
        assert!(matches!(
            encode_address("bc", 1, &[0u8; 20]),
            Err(Bech32Error::InvalidProgramLength { version: 1, len: 20 })
        ));
        // Other versions: 2..=40 bytes.
        assert!(encode_address("bc", 2, &[0u8; 2]).is_ok());
        assert!(encode_address("bc", 16, &[0u8; 40]).is_ok());
        assert!(matches!(
            encode_address("bc", 2, &[0u8; 41]),
            Err(Bech32Error::InvalidProgramLength { .. })
        ));
        assert!(matches!(
            encode_address("bc", 2, &[0u8; 1]),
            Err(Bech32Error::InvalidProgramLength { .. })
        ));
        // Version above 16 is not a witness version.
        assert!(matches!(
            encode_address("bc", 17, &[0u8; 32]),
            Err(Bech32Error::InvalidWitnessVersion(17))
        ));
    }

    #[test]
    fn classify_covers_all_kinds_and_networks() {
        let cases: &[(&str, Classification)] = &[
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
             Classification::Valid { kind: AddressKind::P2pkh, network: Some(Network::Mainnet) }),
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
             Classification::Valid { kind: AddressKind::P2sh, network: Some(Network::Mainnet) }),
            ("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
             Classification::Valid { kind: AddressKind::P2pkh, network: Some(Network::Testnet) }),
            // (testnet P2SH case is constructed below the table: no
            // published example string was used unverified.)
            ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
             Classification::Valid { kind: AddressKind::SegwitV0, network: Some(Network::Mainnet) }),
            ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
             Classification::Valid { kind: AddressKind::SegwitV0, network: Some(Network::Testnet) }),
            ("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
             Classification::Valid { kind: AddressKind::Taproot, network: Some(Network::Mainnet) }),
        ];
        for (addr, expected) in cases {
            assert_eq!(&classify(addr), expected, "{addr}");
            assert!(is_valid(addr));
        }
        // Testnet P2SH (version 0xc4), constructed from the genesis
        // hash160 via this crate's encoder and classified back.
        let tpsh = base58check_encode(0xc4, &hex_bytes("62e907b15cbf27d5425399ebf6f0fb50ebb88f18"));
        assert_eq!(classify(&tpsh), Classification::Valid { kind: AddressKind::P2sh, network: Some(Network::Testnet) });
        // Regtest HRP + a future witness version classify too.
        let reg = encode_address("bcrt", 0, &hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6")).unwrap();
        assert_eq!(classify(&reg), Classification::Valid { kind: AddressKind::SegwitV0, network: Some(Network::Regtest) });
        let future = encode_address("bc", 2, &[7u8; 20]).unwrap();
        assert_eq!(classify(&future), Classification::Valid { kind: AddressKind::OtherSegwit { version: 2 }, network: Some(Network::Mainnet) });
        // Invalid inputs.
        for bad in ["", "not-an-address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
                    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty"] {
            assert!(matches!(classify(bad), Classification::Invalid { .. }), "{bad}");
            assert!(!is_valid(bad));
        }
    }

    #[test]
    fn encode_decode_address_identity() {
        // decode ∘ encode and encode ∘ decode are identities on valid
        // segwit addresses across versions and networks.
        for (hrp, version, program) in [
            ("bc", 0u8, hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6")),
            ("bc", 0, vec![3u8; 32]),
            ("tb", 1, vec![9u8; 32]),
            ("bcrt", 1, vec![4u8; 32]),
            ("bc", 2, vec![5u8; 20]),
            ("tb", 16, vec![6u8; 40]),
        ] {
            let s = encode_address(hrp, version, &program).unwrap();
            let back = decode_address(&s).unwrap();
            assert_eq!(back.hrp, hrp);
            assert_eq!(back.witness_version, version);
            assert_eq!(back.program, program);
            assert_eq!(encode_address(&back.hrp, back.witness_version, &back.program).unwrap(), s);
        }
        // Published addresses re-encode to themselves.
        for s in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        ] {
            let d = decode_address(s).unwrap();
            assert_eq!(encode_address(&d.hrp, d.witness_version, &d.program).unwrap(), s);
        }
        // Legacy identity.
        let la = decode_legacy_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
        assert_eq!(base58check_encode(la.version, &la.hash160), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    }
}
