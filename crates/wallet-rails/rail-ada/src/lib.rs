//! `rail-ada` — Cardano (ADA) Shelley address codec core
//! (pure, no I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default — ISO 20022-aligned
//! rails** *(owner extension, order 2026-10-22 00:34)*: XRP + XLM
//! (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where supportable;
//! per-chain accounts/addresses inside the same wallet". ADA is
//! spec-named in that row. This crate builds the part that needs no
//! external stack — the Shelley address codec layer with REAL Bech32
//! (BIP-173) checksum verification, following the landed rail pattern
//! (typed classify API, in-module tests named after behaviours, every
//! pinned vector independently verified before it was pinned).
//!
//! Bech32 is implemented IN-CRATE, deliberately duplicating the
//! implementation in the canonical `rail-btc` — rails stay
//! independent. Cardano Shelley uses Bech32 (polymod constant `1`),
//! NOT Bech32m: a Bech32m checksum is a checksum failure here.
//! One deliberate divergence from the `rail-btc` Bech32 layer: BIP-173's
//! 90-character overall limit for segwit addresses is NOT enforced,
//! because a Shelley base address is 103 characters (108 on testnet).
//! Length discipline lives at the address layer instead, as exact
//! payload lengths per address class (below).
//!
//! # Shelley address format (CIP-19 structure)
//!
//! A Shelley address is Bech32 of a binary payload:
//!
//! - byte 0: the HEADER byte. High nibble = address type, low nibble =
//!   network id (`0` = testnet, `1` = mainnet; any other id is
//!   `BadHeader`).
//! - base addresses (types `0..=3`: key/script payment credential
//!   paired with a key/script stake credential): header + 28-byte
//!   payment credential hash + 28-byte stake credential hash =
//!   57 bytes total.
//! - enterprise addresses (types `6..=7`): header + 28-byte payment
//!   credential hash = 29 bytes total. No stake part.
//! - reward (stake) addresses (types `14..=15`): header + 28-byte
//!   stake credential hash = 29 bytes total.
//! - pointer addresses (types `4..=5`) and all other types are NOT
//!   supported by this codec: `UnsupportedType`. Header type `8`
//!   (Byron-era inside a binary payload) is `UnsupportedByron`.
//!
//! HRPs: `addr` (mainnet payment), `addr_test` (testnet payment),
//! `stake` (mainnet reward), `stake_test` (testnet reward).
//!
//! # HRP <-> header consistency rule (implemented, with reason)
//!
//! The HRP and the header byte encode the network TWICE (HRP:
//! `addr`/`stake` = mainnet, `addr_test`/`stake_test` = testnet;
//! header: low nibble), and the HRP also encodes the payment-vs-reward
//! class family. This codec REQUIRES both encodings to agree:
//! an HRP/network disagreement is `HrpNetworkMismatch` and an
//! HRP/class disagreement (a reward header under a payment HRP or a
//! payment header under a reward HRP) is `HrpClassMismatch`. Reason:
//! CIP-19 assigns exactly one HRP per (family, network) pair, so a
//! disagreement means the string is not a well-formed Shelley address
//! at all — accepting it would force an arbitrary choice of which
//! encoding to trust for the network funds would move on.
//!
//! # Byron-era addresses
//!
//! Byron addresses are Base58-encoded CBOR, a different encoding era
//! entirely, and are OUT of scope. `classify` rejects a Byron-shaped
//! string (Base58 charset, carrying a known Byron prefix `Ae2…`
//! mainnet / `2cWK…` testnet) as the NAMED class `UnsupportedByron`,
//! never as generic garbage; a Bech32 payload whose header type is
//! the Byron type `8` is rejected the same way.
//!
//! Relationship to `il-wallet-core` (this tree's older shape-only
//! copy, read as context): the core validates ADA destinations by
//! SHAPE ONLY — in `validate_address_for_rail`, the `Rail::Ada` arm
//! accepts iff the string starts with the literal prefix `addr1`,
//! its total length is `50..=120`, and every character after that
//! prefix is in the core's lowercase Bech32 charset constant
//! (`qpzry9x8gf2tvdw0s3jn54khce6mua7l`). The core header records that
//! checksum verification exists for no rail. Its asset entry gives
//! ADA 6 decimals (lovelace) and `Rail::Ada::crate_name()` is
//! `"rail-ada"` — both consistent with this crate. Divergences
//! (detailed in the lane report): the shape rule assumes the single
//! HRP `addr` (so it rejects every `addr_test…`, `stake…` and
//! `stake_test…` address this codec verifies, and every all-uppercase
//! Bech32 form BIP-173 permits), assumes only a broad 50..=120 length
//! window (so it accepts many strings whose payload length matches
//! NO Shelley class and whose checksum is never checked — including
//! its own test fixture `addr1` + `q`×53), and verifies no checksum,
//! no header byte, and no HRP/network consistency. Conversely every
//! address this codec classifies Valid with HRP `addr` in lowercase
//! also passes the core's shape rule (valid mainnet payment payloads
//! render at exactly 58 or 103 chars, inside 50..=120, in the same
//! charset).
//!
//! NOT built here (remains): keys / signing / chain interaction,
//! Byron support, pointer addresses, il-wallet-core wiring (a
//! follow-up, not this lane). The `il-iso20022` dependency stays for
//! the future ISO 20022 wiring, as in every other rail.

use std::fmt;

// ===========================================================================
// Networks and address classes
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressClass {
    /// Types 0..=3: payment credential + stake credential (57 bytes).
    Base,
    /// Types 6..=7: payment credential only (29 bytes).
    Enterprise,
    /// Types 14..=15: stake credential only (29 bytes).
    Reward,
}

pub const HASH_BYTES: usize = 28;
pub const BASE_PAYLOAD_BYTES: usize = 57;
pub const SHORT_PAYLOAD_BYTES: usize = 29;

// ===========================================================================
// Bech32 (BIP-173) — in-crate; Shelley uses Bech32, NOT Bech32m
// ===========================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bech32Error {
    InvalidChar(char),
    InvalidLength,
    MixedCase,
    MissingSeparator,
    EmptyHrp,
    BadChecksum,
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

fn bech32_create_checksum(hrp: &str, data: &[u8]) -> Vec<u8> {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;
    (0..6).map(|i| ((polymod >> (5 * (5 - i))) & 31) as u8).collect()
}

/// Bech32 encode from 5-bit data values (Bech32 const only).
pub fn bech32_encode(hrp: &str, data: &[u8]) -> Result<String, Bech32Error> {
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
    let checksum = bech32_create_checksum(&hrp, data);
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(&hrp);
    out.push('1');
    for &d in data.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    Ok(out)
}

/// Bech32 decode: returns `(hrp, data_without_checksum)`. The checksum
/// is VERIFIED against the Bech32 polymod constant `1` only — a
/// Bech32m checksum (const `0x2bc830a3`) fails as `BadChecksum`, by
/// design: Shelley does not use Bech32m. No 90-char segwit limit is
/// enforced (see crate docs); a generous sanity cap applies instead.
pub fn bech32_decode(s: &str) -> Result<(String, Vec<u8>), Bech32Error> {
    if s.len() < 8 || s.len() > 1023 {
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
    if bech32_polymod(&check_values) != BECH32_CONST {
        return Err(Bech32Error::BadChecksum);
    }
    data.truncate(data.len() - 6);
    Ok((hrp.to_string(), data))
}

/// Convert between bit widths (BIP-173 reference `convertbits`).
pub fn convertbits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, Bech32Error> {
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
// Shelley address layer
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidReason {
    Empty,
    InvalidChar(char),
    InvalidLength,
    MixedCase,
    MissingSeparator,
    EmptyHrp,
    BadChecksum,
    InvalidPadding,
    /// HRP is not one of addr / addr_test / stake / stake_test.
    UnknownHrp,
    /// Byron-era address (Base58 CBOR, or header type 8): named class,
    /// out of scope for this codec — not generic garbage.
    UnsupportedByron,
    /// Header byte with an unrecognised network id (low nibble not 0/1).
    BadHeader(u8),
    /// Header address type this codec does not support (e.g. pointer
    /// types 4..=5).
    UnsupportedType(u8),
    /// Payload length does not match the exact length for its class.
    BadLength { expected: usize, actual: usize },
    /// HRP encodes one network, the header byte's low nibble another.
    HrpNetworkMismatch {
        hrp_network: Network,
        header_network: Network,
    },
    /// HRP family (payment vs reward) disagrees with the header class.
    HrpClassMismatch,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty address"),
            Self::InvalidChar(c) => write!(f, "invalid bech32 character {c:?}"),
            Self::InvalidLength => write!(f, "invalid bech32 length"),
            Self::MixedCase => write!(f, "bech32 string mixes upper and lower case"),
            Self::MissingSeparator => write!(f, "bech32 string has no '1' separator"),
            Self::EmptyHrp => write!(f, "bech32 human-readable part is empty"),
            Self::BadChecksum => write!(f, "bech32 checksum mismatch"),
            Self::InvalidPadding => write!(f, "invalid convertbits padding"),
            Self::UnknownHrp => write!(f, "unknown Shelley HRP"),
            Self::UnsupportedByron => {
                write!(f, "Byron-era address (base58 CBOR) is not supported")
            }
            Self::BadHeader(h) => write!(f, "bad Shelley header byte 0x{h:02x}"),
            Self::UnsupportedType(t) => write!(f, "unsupported Shelley address type {t}"),
            Self::BadLength { expected, actual } => {
                write!(f, "bad payload length: expected {expected} bytes, got {actual}")
            }
            Self::HrpNetworkMismatch {
                hrp_network,
                header_network,
            } => write!(
                f,
                "HRP/network mismatch: HRP implies {hrp_network:?}, header implies {header_network:?}"
            ),
            Self::HrpClassMismatch => {
                write!(f, "HRP family (payment/reward) disagrees with header class")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressError(pub InvalidReason);
impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for AddressError {}

impl From<Bech32Error> for AddressError {
    fn from(e: Bech32Error) -> Self {
        let reason = match e {
            Bech32Error::InvalidChar(c) => InvalidReason::InvalidChar(c),
            Bech32Error::InvalidLength => InvalidReason::InvalidLength,
            Bech32Error::MixedCase => InvalidReason::MixedCase,
            Bech32Error::MissingSeparator => InvalidReason::MissingSeparator,
            Bech32Error::EmptyHrp => InvalidReason::EmptyHrp,
            Bech32Error::BadChecksum => InvalidReason::BadChecksum,
            Bech32Error::InvalidPadding => InvalidReason::InvalidPadding,
            Bech32Error::InvalidDataValue(_) => InvalidReason::InvalidPadding,
        };
        AddressError(reason)
    }
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Byron-era shape: Base58-only string carrying a known Byron prefix
/// (`Ae2…` mainnet bootstrap era, `2cWK…` testnet). Shape detection
/// only — Byron CBOR is never parsed here.
fn is_byron_shaped(s: &str) -> bool {
    (s.starts_with("Ae2") || s.starts_with("2cWK"))
        && s.len() >= 40
        && s.bytes().all(|b| BASE58_ALPHABET.contains(&b))
}

fn hrp_info(hrp: &str) -> Option<(bool, Network)> {
    // (is_reward_hrp, network)
    match hrp {
        "addr" => Some((false, Network::Mainnet)),
        "addr_test" => Some((false, Network::Testnet)),
        "stake" => Some((true, Network::Mainnet)),
        "stake_test" => Some((true, Network::Testnet)),
        _ => None,
    }
}

fn hrp_for(class: AddressClass, network: Network) -> &'static str {
    match (class, network) {
        (AddressClass::Reward, Network::Mainnet) => "stake",
        (AddressClass::Reward, Network::Testnet) => "stake_test",
        (_, Network::Mainnet) => "addr",
        (_, Network::Testnet) => "addr_test",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShelleyAddress {
    pub hrp: String,
    pub class: AddressClass,
    pub network: Network,
    pub header: u8,
    pub address_type: u8,
    pub payment_hash: Option<[u8; HASH_BYTES]>,
    pub stake_hash: Option<[u8; HASH_BYTES]>,
    pub payload: Vec<u8>,
}

impl ShelleyAddress {
    pub fn has_stake_part(&self) -> bool {
        matches!(self.class, AddressClass::Base | AddressClass::Reward)
    }
    /// Re-encode from the stored HRP + payload: the exact inverse of
    /// [`decode_address`] for every supported class/type.
    pub fn encode(&self) -> String {
        encode_payload(&self.hrp, &self.payload).expect("stored payload was validated on decode")
    }
}

/// Bech32-encode a raw payload under an explicit HRP (no Shelley
/// validation at this layer beyond Bech32 itself).
pub fn encode_payload(hrp: &str, payload: &[u8]) -> Result<String, AddressError> {
    let data = convertbits(payload, 8, 5, true).map_err(AddressError::from)?;
    Ok(bech32_encode(hrp, &data).map_err(AddressError::from)?)
}

fn validate_payload(hrp: &str, payload: &[u8]) -> Result<ShelleyAddress, AddressError> {
    let (is_reward_hrp, hrp_network) =
        hrp_info(hrp).ok_or(AddressError(InvalidReason::UnknownHrp))?;
    if payload.is_empty() {
        return Err(AddressError(InvalidReason::BadLength {
            expected: SHORT_PAYLOAD_BYTES,
            actual: 0,
        }));
    }
    let header = payload[0];
    let address_type = header >> 4;
    let network_id = header & 0x0f;
    if address_type == 8 {
        return Err(AddressError(InvalidReason::UnsupportedByron));
    }
    let class = match address_type {
        0..=3 => AddressClass::Base,
        6 | 7 => AddressClass::Enterprise,
        14 | 15 => AddressClass::Reward,
        t => return Err(AddressError(InvalidReason::UnsupportedType(t))),
    };
    let header_network = match network_id {
        0 => Network::Testnet,
        1 => Network::Mainnet,
        _ => return Err(AddressError(InvalidReason::BadHeader(header))),
    };
    let expected = match class {
        AddressClass::Base => BASE_PAYLOAD_BYTES,
        _ => SHORT_PAYLOAD_BYTES,
    };
    if payload.len() != expected {
        return Err(AddressError(InvalidReason::BadLength {
            expected,
            actual: payload.len(),
        }));
    }
    if hrp_network != header_network {
        return Err(AddressError(InvalidReason::HrpNetworkMismatch {
            hrp_network,
            header_network,
        }));
    }
    if is_reward_hrp != (class == AddressClass::Reward) {
        return Err(AddressError(InvalidReason::HrpClassMismatch));
    }
    let (payment_hash, stake_hash) = match class {
        AddressClass::Base => {
            let mut p = [0u8; HASH_BYTES];
            let mut s = [0u8; HASH_BYTES];
            p.copy_from_slice(&payload[1..29]);
            s.copy_from_slice(&payload[29..57]);
            (Some(p), Some(s))
        }
        AddressClass::Enterprise => {
            let mut p = [0u8; HASH_BYTES];
            p.copy_from_slice(&payload[1..29]);
            (Some(p), None)
        }
        AddressClass::Reward => {
            let mut s = [0u8; HASH_BYTES];
            s.copy_from_slice(&payload[1..29]);
            (None, Some(s))
        }
    };
    Ok(ShelleyAddress {
        hrp: hrp.to_string(),
        class,
        network: header_network,
        header,
        address_type,
        payment_hash,
        stake_hash,
        payload: payload.to_vec(),
    })
}

/// Decode and FULLY validate a Shelley address: Bech32 checksum,
/// known HRP, header type class, exact body length per class, and
/// HRP<->network / HRP<->class consistency.
pub fn decode_address(s: &str) -> Result<ShelleyAddress, AddressError> {
    let a = s.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    if is_byron_shaped(a) {
        return Err(AddressError(InvalidReason::UnsupportedByron));
    }
    let (hrp, data) = bech32_decode(a).map_err(AddressError::from)?;
    let payload = convertbits(&data, 5, 8, false).map_err(AddressError::from)?;
    validate_payload(&hrp, &payload)
}

/// Encode a Shelley address from its parts, using the canonical
/// key-hash header types (base `0`, enterprise `6`, reward `14`).
/// Exact inverse of [`decode_address`] for addresses of those types.
pub fn encode_address(
    class: AddressClass,
    network: Network,
    payment_hash: Option<&[u8; HASH_BYTES]>,
    stake_hash: Option<&[u8; HASH_BYTES]>,
) -> Result<String, AddressError> {
    let network_id: u8 = match network {
        Network::Testnet => 0,
        Network::Mainnet => 1,
    };
    let (address_type, payload) = match class {
        AddressClass::Base => {
            let p = payment_hash.ok_or(AddressError(InvalidReason::BadLength {
                expected: HASH_BYTES,
                actual: 0,
            }))?;
            let s = stake_hash.ok_or(AddressError(InvalidReason::BadLength {
                expected: HASH_BYTES,
                actual: 0,
            }))?;
            let mut v = Vec::with_capacity(BASE_PAYLOAD_BYTES);
            v.push((0 << 4) | network_id);
            v.extend_from_slice(p);
            v.extend_from_slice(s);
            (0u8, v)
        }
        AddressClass::Enterprise => {
            let p = payment_hash.ok_or(AddressError(InvalidReason::BadLength {
                expected: HASH_BYTES,
                actual: 0,
            }))?;
            let mut v = Vec::with_capacity(SHORT_PAYLOAD_BYTES);
            v.push((6 << 4) | network_id);
            v.extend_from_slice(p);
            (6u8, v)
        }
        AddressClass::Reward => {
            let s = stake_hash.ok_or(AddressError(InvalidReason::BadLength {
                expected: HASH_BYTES,
                actual: 0,
            }))?;
            let mut v = Vec::with_capacity(SHORT_PAYLOAD_BYTES);
            v.push((14 << 4) | network_id);
            v.extend_from_slice(s);
            (14u8, v)
        }
    };
    let _ = address_type;
    let hrp = hrp_for(class, network);
    // Validate our own construction through the same path as decode.
    validate_payload(hrp, &payload)?;
    encode_payload(hrp, &payload)
}

// ===========================================================================
// Classification API (mirrors the landed rails)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Valid {
        class: AddressClass,
        network: Network,
        has_stake_part: bool,
    },
    Invalid {
        reason: InvalidReason,
    },
}

pub fn classify(address: &str) -> Classification {
    match decode_address(address) {
        Ok(a) => Classification::Valid {
            class: a.class,
            network: a.network,
            has_stake_part: a.has_stake_part(),
        },
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests — every pinned address below was computed INDEPENDENTLY of this
// crate (from-spec Python: BIP-173 bech32 reference + manual payload
// construction, in verify-vectors.py) and self-verified there
// (polymod == 1, payload round-trip) before being pinned here.
// Payload fixtures: payment hash = bytes 0x00..=0x1b, stake hash =
// bytes 0xa0..=0xbb, unless a vector uses the 0x11/0x22 repeats.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET_BASE: &str = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7";
    const MAINNET_ENTERPRISE: &str = "addr1vyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcjrvarg";
    const TESTNET_BASE: &str = "addr_test1qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyfzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qwzdgzn";
    const MAINNET_REWARD: &str = "stake1uxs2rg4r5jj6dfag4x42ht9d46hmpvdjkw6ttd4hhzum4wc6h3hpw";
    const TESTNET_REWARD: &str = "stake_test1uq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsw4fsh7";
    const MISMATCH_ADDR_HRP_NET0: &str = "addr1qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyfzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3quze0u3";
    const TRUNCATED_BASE: &str = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcd6ka2g";
    const BAD_CHECKSUM: &str = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuumq";
    const UNKNOWN_HRP: &str = "xyz1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asz3xe8z";
    const POINTER_TYPE4: &str = "addr1gyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcqnaayg";
    // Byron-SHAPED synthetic string (prefix + Base58 charset only);
    // a shape fixture for the named-class rejection, not a real address.
    const BYRON_SHAPED: &str = "Ae2tdPwUPEZ99999999999999999999999999999999999999999999999999999999999999999999999999999999";

    fn pay_hash() -> [u8; HASH_BYTES] {
        let mut h = [0u8; HASH_BYTES];
        for (i, b) in h.iter_mut().enumerate() {
            *b = i as u8;
        }
        h
    }
    fn stake_hash() -> [u8; HASH_BYTES] {
        let mut h = [0u8; HASH_BYTES];
        for (i, b) in h.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        h
    }

    #[test]
    fn bech32_checksum_verified_and_rejects_bad() {
        // Valid checksum decodes at the raw bech32 layer.
        let (hrp, _data) = bech32_decode(MAINNET_BASE).expect("valid bech32");
        assert_eq!(hrp, "addr");
        // Last-char-altered copy (Python-verified as a distinct string)
        // fails checksum at BOTH layers, as BadChecksum specifically.
        assert_eq!(
            bech32_decode(BAD_CHECKSUM),
            Err(Bech32Error::BadChecksum)
        );
        assert_eq!(
            classify(BAD_CHECKSUM),
            Classification::Invalid {
                reason: InvalidReason::BadChecksum
            }
        );
        // All-uppercase form is the same BIP-173 address and verifies.
        assert!(is_valid(&MAINNET_BASE.to_ascii_uppercase()));
    }

    #[test]
    fn shelley_header_classes_and_lengths() {
        let base = decode_address(MAINNET_BASE).unwrap();
        assert_eq!(base.header, 0x01);
        assert_eq!(base.address_type, 0);
        assert_eq!(base.class, AddressClass::Base);
        assert_eq!(base.payload.len(), BASE_PAYLOAD_BYTES);

        let ent = decode_address(MAINNET_ENTERPRISE).unwrap();
        assert_eq!(ent.header, 0x61);
        assert_eq!(ent.address_type, 6);
        assert_eq!(ent.class, AddressClass::Enterprise);
        assert_eq!(ent.payload.len(), SHORT_PAYLOAD_BYTES);

        let rew = decode_address(MAINNET_REWARD).unwrap();
        assert_eq!(rew.header, 0xe1);
        assert_eq!(rew.address_type, 14);
        assert_eq!(rew.class, AddressClass::Reward);
        assert_eq!(rew.payload.len(), SHORT_PAYLOAD_BYTES);

        // A base header carrying only an enterprise-length body is a
        // typed BadLength, even though its bech32 checksum is valid.
        assert_eq!(
            classify(TRUNCATED_BASE),
            Classification::Invalid {
                reason: InvalidReason::BadLength {
                    expected: BASE_PAYLOAD_BYTES,
                    actual: SHORT_PAYLOAD_BYTES
                }
            }
        );
        // Pointer types are named as unsupported, not silently parsed.
        assert_eq!(
            classify(POINTER_TYPE4),
            Classification::Invalid {
                reason: InvalidReason::UnsupportedType(4)
            }
        );
    }

    #[test]
    fn hrp_network_consistency_enforced() {
        // Valid checksum, base length, payment HRP — but the HRP says
        // mainnet ("addr") while the header network nibble says 0.
        assert_eq!(
            classify(MISMATCH_ADDR_HRP_NET0),
            Classification::Invalid {
                reason: InvalidReason::HrpNetworkMismatch {
                    hrp_network: Network::Mainnet,
                    header_network: Network::Testnet
                }
            }
        );
        // The agreeing pairs all pass this gate.
        for a in [MAINNET_BASE, TESTNET_BASE, MAINNET_REWARD, TESTNET_REWARD] {
            assert!(is_valid(a), "{a}");
        }
    }

    #[test]
    fn reward_and_enterprise_classes_decode() {
        let ent = decode_address(MAINNET_ENTERPRISE).unwrap();
        assert_eq!(ent.class, AddressClass::Enterprise);
        assert_eq!(ent.network, Network::Mainnet);
        assert_eq!(ent.payment_hash, Some(pay_hash()));
        assert_eq!(ent.stake_hash, None);
        assert!(!ent.has_stake_part());

        let rew = decode_address(MAINNET_REWARD).unwrap();
        assert_eq!(rew.class, AddressClass::Reward);
        assert_eq!(rew.network, Network::Mainnet);
        assert_eq!(rew.payment_hash, None);
        assert_eq!(rew.stake_hash, Some(stake_hash()));
        assert!(rew.has_stake_part());

        let trew = decode_address(TESTNET_REWARD).unwrap();
        assert_eq!(trew.class, AddressClass::Reward);
        assert_eq!(trew.network, Network::Testnet);
        assert_eq!(trew.stake_hash, Some([0x22u8; HASH_BYTES]));
    }

    #[test]
    fn byron_addresses_rejected_as_named_class() {
        assert_eq!(
            classify(BYRON_SHAPED),
            Classification::Invalid {
                reason: InvalidReason::UnsupportedByron
            }
        );
    }

    #[test]
    fn classify_covers_valid_and_invalid_forms() {
        assert_eq!(
            classify(MAINNET_BASE),
            Classification::Valid {
                class: AddressClass::Base,
                network: Network::Mainnet,
                has_stake_part: true
            }
        );
        assert_eq!(
            classify(TESTNET_BASE),
            Classification::Valid {
                class: AddressClass::Base,
                network: Network::Testnet,
                has_stake_part: true
            }
        );
        assert_eq!(
            classify(MAINNET_ENTERPRISE),
            Classification::Valid {
                class: AddressClass::Enterprise,
                network: Network::Mainnet,
                has_stake_part: false
            }
        );
        assert_eq!(
            classify(MAINNET_REWARD),
            Classification::Valid {
                class: AddressClass::Reward,
                network: Network::Mainnet,
                has_stake_part: true
            }
        );
        // Invalid forms, each with its typed reason.
        assert_eq!(
            classify(""),
            Classification::Invalid {
                reason: InvalidReason::Empty
            }
        );
        assert_eq!(
            classify(UNKNOWN_HRP),
            Classification::Invalid {
                reason: InvalidReason::UnknownHrp
            }
        );
        assert_eq!(
            classify(BAD_CHECKSUM),
            Classification::Invalid {
                reason: InvalidReason::BadChecksum
            }
        );
        // The il-wallet-core shape fixture: `addr1` + `q` x 53 passes
        // the core's shape rule but is codec-invalid (its payload
        // matches no Shelley class length / header rule).
        let core_fixture = format!("addr1{}", "q".repeat(53));
        assert!(matches!(
            classify(&core_fixture),
            Classification::Invalid { .. }
        ));
    }

    #[test]
    fn encode_decode_identity_per_class() {
        for a in [
            MAINNET_BASE,
            MAINNET_ENTERPRISE,
            TESTNET_BASE,
            MAINNET_REWARD,
            TESTNET_REWARD,
        ] {
            let decoded = decode_address(a).unwrap();
            assert_eq!(decoded.encode(), a, "payload re-encode identity for {a}");
        }
        // Constructed-from-parts encoding reproduces the pinned strings.
        assert_eq!(
            encode_address(
                AddressClass::Base,
                Network::Mainnet,
                Some(&pay_hash()),
                Some(&stake_hash())
            )
            .unwrap(),
            MAINNET_BASE
        );
        assert_eq!(
            encode_address(
                AddressClass::Enterprise,
                Network::Mainnet,
                Some(&pay_hash()),
                None
            )
            .unwrap(),
            MAINNET_ENTERPRISE
        );
        assert_eq!(
            encode_address(
                AddressClass::Reward,
                Network::Mainnet,
                None,
                Some(&stake_hash())
            )
            .unwrap(),
            MAINNET_REWARD
        );
        assert_eq!(
            encode_address(
                AddressClass::Base,
                Network::Testnet,
                Some(&[0x11u8; HASH_BYTES]),
                Some(&[0x22u8; HASH_BYTES])
            )
            .unwrap(),
            TESTNET_BASE
        );
    }
}
