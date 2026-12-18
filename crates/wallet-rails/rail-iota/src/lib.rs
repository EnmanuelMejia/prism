//! `rail-iota` — IOTA address codec core (pure, no I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default — ISO 20022-aligned
//! rails** *(owner extension, order 2026-10-22 00:34)*: XRP + XLM
//! (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where supportable;
//! per-chain accounts/addresses inside the same wallet". IOTA is
//! spec-named in that row. This crate builds the part that needs no
//! external stack — the IOTA address codec layer with REAL Bech32
//! (BIP-173) checksum verification, following the landed rail pattern
//! (typed classify API, in-module tests named after behaviours, every
//! pinned vector independently verified before it was pinned).
//!
//! Bech32 is implemented IN-CRATE, deliberately duplicating the
//! implementation in the canonical `rail-ada` — rails stay
//! independent. IOTA uses Bech32 (polymod constant `1`), NOT Bech32m:
//! a Bech32m checksum is a checksum failure here.
//!
//! # IOTA address formats (verified against IOTA documentation)
//!
//! Basis: IOTA Foundation docs, "Addresses and Keys"
//! (docs.iota.org/developer/stardust/addresses, read 2026-11-17) and
//! TIP-18 (Multi-Asset Ledger / Stardust outputs), plus the `iotago`
//! address-type constants.
//!
//! - Stardust-era (post-Chrysalis) addresses are Bech32 (BIP-173) over
//!   a 33-byte payload: 1 address-type byte + a 32-byte hash (the
//!   BLAKE2b-256 hash of the Ed25519 public key, or of the Output ID
//!   for Alias/NFT addresses). The docs' own conversion example states
//!   the decoded length verbatim: "the resulting bytes must have a
//!   length of 33 bytes, where the first one needs to be removed, as
//!   it is the legacy address type byte". 33 bytes encode to 53 5-bit
//!   values; with the 6-char checksum the data part is 59 chars and a
//!   full address under a 4-char HRP is 64 chars — the docs' published
//!   example `iota1qrhacyfwlcnzkvzteumekfkrrwks98mpdm37cj4xx3drvmjvnep6xqgyzyx`
//!   (64 chars) is pinned in the tests and decodes, polymod == 1, to
//!   type byte `0` + the docs' published hex form.
//! - Address-type bytes (TIP-18 / iotago `AddressEd25519 = 0`,
//!   `AddressAlias = 8`, `AddressNFT = 16` — chosen as multiples of 8
//!   so the first data char differs: `q` / `p` / `z`): Ed25519 = `0`,
//!   Alias = `8`, NFT = `16`. ALL THREE are valid typed classes of
//!   this codec (an Alias/NFT address is a real receive address: it
//!   owns outputs). Any other type byte is `UnsupportedType(t)` —
//!   never silently parsed. (The Stardust model has no type bytes
//!   `1`/`2`; those values appear in the REBASED signature-scheme
//!   flags — Ed25519 `0x00`, Secp256k1 `0x01`, Secp256r1 `0x02`,
//!   multisig `0x03` — which are inputs to address DERIVATION, not
//!   bytes inside an address payload, and are out of scope here.)
//! - HRPs: `iota` = mainnet, `atoi` = testnet/devnet. The HRP is the
//!   ONLY network signal in an IOTA address (there is no in-payload
//!   network byte, unlike Cardano's header nibble), so no
//!   HRP<->payload network conflict can arise; an HRP other than
//!   `iota`/`atoi` (e.g. `smr`, Shimmer's HRP — a different network
//!   and asset) is `UnknownHrp`.
//!
//! # Named-form decisions (explicit, typed, test-pinned)
//!
//! - (a) HEX FORM — ACCEPTED as a distinct typed class. The IOTA
//!   Rebased (Move-era) mainnet RETAINS the hex format and DEPRECATES
//!   Bech32 (docs: "The IOTA Rebased version retains the same hex
//!   format for addresses but deprecates the Bech32 format"; the
//!   Rebased address is "64 characters (32 bytes)… encoded as a
//!   case-insensitive hexadecimal string prefixed with `0x`"). So
//!   `0x` + 64 hex chars (any case; no checksum lives in this form)
//!   classifies `Valid { class: Hex, form: Hex, network: None }` —
//!   the hex form carries NO network signal and NO address-type byte,
//!   and this codec does not invent either. The 32-byte hash is the
//!   same hash a Bech32 address carries after its type byte, so
//!   [`IotaAddress::to_hex`] / [`IotaAddress::to_bech32`] convert
//!   between the forms (bech32 -> hex drops the type byte, exactly as
//!   the docs' conversion does; hex -> bech32 needs an explicit type
//!   choice, defaulting to Ed25519 in `to_bech32`). A BARE 64-hex
//!   string (no `0x`) is rejected `MissingHexPrefix`: without the
//!   prefix it is indistinguishable from a bare hash.
//! - (b) LEGACY PRE-CHRYSALIS ADDRESSES — named Unsupported class.
//!   Pre-Chrysalis addresses are 81 trytes (alphabet
//!   `9ABCDEFGHIJKLMNOPQRSTUVWXYZ`, WOTS one-time signatures), a
//!   different encoding era entirely. `classify` rejects an
//!   81-tryte-shaped string as `UnsupportedLegacy`, never as generic
//!   garbage (the rail-ada Byron precedent).
//! - (c) OTHER ADDRESS TYPES — Alias (`8`) and NFT (`16`) are
//!   accepted as their own typed classes (above); every other type
//!   byte is `UnsupportedType(t)`.
//!
//! Relationship to `il-wallet-core` (read as context; both the VM
//! canonical copy and this tree's copy carry the identical IOTA arm):
//! the core validates IOTA destinations by SHAPE ONLY — in
//! `validate_address_for_rail`, the `Rail::Iota` arm accepts iff the
//! string starts with the literal prefix `iota1`, its total length is
//! exactly `62`, and every character after that prefix is in the
//! core's lowercase Bech32 charset constant
//! (`qpzry9x8gf2tvdw0s3jn54khce6mua7l`). The core header records that
//! checksum verification exists for no (shape-only) rail. Its asset
//! entry gives IOTA 6 decimals and `Rail::Iota::crate_name()` is
//! `"rail-iota"` — both consistent with this crate. Divergences
//! (detailed in the lane report): the shape rule's 62-char length
//! matches NO real IOTA address — a well-formed Bech32 address is 64
//! chars (33-byte payload) — so the shape rule REJECTS every real
//! mainnet/testnet Bech32 address this codec verifies (including the
//! IOTA docs' published example) and every hex-form address, while
//! ACCEPTING 62-char strings whose checksum is never checked and
//! whose decoded payload matches no IOTA length — including its own
//! test fixture `iota1` + `q`×57, which this codec rejects as
//! `BadChecksum` (its polymod is not 1). Conversely the codec's
//! agreement zone with the core is empty for valid addresses: no
//! codec-Valid address passes the core's shape rule, because the
//! lengths differ (64/66 vs 62) and the testnet HRP differs. That is
//! a defect in the shape rule, recorded here; fixing it is the
//! il-wallet-core wiring follow-up, not this lane.
//!
//! NOT built here (remains): keys / signing / chain interaction,
//! legacy tryte support, il-wallet-core wiring (a follow-up, not
//! this lane). The `il-iso20022` dependency stays for the future
//! ISO 20022 wiring, as in every other rail.

use std::fmt;

// ===========================================================================
// Networks, forms and address classes
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressForm {
    /// Bech32 (BIP-173) string: HRP + `1` + 59-char data part.
    Bech32,
    /// Rebased/Move-era hex string: `0x` + 64 hex chars.
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressClass {
    /// Bech32 type byte 0: BLAKE2b-256 of an Ed25519 public key.
    Ed25519,
    /// Bech32 type byte 8: BLAKE2b-256 of an Alias Output ID.
    Alias,
    /// Bech32 type byte 16: BLAKE2b-256 of an NFT Output ID.
    Nft,
    /// Hex form: a bare 32-byte hash; the Rebased model carries no
    /// address-type byte, so the underlying Stardust type (if any) is
    /// not recoverable from the string.
    Hex,
}

pub const HASH_BYTES: usize = 32;
/// Bech32 payload: 1 type byte + 32 hash bytes.
pub const PAYLOAD_BYTES: usize = 33;
pub const ED25519_TYPE: u8 = 0;
pub const ALIAS_TYPE: u8 = 8;
pub const NFT_TYPE: u8 = 16;

// ===========================================================================
// Bech32 (BIP-173) — in-crate; IOTA uses Bech32, NOT Bech32m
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
/// design: IOTA does not use Bech32m.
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
// IOTA address layer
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
    /// HRP is not one of iota / atoi.
    UnknownHrp,
    /// Legacy pre-Chrysalis address (81 trytes, WOTS): named class,
    /// out of scope for this codec — not generic garbage.
    UnsupportedLegacy,
    /// Payload address-type byte this codec does not support
    /// (supported: 0 Ed25519, 8 Alias, 16 NFT).
    UnsupportedType(u8),
    /// Payload / string length does not match the exact length for
    /// its form.
    BadLength { expected: usize, actual: usize },
    /// Non-hex character in a `0x` hex-form address.
    BadHex,
    /// A bare 64-hex string with no `0x` prefix: indistinguishable
    /// from a bare hash, so the prefix is required.
    MissingHexPrefix,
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
            Self::UnknownHrp => write!(f, "unknown IOTA HRP"),
            Self::UnsupportedLegacy => {
                write!(f, "legacy pre-Chrysalis address (81 trytes) is not supported")
            }
            Self::UnsupportedType(t) => write!(f, "unsupported IOTA address type {t}"),
            Self::BadLength { expected, actual } => {
                write!(f, "bad length: expected {expected}, got {actual}")
            }
            Self::BadHex => write!(f, "non-hex character in hex-form address"),
            Self::MissingHexPrefix => {
                write!(f, "hex-form address requires the 0x prefix")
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

const TRYTE_ALPHABET: &[u8; 27] = b"9ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Legacy pre-Chrysalis shape: exactly 81 characters, all in the
/// tryte alphabet. Shape detection only — tryte/WOTS payloads are
/// never parsed here.
fn is_legacy_tryte_shaped(s: &str) -> bool {
    s.len() == 81 && s.bytes().all(|b| TRYTE_ALPHABET.contains(&b))
}

fn hrp_network(hrp: &str) -> Option<Network> {
    match hrp {
        "iota" => Some(Network::Mainnet),
        "atoi" => Some(Network::Testnet),
        _ => None,
    }
}

fn hrp_for(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "iota",
        Network::Testnet => "atoi",
    }
}

fn class_for_type(t: u8) -> Option<AddressClass> {
    match t {
        ED25519_TYPE => Some(AddressClass::Ed25519),
        ALIAS_TYPE => Some(AddressClass::Alias),
        NFT_TYPE => Some(AddressClass::Nft),
        _ => None,
    }
}

fn type_for_class(class: AddressClass) -> Option<u8> {
    match class {
        AddressClass::Ed25519 => Some(ED25519_TYPE),
        AddressClass::Alias => Some(ALIAS_TYPE),
        AddressClass::Nft => Some(NFT_TYPE),
        AddressClass::Hex => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode_32(rest: &str) -> Result<[u8; HASH_BYTES], AddressError> {
    let mut out = [0u8; HASH_BYTES];
    for (i, pair) in rest.as_bytes().chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).ok_or(AddressError(InvalidReason::BadHex))?;
        let lo = (pair[1] as char).to_digit(16).ok_or(AddressError(InvalidReason::BadHex))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IotaAddress {
    pub form: AddressForm,
    pub class: AddressClass,
    /// Network signal: `Some` for Bech32 (from the HRP — the only
    /// network signal an IOTA address carries), `None` for the hex
    /// form (which carries none).
    pub network: Option<Network>,
    /// The HRP for Bech32 addresses; `None` for the hex form.
    pub hrp: Option<String>,
    /// The payload address-type byte for Bech32 addresses; `None`
    /// for the hex form (which has no type byte).
    pub address_type: Option<u8>,
    /// The 32-byte hash (public-key hash or Output-ID hash).
    pub hash: [u8; HASH_BYTES],
    /// Raw payload: 33 bytes (type + hash) for Bech32, 32 bytes
    /// (hash only) for the hex form.
    pub payload: Vec<u8>,
}

impl IotaAddress {
    /// Re-encode in the SAME form it was decoded from: the exact
    /// inverse of [`decode_address`] for every supported class.
    /// (Bech32 re-encodes in canonical lowercase; hex re-encodes as
    /// `0x` + lowercase hex.)
    pub fn encode(&self) -> String {
        match self.form {
            AddressForm::Bech32 => encode_payload(self.hrp.as_deref().unwrap_or("iota"), &self.payload)
                .expect("stored payload was validated on decode"),
            AddressForm::Hex => encode_hex(&self.hash),
        }
    }
    /// The hex form of this address (`0x` + 64 lowercase hex of the
    /// 32-byte hash). For a Bech32 address this drops the type byte,
    /// exactly as the IOTA docs' Bech32->hex conversion does.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.hash)
    }
    /// The Bech32 form of this address under an explicit network,
    /// using this address's own type byte for Bech32 inputs and the
    /// Ed25519 type byte (0) for hex inputs (the hex form records no
    /// type; Ed25519 is the documented default account type).
    pub fn to_bech32(&self, network: Network) -> String {
        let t = self.address_type.unwrap_or(ED25519_TYPE);
        let class = class_for_type(t).unwrap_or(AddressClass::Ed25519);
        encode_address(class, network, &self.hash).expect("hash is 32 bytes by construction")
    }
}

/// Bech32-encode a raw payload under an explicit HRP (no IOTA
/// validation at this layer beyond Bech32 itself).
pub fn encode_payload(hrp: &str, payload: &[u8]) -> Result<String, AddressError> {
    let data = convertbits(payload, 8, 5, true).map_err(AddressError::from)?;
    Ok(bech32_encode(hrp, &data).map_err(AddressError::from)?)
}

/// The canonical hex form of a 32-byte hash: `0x` + 64 lowercase hex.
pub fn encode_hex(hash: &[u8; HASH_BYTES]) -> String {
    format!("0x{}", hex_encode(hash))
}

fn validate_payload(hrp: &str, payload: &[u8]) -> Result<IotaAddress, AddressError> {
    let network = hrp_network(hrp).ok_or(AddressError(InvalidReason::UnknownHrp))?;
    if payload.len() != PAYLOAD_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            expected: PAYLOAD_BYTES,
            actual: payload.len(),
        }));
    }
    let address_type = payload[0];
    let class = class_for_type(address_type)
        .ok_or(AddressError(InvalidReason::UnsupportedType(address_type)))?;
    let mut hash = [0u8; HASH_BYTES];
    hash.copy_from_slice(&payload[1..]);
    Ok(IotaAddress {
        form: AddressForm::Bech32,
        class,
        network: Some(network),
        hrp: Some(hrp.to_string()),
        address_type: Some(address_type),
        hash,
        payload: payload.to_vec(),
    })
}

fn decode_hex_form(a: &str) -> Result<IotaAddress, AddressError> {
    let rest = &a[2..];
    if a.len() != 66 {
        return Err(AddressError(InvalidReason::BadLength {
            expected: 66,
            actual: a.len(),
        }));
    }
    let hash = hex_decode_32(rest)?;
    Ok(IotaAddress {
        form: AddressForm::Hex,
        class: AddressClass::Hex,
        network: None,
        hrp: None,
        address_type: None,
        hash,
        payload: hash.to_vec(),
    })
}

/// Decode and FULLY validate an IOTA address in either form:
/// Bech32 (checksum, known HRP, exact 33-byte payload, supported
/// type byte) or hex (`0x` + exactly 64 hex chars). Legacy tryte
/// strings and bare hex are named rejects, never misparsed.
pub fn decode_address(s: &str) -> Result<IotaAddress, AddressError> {
    let a = s.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    if is_legacy_tryte_shaped(a) {
        return Err(AddressError(InvalidReason::UnsupportedLegacy));
    }
    if let Some(rest) = a.strip_prefix("0x") {
        let _ = rest;
        return decode_hex_form(a);
    }
    if a.len() == 64 && a.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AddressError(InvalidReason::MissingHexPrefix));
    }
    let (hrp, data) = bech32_decode(a).map_err(AddressError::from)?;
    let payload = convertbits(&data, 5, 8, false).map_err(AddressError::from)?;
    validate_payload(&hrp, &payload)
}

/// Encode an IOTA address from its parts. For the Bech32 classes
/// (Ed25519 / Alias / Nft) this is the exact inverse of
/// [`decode_address`] under the network's HRP; for
/// [`AddressClass::Hex`] it renders the hex form (the network is
/// ignored — the hex form carries no network signal).
pub fn encode_address(
    class: AddressClass,
    network: Network,
    hash: &[u8; HASH_BYTES],
) -> Result<String, AddressError> {
    match type_for_class(class) {
        None => Ok(encode_hex(hash)),
        Some(t) => {
            let mut payload = Vec::with_capacity(PAYLOAD_BYTES);
            payload.push(t);
            payload.extend_from_slice(hash);
            let hrp = hrp_for(network);
            // Validate our own construction through the same path as decode.
            validate_payload(hrp, &payload)?;
            encode_payload(hrp, &payload)
        }
    }
}

// ===========================================================================
// Classification API (mirrors the landed rails)
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Valid {
        class: AddressClass,
        network: Option<Network>,
        form: AddressForm,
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
            form: a.form,
        },
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests — every pinned bech32 string below was computed INDEPENDENTLY
// of this crate (from-spec Python: BIP-173 bech32 reference + manual
// payload construction, in verify-vectors.py) and self-verified there
// (polymod == 1, payload round-trip, TIP-18 q/p/z first-char check)
// before being pinned here. One vector is NOT self-constructed: the
// IOTA Foundation docs' published example (OFFICIAL_*), whose bech32
// and hex forms the docs print as a pair — the Python script verified
// it decodes under const 1 to type byte 0 + the published hex.
// Payload fixtures: hash = bytes 0x00..=0x1f unless a vector says so.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const OFFICIAL_BECH32: &str = "iota1qrhacyfwlcnzkvzteumekfkrrwks98mpdm37cj4xx3drvmjvnep6xqgyzyx";
    const OFFICIAL_HEX: &str = "0xefdc112efe262b304bcf379b26c31bad029f616ee3ec4aa6345a366e4c9e43a3";
    const MAINNET_ED_SEQ: &str = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7juvtk9";
    const MAINNET_ED_ZERO: &str = "iota1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnhs0em";
    const TESTNET_ED_SEQ: &str = "atoi1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p74ja2vg";
    const MAINNET_ALIAS_SEQ: &str = "iota1pqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7dhuwtm";
    const MAINNET_NFT_SEQ: &str = "iota1zqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7929p9s";
    const BECH32M_SEQ: &str = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p78qu8n8";
    const BAD_CHECKSUM: &str = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7juvtkq";
    const SHORT_32B: &str = "iota1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sdgksfw";
    const LONG_34B: &str = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7qqsjq4xz";
    const TYPE1_UNSUPPORTED: &str = "iota1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7gre54j";
    const SMR_HRP: &str = "smr1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p79v4tq5";
    const HEX_SEQ: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const HEX_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
    // Legacy-SHAPED synthetic string (81 trytes, tryte charset only);
    // a shape fixture for the named-class rejection, not a real address.
    const LEGACY_TRYTE_81: &str = "9ABCDEFGHIJKLMNOPQRSTUVWXYZ9ABCDEFGHIJKLMNOPQRSTUVWXYZ9ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    fn hash_seq() -> [u8; HASH_BYTES] {
        let mut h = [0u8; HASH_BYTES];
        for (i, b) in h.iter_mut().enumerate() {
            *b = i as u8;
        }
        h
    }

    #[test]
    fn bech32_checksum_verified_and_rejects_bad() {
        let (hrp, _data) = bech32_decode(MAINNET_ED_SEQ).expect("valid bech32");
        assert_eq!(hrp, "iota");
        assert_eq!(bech32_decode(BAD_CHECKSUM), Err(Bech32Error::BadChecksum));
        assert_eq!(
            classify(BAD_CHECKSUM),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        // All-uppercase form is the same BIP-173 address and verifies.
        assert!(is_valid(&MAINNET_ED_SEQ.to_ascii_uppercase()));
    }

    #[test]
    fn official_published_vector_decodes_to_hex() {
        // The IOTA docs print this bech32/hex pair as equivalents.
        let a = decode_address(OFFICIAL_BECH32).unwrap();
        assert_eq!(a.class, AddressClass::Ed25519);
        assert_eq!(a.address_type, Some(0));
        assert_eq!(a.network, Some(Network::Mainnet));
        assert_eq!(a.payload.len(), PAYLOAD_BYTES);
        assert_eq!(a.to_hex(), OFFICIAL_HEX);
        assert_eq!(a.encode(), OFFICIAL_BECH32);
        // And the hex side of the pair classifies as the Hex class.
        let h = decode_address(OFFICIAL_HEX).unwrap();
        assert_eq!(h.class, AddressClass::Hex);
        assert_eq!(h.hash, a.hash);
    }

    #[test]
    fn payload_types_classes_and_lengths() {
        let ed = decode_address(MAINNET_ED_SEQ).unwrap();
        assert_eq!(ed.address_type, Some(ED25519_TYPE));
        assert_eq!(ed.class, AddressClass::Ed25519);
        assert_eq!(ed.hash, hash_seq());
        assert_eq!(ed.payload.len(), PAYLOAD_BYTES);

        let alias = decode_address(MAINNET_ALIAS_SEQ).unwrap();
        assert_eq!(alias.address_type, Some(ALIAS_TYPE));
        assert_eq!(alias.class, AddressClass::Alias);
        assert_eq!(alias.hash, hash_seq());

        let nft = decode_address(MAINNET_NFT_SEQ).unwrap();
        assert_eq!(nft.address_type, Some(NFT_TYPE));
        assert_eq!(nft.class, AddressClass::Nft);
        assert_eq!(nft.hash, hash_seq());

        // The all-zero Ed25519 hash is well-formed and valid.
        let zero = decode_address(MAINNET_ED_ZERO).unwrap();
        assert_eq!(zero.hash, [0u8; HASH_BYTES]);
        assert_eq!(zero.class, AddressClass::Ed25519);

        // Valid checksums, wrong payload lengths: typed BadLength.
        assert_eq!(
            classify(SHORT_32B),
            Classification::Invalid {
                reason: InvalidReason::BadLength { expected: PAYLOAD_BYTES, actual: 32 }
            }
        );
        assert_eq!(
            classify(LONG_34B),
            Classification::Invalid {
                reason: InvalidReason::BadLength { expected: PAYLOAD_BYTES, actual: 34 }
            }
        );
    }

    #[test]
    fn hrp_is_the_network_signal() {
        assert_eq!(decode_address(MAINNET_ED_SEQ).unwrap().network, Some(Network::Mainnet));
        let test = decode_address(TESTNET_ED_SEQ).unwrap();
        assert_eq!(test.network, Some(Network::Testnet));
        assert_eq!(test.hrp.as_deref(), Some("atoi"));
        assert_eq!(test.hash, hash_seq());
        // Shimmer's HRP is a different network/asset: named reject.
        assert_eq!(
            classify(SMR_HRP),
            Classification::Invalid { reason: InvalidReason::UnknownHrp }
        );
    }

    #[test]
    fn bech32m_checksum_rejected() {
        // Same payload, checksum computed with the Bech32m constant:
        // a checksum failure here, by design (IOTA uses Bech32).
        assert_eq!(
            classify(BECH32M_SEQ),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
    }

    #[test]
    fn unsupported_type_byte_named() {
        assert_eq!(
            classify(TYPE1_UNSUPPORTED),
            Classification::Invalid { reason: InvalidReason::UnsupportedType(1) }
        );
    }

    #[test]
    fn hex_form_valid_distinct_class_and_converts() {
        assert_eq!(
            classify(HEX_SEQ),
            Classification::Valid {
                class: AddressClass::Hex,
                network: None,
                form: AddressForm::Hex
            }
        );
        let h = decode_address(HEX_SEQ).unwrap();
        assert_eq!(h.hash, hash_seq());
        assert_eq!(h.address_type, None);
        assert_eq!(h.encode(), HEX_SEQ);
        // Case-insensitive hex digits (docs): uppercase form valid,
        // canonical re-encode is lowercase.
        let upper = format!("0x{}", hash_seq().iter().map(|b| format!("{b:02X}")).collect::<String>());
        assert!(is_valid(&upper));
        assert_eq!(decode_address(&upper).unwrap().encode(), HEX_SEQ);
        // Zero hash is well-formed in hex too.
        assert!(is_valid(HEX_ZERO));
        // Cross-form: hex -> bech32 defaults to the Ed25519 type byte
        // and reproduces the pinned mainnet string for the same hash;
        // bech32 -> hex reproduces the pinned hex string.
        assert_eq!(h.to_bech32(Network::Mainnet), MAINNET_ED_SEQ);
        assert_eq!(decode_address(MAINNET_ED_SEQ).unwrap().to_hex(), HEX_SEQ);
    }

    #[test]
    fn hex_form_rejects_malformed() {
        // Bare 64-hex (no 0x) is a named reject, never misparsed.
        assert_eq!(
            classify(&HEX_SEQ[2..]),
            Classification::Invalid { reason: InvalidReason::MissingHexPrefix }
        );
        // Wrong length and non-hex, each typed.
        assert_eq!(
            classify("0x1234"),
            Classification::Invalid {
                reason: InvalidReason::BadLength { expected: 66, actual: 6 }
            }
        );
        assert_eq!(
            classify(&format!("0x{}", "zz".repeat(32))),
            Classification::Invalid { reason: InvalidReason::BadHex }
        );
    }

    #[test]
    fn legacy_tryte_rejected_as_named_class() {
        assert_eq!(LEGACY_TRYTE_81.len(), 81);
        assert_eq!(
            classify(LEGACY_TRYTE_81),
            Classification::Invalid { reason: InvalidReason::UnsupportedLegacy }
        );
    }

    #[test]
    fn classify_covers_valid_and_invalid_forms() {
        assert_eq!(
            classify(MAINNET_ED_SEQ),
            Classification::Valid {
                class: AddressClass::Ed25519,
                network: Some(Network::Mainnet),
                form: AddressForm::Bech32
            }
        );
        assert_eq!(
            classify(TESTNET_ED_SEQ),
            Classification::Valid {
                class: AddressClass::Ed25519,
                network: Some(Network::Testnet),
                form: AddressForm::Bech32
            }
        );
        assert_eq!(
            classify(""),
            Classification::Invalid { reason: InvalidReason::Empty }
        );
        assert_eq!(
            classify(BAD_CHECKSUM),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        // The il-wallet-core shape fixture: `iota1` + `q` x 57 passes
        // the core's shape rule (62 chars) but is codec-invalid — its
        // checksum does not verify (polymod != 1).
        let core_fixture = format!("iota1{}", "q".repeat(57));
        assert_eq!(core_fixture.len(), 62);
        assert_eq!(
            classify(&core_fixture),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        // The core's invalid fixture is invalid here too.
        assert!(matches!(classify("iota1qqq"), Classification::Invalid { .. }));
    }

    #[test]
    fn encode_decode_identity_per_class() {
        for a in [
            OFFICIAL_BECH32,
            MAINNET_ED_SEQ,
            MAINNET_ED_ZERO,
            TESTNET_ED_SEQ,
            MAINNET_ALIAS_SEQ,
            MAINNET_NFT_SEQ,
            HEX_SEQ,
            HEX_ZERO,
            OFFICIAL_HEX,
        ] {
            let decoded = decode_address(a).unwrap();
            assert_eq!(decoded.encode(), a, "re-encode identity for {a}");
        }
        // Constructed-from-parts encoding reproduces the pinned strings.
        assert_eq!(
            encode_address(AddressClass::Ed25519, Network::Mainnet, &hash_seq()).unwrap(),
            MAINNET_ED_SEQ
        );
        assert_eq!(
            encode_address(AddressClass::Ed25519, Network::Testnet, &hash_seq()).unwrap(),
            TESTNET_ED_SEQ
        );
        assert_eq!(
            encode_address(AddressClass::Alias, Network::Mainnet, &hash_seq()).unwrap(),
            MAINNET_ALIAS_SEQ
        );
        assert_eq!(
            encode_address(AddressClass::Nft, Network::Mainnet, &hash_seq()).unwrap(),
            MAINNET_NFT_SEQ
        );
        assert_eq!(
            encode_address(AddressClass::Ed25519, Network::Mainnet, &[0u8; HASH_BYTES]).unwrap(),
            MAINNET_ED_ZERO
        );
        assert_eq!(encode_hex(&hash_seq()), HEX_SEQ);
    }
}
