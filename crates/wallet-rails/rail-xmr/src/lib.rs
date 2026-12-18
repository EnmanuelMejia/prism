//! `rail-xmr` — Monero (XMR) address codec core (pure, no I/O, no network).
//!
//! Charter (spec row W-8): "**XMR (Monero) privacy rail** *(owner
//! extension, by explicit name)* — stated plainly: XMR is **not** ISO
//! 20022-aligned; it is a default rail by the owner's order, not by
//! the standard | Dedicated Monero adapter — a separate design from
//! the BIP-39 chains: Monero's own wallet protocol (subaddresses,
//! view/spend keys, restore-height scanning) and its 25-word seed
//! scheme (Q-32)". XMR is NOT in spec row W-7's ISO 20022-aligned
//! list (XRP + XLM, plus XDC, ALGO, ADA, HBAR, IOTA); it is a default
//! rail by explicit owner order only. `il-wallet-core` records the
//! same distinction: `Rail::Xmr` is "owner-named privacy rail, NOT
//! ISO 20022 (W-8)".
//!
//! This crate builds the part that needs no external stack: the
//! complete Monero address codec layer (standard, integrated and
//! subaddresses across mainnet, testnet and stagenet) with REAL
//! checksum verification, following the landed `rail-xrp` /
//! `rail-evm` pattern (typed classify API, in-module tests named
//! after behaviours, every pinned vector independently verified
//! before it was pinned). No dependency was added: Keccak-256 is
//! implemented in-crate from FIPS 202 exactly as `rail-evm` /
//! `rail-xdc` did (the workspace lockfile/cache holds no Keccak
//! crate usable offline), and Monero block Base58 is implemented
//! in-crate from Monero's own `src/common/base58.cpp`.
//!
//! # Monero Base58 is NOT Bitcoin Base58
//!
//! The ALPHABET is the Bitcoin order
//! (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`),
//! but the ENCODING is block-wise: the data is split into 8-byte
//! blocks, each block is read as a big-endian integer and encoded as
//! EXACTLY 11 Base58 characters (left-padded with `1`, the zero
//! digit). The final partial block of `n` bytes (1..=7) is encoded
//! as a fixed number of characters given by Monero's
//! `encoded_block_sizes` table `{0, 2, 3, 5, 6, 7, 9, 10, 11}`
//! (index = byte count): 1→2, 2→3, 3→5, 4→6, 5→7, 6→9, 7→10.
//! Decoding enforces that table: a final encoded block of 1, 4 or 8
//! characters is `InvalidBlockLength`, and a block whose value does
//! not fit in the byte count its encoded length implies is
//! `BlockOverflow` (both checks are Monero's own decode rules).
//! Reading a Monero address as one long Bitcoin-style Base58 number
//! produces entirely different bytes.
//!
//! # Address layouts
//!
//! Every address is block-Base58 of:
//! `varint(network byte) || [payment ID] || spend pubkey (32) ||
//! view pubkey (32) || checksum (4)`, where the checksum is the
//! first 4 bytes of Keccak-256 of all preceding bytes and is
//! VERIFIED on every decode. All nine network bytes below are
//! < 128, so the varint encoding is exactly the single byte itself.
//!
//! - Standard: network byte only + keys + checksum = 69 bytes →
//!   95 chars. Mainnet 18, testnet 53, stagenet 24.
//! - Integrated: network byte + 8-byte payment ID + keys + checksum
//!   = 77 bytes → 106 chars. Mainnet 19, testnet 54, stagenet 25.
//! - Subaddress: same layout as standard. Mainnet 42, testnet 63,
//!   stagenet 36.
//!
//! # Class / network decision (codec level)
//!
//! ALL nine (class × network) combinations are `Valid` classes in
//! this codec, mirroring the codec-level completeness of the other
//! rails (`rail-xrp` accepts mainnet AND testnet X-addresses;
//! `rail-btc` accepts its testnet forms at codec level). Which
//! networks the WALLET may use is a network POLICY, and policy
//! belongs to the wiring lane (`il-wallet-core`), not the codec.
//! Any other network byte — including the unofficial "featured"
//! bytes (mainnet 70, testnet 111, stagenet 86), which are not a
//! W-8 class — is `UnknownNetworkByte` carrying the byte. A decoded
//! length that contradicts the class its network byte names (e.g.
//! an integrated byte over a 69-byte payload) is `BadLength`.
//!
//! # Relationship to `il-wallet-core`'s current XMR shape rule
//!
//! The core's XMR arm (read-only; unchanged by this lane) accepts
//! iff: the (trimmed) string starts with `4` or `8`, its length is
//! 95 or 106, and every character is in its `BASE58` constant (the
//! Bitcoin-order alphabet string — the same character SET and, for
//! Monero, also the same ORDER as this codec's alphabet; unlike the
//! XRP case there is no permutation divergence here).
//!
//! What the core's shape rule accepts that this codec REJECTS:
//!
//! - its own valid fixture `4` + `A`×94 (95 chars): block-decodes
//!   cleanly, but its Keccak-256 checksum does not match —
//!   `BadChecksum` here (pinned in tests);
//! - any 95/106-char `4…`/`8…` set-valid string with a bad checksum
//!   (`BadChecksum`), a block-overflow or invalid block length
//!   (`BlockOverflow` / `InvalidBlockLength`), or an unknown
//!   network byte under a valid checksum (`UnknownNetworkByte`);
//! (A checksummed address under the unofficial featured byte 70
//! starts with `C`, so the core rejects it too — it is not a
//! divergence in either direction; this codec rejects it as
//! `UnknownNetworkByte`.)
//!
//! What this codec accepts that the core's shape rule REJECTS:
//!
//! - every testnet and stagenet address (all three classes): their
//!   first characters are `9`/`A`/`B` (testnet) or `5`/`7`
//!   (stagenet), never `4`/`8`, so the core's prefix rule rejects
//!   them outright, while this codec accepts them as first-class
//!   valid forms;
//! - mainnet subaddresses starting with `8` and standard/integrated
//!   starting with `4` are accepted by both (when checksummed
//!   correctly) — nothing this codec accepts on mainnet fails the
//!   core's length/charset rules, only its prefix rule for the
//!   non-mainnet networks.
//!
//! The core is unchanged by this lane; wiring it to this codec is a
//! follow-up.
//!
//! NOT built here (remains for the XMR rail): keys (spend/view key
//! derivation, subaddress derivation), the 25-word seed scheme,
//! signing, restore-height scanning, and any chain / node
//! interaction — none built. `il-wallet-core` wiring is a VM
//! follow-up, not this lane.

use std::fmt;

// ===========================================================================
// Keccak-256 (FIPS 202 Keccak, in-crate — same implementation as rail-evm)
// ===========================================================================

/// Keccak-f[1600] round constants (FIPS 202, iota step).
const KECCAKF_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a,
    0x8000_0000_8000_8000, 0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008a,
    0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089,
    0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a, 0x8000_0000_8000_8081,
    0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

/// Rho rotation offsets, in the pi-lane traversal order.
const KECCAKF_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Pi lane permutation, in the rho traversal order.
const KECCAKF_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f[1600] permutation over 25 little-endian 64-bit lanes.
fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        // Theta.
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            let mut j = 0;
            while j < 25 {
                state[j + i] ^= t;
                j += 5;
            }
        }
        // Rho + Pi.
        let mut t = state[1];
        for i in 0..24 {
            let j = KECCAKF_PILN[i];
            let tmp = state[j];
            state[j] = t.rotate_left(KECCAKF_ROTC[i]);
            t = tmp;
        }
        // Chi.
        let mut j = 0;
        while j < 25 {
            let mut bc = [0u64; 5];
            bc.copy_from_slice(&state[j..j + 5]);
            for i in 0..5 {
                state[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
            j += 5;
        }
        // Iota.
        state[0] ^= KECCAKF_RC[round];
    }
}

/// Keccak-256 rate in bytes (1088-bit rate, 512-bit capacity).
const KECCAK256_RATE: usize = 136;

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), KECCAK256_RATE);
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(chunk);
        state[i] ^= u64::from_le_bytes(lane);
    }
}

/// Keccak-256 digest of `data` (Keccak suffix `01`, pad10*1 — the
/// original Keccak padding Monero uses, NOT FIPS SHA3's `0110`).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(KECCAK256_RATE);
    for block in &mut chunks {
        absorb_block(&mut state, block);
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut block = [0u8; KECCAK256_RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x01;
    block[KECCAK256_RATE - 1] |= 0x80;
    absorb_block(&mut state, &block);
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ===========================================================================
// Typed errors (mirrors the landed rail-xrp / rail-evm classify shape)
// ===========================================================================

/// Typed failure reasons for a Monero address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// A character outside the Base58 alphabet.
    InvalidChar(char),
    /// An encoded block whose character count is not in Monero's
    /// `encoded_block_sizes` table (a final block of 1, 4 or 8
    /// characters); carries the block's character count.
    InvalidBlockLength { encoded_block_chars: usize },
    /// A block whose Base58 value does not fit in the byte count
    /// its encoded length implies; carries the block's character
    /// count.
    BlockOverflow { encoded_block_chars: usize },
    /// The string block-decodes to a byte count that is not the
    /// count its form requires (69 standard/subaddress, 77
    /// integrated — including a count that contradicts the class
    /// its network byte names); carries the decoded byte count.
    BadLength { decoded_bytes: usize },
    /// The trailing 4-byte Keccak-256 checksum does not match the
    /// payload it covers.
    BadChecksum,
    /// The network byte is not one of the nine W-8 codec bytes
    /// (standard/integrated/subaddress × mainnet/testnet/stagenet);
    /// carries the byte. The unofficial "featured" bytes (70/111/86)
    /// land here too — they are not a W-8 class.
    UnknownNetworkByte { byte: u8 },
    /// Encoding an integrated address was asked for without a
    /// payment ID.
    MissingPaymentId,
    /// Encoding a standard or subaddress was asked for WITH a
    /// payment ID (those layouts have no payment-ID field).
    UnexpectedPaymentId,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty address"),
            Self::InvalidChar(c) => write!(f, "invalid base58 character {c:?}"),
            Self::InvalidBlockLength { encoded_block_chars } => write!(
                f,
                "encoded block of {encoded_block_chars} chars is not in Monero's block-size table"
            ),
            Self::BlockOverflow { encoded_block_chars } => write!(
                f,
                "encoded block of {encoded_block_chars} chars overflows its implied byte count"
            ),
            Self::BadLength { decoded_bytes } => write!(
                f,
                "decoded to {decoded_bytes} bytes, expected 69 (standard/subaddress) or 77 (integrated)"
            ),
            Self::BadChecksum => write!(f, "Keccak-256 checksum mismatch"),
            Self::UnknownNetworkByte { byte } => {
                write!(f, "unknown network byte {byte} (not a W-8 standard/integrated/subaddress byte)")
            }
            Self::MissingPaymentId => write!(f, "integrated address requires an 8-byte payment ID"),
            Self::UnexpectedPaymentId => {
                write!(f, "standard/subaddress layouts carry no payment ID")
            }
        }
    }
}

/// Error type for the strict decode / encode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid XMR address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

// ===========================================================================
// Monero block Base58 (Bitcoin-order alphabet, 8-byte blocks)
// ===========================================================================

/// The Base58 alphabet in Monero's order — the Bitcoin order. Digit
/// value = position in this string; `1` is the zero digit used for
/// left-padding blocks.
pub const BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Monero's `encoded_block_sizes` table (from `base58.cpp`): the
/// encoded character count for a block of `n` bytes, indexed by `n`
/// (0..=8). A full 8-byte block is exactly 11 characters.
pub const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

/// Byte count implied by an encoded block length, per the table;
/// `None` for lengths the table does not contain (1, 4, 8, >11).
fn decoded_block_bytes(encoded_chars: usize) -> Option<usize> {
    ENCODED_BLOCK_SIZES
        .iter()
        .position(|&s| s == encoded_chars)
        .filter(|&n| n > 0)
}

fn base58_value(c: char) -> Option<u8> {
    BASE58_ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u8)
}

/// Block-Base58 encoding (Monero form): 8-byte big-endian blocks,
/// each rendered at the fixed width its byte count implies,
/// left-padded with `1`. The empty input encodes to `""`.
pub fn block_base58_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for block in data.chunks(8) {
        let mut val: u128 = 0;
        for &b in block {
            val = (val << 8) | b as u128;
        }
        let mut digits = String::new();
        let mut v = val;
        while v > 0 {
            digits.push(BASE58_ALPHABET[(v % 58) as usize] as char);
            v /= 58;
        }
        let width = ENCODED_BLOCK_SIZES[block.len()];
        for _ in digits.len()..width {
            out.push(BASE58_ALPHABET[0] as char);
        }
        out.extend(digits.chars().rev());
    }
    out
}

/// Block-Base58 decoding (Monero form), enforcing the block-size
/// table and the per-block overflow rule. Every block except the
/// last is exactly 11 characters; the last block's length must be a
/// table entry.
pub fn block_base58_decode(s: &str) -> Result<Vec<u8>, AddressError> {
    if s.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    // Validate the charset up front so a bad character is reported
    // as itself, not as a downstream block failure.
    for c in s.chars() {
        if base58_value(c).is_none() {
            return Err(AddressError(InvalidReason::InvalidChar(c)));
        }
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < chars.len() {
        let remaining = chars.len() - pos;
        let block_chars = remaining.min(11);
        let byte_count = decoded_block_bytes(block_chars).ok_or(AddressError(
            InvalidReason::InvalidBlockLength {
                encoded_block_chars: block_chars,
            },
        ))?;
        let mut val: u128 = 0;
        for &c in &chars[pos..pos + block_chars] {
            val = val * 58 + base58_value(c).unwrap() as u128;
        }
        if val >= (1u128 << (8 * byte_count)) {
            return Err(AddressError(InvalidReason::BlockOverflow {
                encoded_block_chars: block_chars,
            }));
        }
        let bytes = val.to_be_bytes();
        out.extend_from_slice(&bytes[16 - byte_count..]);
        pos += block_chars;
    }
    Ok(out)
}

// ===========================================================================
// Networks, classes, and the address layouts
// ===========================================================================

/// Spend / view public key length in bytes.
pub const KEY_BYTES: usize = 32;
/// Payment ID length in bytes (integrated addresses).
pub const PAYMENT_ID_BYTES: usize = 8;
/// Total decoded length of a standard/subaddress address:
/// 1 + 32 + 32 + 4.
pub const STANDARD_DECODED_BYTES: usize = 69;
/// Total decoded length of an integrated address: 1 + 8 + 32 + 32 + 4.
pub const INTEGRATED_DECODED_BYTES: usize = 77;
/// Encoded length of a standard/subaddress address.
pub const STANDARD_CHARS: usize = 95;
/// Encoded length of an integrated address.
pub const INTEGRATED_CHARS: usize = 106;

/// The network an address is intended for, from its network byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
    Stagenet,
}

impl Network {
    /// True for test networks (Testnet / Stagenet).
    pub fn is_test(self) -> bool {
        matches!(self, Self::Testnet | Self::Stagenet)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mainnet => write!(f, "mainnet"),
            Self::Testnet => write!(f, "testnet"),
            Self::Stagenet => write!(f, "stagenet"),
        }
    }
}

/// The address class, from its network byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressClass {
    Standard,
    Integrated,
    Subaddress,
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => write!(f, "standard"),
            Self::Integrated => write!(f, "integrated"),
            Self::Subaddress => write!(f, "subaddress"),
        }
    }
}

/// The network byte for a (class, network) pair — the complete W-8
/// codec table.
pub fn network_byte(class: AddressClass, network: Network) -> u8 {
    use AddressClass::*;
    use Network::*;
    match (class, network) {
        (Standard, Mainnet) => 18,
        (Integrated, Mainnet) => 19,
        (Subaddress, Mainnet) => 42,
        (Standard, Testnet) => 53,
        (Integrated, Testnet) => 54,
        (Subaddress, Testnet) => 63,
        (Standard, Stagenet) => 24,
        (Integrated, Stagenet) => 25,
        (Subaddress, Stagenet) => 36,
    }
}

/// The (class, network) a network byte names; `None` for any byte
/// outside the nine-byte W-8 codec table.
pub fn class_and_network(byte: u8) -> Option<(AddressClass, Network)> {
    use AddressClass::*;
    use Network::*;
    Some(match byte {
        18 => (Standard, Mainnet),
        19 => (Integrated, Mainnet),
        42 => (Subaddress, Mainnet),
        53 => (Standard, Testnet),
        54 => (Integrated, Testnet),
        63 => (Subaddress, Testnet),
        24 => (Standard, Stagenet),
        25 => (Integrated, Stagenet),
        36 => (Subaddress, Stagenet),
        _ => return None,
    })
}

/// A decoded Monero address: its class and network, the spend and
/// view public keys, and the payment ID (integrated addresses only;
/// `None` for standard and subaddresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DecodedAddress {
    pub class: AddressClass,
    pub network: Network,
    pub network_byte: u8,
    pub spend_key: [u8; KEY_BYTES],
    pub view_key: [u8; KEY_BYTES],
    pub payment_id: Option<[u8; PAYMENT_ID_BYTES]>,
}

impl DecodedAddress {
    /// Re-encode this address; the exact inverse of
    /// [`decode_address`].
    pub fn encode(&self) -> String {
        encode_address(
            self.class,
            self.network,
            &self.spend_key,
            &self.view_key,
            self.payment_id.as_ref(),
        )
        .expect("a decoded address always re-encodes")
    }
}

/// Encode an address from its parts; the exact inverse of
/// [`decode_address`]. Integrated addresses REQUIRE a payment ID
/// (`MissingPaymentId` without one); standard and subaddresses
/// REFUSE one (`UnexpectedPaymentId`).
pub fn encode_address(
    class: AddressClass,
    network: Network,
    spend_key: &[u8; KEY_BYTES],
    view_key: &[u8; KEY_BYTES],
    payment_id: Option<&[u8; PAYMENT_ID_BYTES]>,
) -> Result<String, AddressError> {
    let mut payload = Vec::with_capacity(INTEGRATED_DECODED_BYTES - 4);
    payload.push(network_byte(class, network));
    match (class, payment_id) {
        (AddressClass::Integrated, Some(pid)) => payload.extend_from_slice(pid),
        (AddressClass::Integrated, None) => {
            return Err(AddressError(InvalidReason::MissingPaymentId))
        }
        (_, Some(_)) => return Err(AddressError(InvalidReason::UnexpectedPaymentId)),
        (_, None) => {}
    }
    payload.extend_from_slice(spend_key);
    payload.extend_from_slice(view_key);
    let checksum = keccak256(&payload);
    payload.extend_from_slice(&checksum[..4]);
    Ok(block_base58_encode(&payload))
}

/// Encode a standard address from its keys and network.
pub fn encode_standard_address(
    network: Network,
    spend_key: &[u8; KEY_BYTES],
    view_key: &[u8; KEY_BYTES],
) -> String {
    encode_address(AddressClass::Standard, network, spend_key, view_key, None)
        .expect("standard encoding cannot fail")
}

/// Encode an integrated address from its keys, network and payment ID.
pub fn encode_integrated_address(
    network: Network,
    spend_key: &[u8; KEY_BYTES],
    view_key: &[u8; KEY_BYTES],
    payment_id: &[u8; PAYMENT_ID_BYTES],
) -> String {
    encode_address(
        AddressClass::Integrated,
        network,
        spend_key,
        view_key,
        Some(payment_id),
    )
    .expect("integrated encoding with a payment ID cannot fail")
}

/// Encode a subaddress from its keys and network.
pub fn encode_subaddress(
    network: Network,
    spend_key: &[u8; KEY_BYTES],
    view_key: &[u8; KEY_BYTES],
) -> String {
    encode_address(AddressClass::Subaddress, network, spend_key, view_key, None)
        .expect("subaddress encoding cannot fail")
}

fn decoded_from_raw(raw: &[u8]) -> Result<DecodedAddress, AddressError> {
    if raw.len() != STANDARD_DECODED_BYTES && raw.len() != INTEGRATED_DECODED_BYTES {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let (payload, stored) = raw.split_at(raw.len() - 4);
    if keccak256(payload)[..4] != *stored {
        return Err(AddressError(InvalidReason::BadChecksum));
    }
    let byte = payload[0];
    let (class, network) = class_and_network(byte).ok_or(AddressError(
        InvalidReason::UnknownNetworkByte { byte },
    ))?;
    // The decoded length must match the class the network byte names.
    let expected = match class {
        AddressClass::Integrated => INTEGRATED_DECODED_BYTES,
        _ => STANDARD_DECODED_BYTES,
    };
    if raw.len() != expected {
        return Err(AddressError(InvalidReason::BadLength {
            decoded_bytes: raw.len(),
        }));
    }
    let mut pos = 1;
    let payment_id = if class == AddressClass::Integrated {
        let mut pid = [0u8; PAYMENT_ID_BYTES];
        pid.copy_from_slice(&payload[pos..pos + PAYMENT_ID_BYTES]);
        pos += PAYMENT_ID_BYTES;
        Some(pid)
    } else {
        None
    };
    let mut spend_key = [0u8; KEY_BYTES];
    spend_key.copy_from_slice(&payload[pos..pos + KEY_BYTES]);
    pos += KEY_BYTES;
    let mut view_key = [0u8; KEY_BYTES];
    view_key.copy_from_slice(&payload[pos..pos + KEY_BYTES]);
    Ok(DecodedAddress {
        class,
        network,
        network_byte: byte,
        spend_key,
        view_key,
        payment_id,
    })
}

/// Decode a Monero address, VERIFYING its block encoding, its
/// decoded length, its Keccak-256 checksum, and its network byte.
/// The input is trimmed first (mirroring `il-wallet-core`).
pub fn decode_address(address: &str) -> Result<DecodedAddress, AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError(InvalidReason::Empty));
    }
    let raw = block_base58_decode(a)?;
    decoded_from_raw(&raw)
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-xrp)
// ===========================================================================

/// Which valid form an address string is, with everything the form
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressKind {
    Standard { network: Network },
    Integrated {
        network: Network,
        payment_id: [u8; PAYMENT_ID_BYTES],
    },
    Subaddress { network: Network },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully verified address: block encoding, length, network
    /// byte AND Keccak-256 checksum all checked.
    Valid { kind: AddressKind },
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification of a Monero address string
/// (standard, integrated or subaddress, on any of the three
/// networks).
pub fn classify(address: &str) -> Classification {
    match decode_address(address) {
        Ok(d) => {
            let kind = match d.class {
                AddressClass::Standard => AddressKind::Standard { network: d.network },
                AddressClass::Integrated => AddressKind::Integrated {
                    network: d.network,
                    payment_id: d.payment_id.expect("integrated carries a payment ID"),
                },
                AddressClass::Subaddress => AddressKind::Subaddress { network: d.network },
            };
            Classification::Valid { kind }
        }
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

/// Convenience boolean: is this a fully valid Monero address
/// (block encoding + length + network byte + checksum verified —
/// not shape alone)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests — every expected string below was computed INDEPENDENTLY of
// this crate (a from-spec Python reimplementation: pure-Python
// Keccak-256 self-tested against the published Keccak-256 vectors,
// plus Monero block Base58 built from base58.cpp's
// encoded_block_sizes table) and cross-checked there before being
// pinned here. Two additional strings are PUBLISHED example
// addresses from the monero-oxide documentation: both were verified
// under the independent Python implementation (block decode,
// Keccak-256 checksum, exact re-encode) before pinning; they are
// NOT a same-keys pair (their decoded key streams differ).
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Python-pinned keys: spend = 00..1f, view = 20..3f.
    const SPEND: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const VIEW: [u8; 32] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
        0x3e, 0x3f,
    ];
    /// Python-pinned keys for subaddresses: spend = a0..bf, view = c0..df.
    const SPEND2: [u8; 32] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd,
        0xbe, 0xbf,
    ];
    const VIEW2: [u8; 32] = [
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce,
        0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
        0xde, 0xdf,
    ];
    const PAYID: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    const PAYID2: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];

    const STD_MAINNET: &str =
        "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBUS";
    const INT_MAINNET: &str =
        "4BMzkK7uaiS2LcPcZtZL7F2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ88ML4r2";
    const SUB_MAINNET: &str =
        "88YJxZP67QqV3W3YPX8dAVWPR5VmrTzcdXjL7TABoN4mZ5F9QYX8jWuaRABMvrU6y3bm5DKKBoURBd6zFGhX8qsKSB3PnGd";
    const STD_TESTNET: &str =
        "9sAfEtjkh9X2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8DgTyWM";
    const INT_TESTNET: &str =
        "A2uYEZnAs5Y2LcPcZtZL7F2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ87zjhVX";
    const SUB_TESTNET: &str =
        "BeGSFWaSt2hV3W3YPX8dAVWPR5VmrTzcdXjL7TABoN4mZ5F9QYX8jWuaRABMvrU6y3bm5DKKBoURBd6zFGhX8qsKSB8Rth4";
    const STD_STAGENET: &str =
        "51q9qUzT4PX2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8BEx4kx";
    const INT_STAGENET: &str =
        "5KyFYaTdgCZYnEp9UvKzoP2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89PXoBV";
    const SUB_STAGENET: &str =
        "78LGsiU8TojV3W3YPX8dAVWPR5VmrTzcdXjL7TABoN4mZ5F9QYX8jWuaRABMvrU6y3bm5DKKBoURBd6zFGhX8qsKSAqtdxM";

    #[test]
    fn keccak256_known_vectors() {
        // Published Keccak-256 vectors (Keccak padding, not SHA3).
        assert_eq!(
            hex32(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex32(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        assert_eq!(
            hex32(&keccak256(b"hello world")),
            "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"
        );
        assert_eq!(
            hex32(&keccak256(b"The quick brown fox jumps over the lazy dog")),
            "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"
        );
    }

    #[test]
    fn block_base58_block_sizes_and_round_trip() {
        // The table is Monero's, verbatim.
        assert_eq!(ENCODED_BLOCK_SIZES, [0, 2, 3, 5, 6, 7, 9, 10, 11]);
        assert_eq!(
            std::str::from_utf8(BASE58_ALPHABET).unwrap(),
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        );
        // Every partial-block width: n zero bytes encode to n-width
        // all-`1` strings and back.
        for n in 1..=8usize {
            let data = vec![0u8; n];
            let enc = block_base58_encode(&data);
            assert_eq!(enc.len(), ENCODED_BLOCK_SIZES[n], "n={n}");
            assert!(enc.chars().all(|c| c == '1'), "n={n}");
            assert_eq!(block_base58_decode(&enc).unwrap(), data, "n={n}");
        }
        // Address-sized payloads: 69 bytes -> 95 chars, 77 -> 106.
        let p69: Vec<u8> = (0u8..69).collect();
        let e69 = block_base58_encode(&p69);
        assert_eq!(e69.len(), 95);
        assert_eq!(block_base58_decode(&e69).unwrap(), p69);
        let p77: Vec<u8> = (0u8..77).collect();
        assert_eq!(block_base58_encode(&p77).len(), 106);
        assert_eq!(block_base58_decode(&block_base58_encode(&p77)).unwrap(), p77);
        // All-0xff and all-zero payloads round-trip.
        for payload in [vec![0xffu8; 69], vec![0u8; 69], vec![0xffu8; 8]] {
            assert_eq!(
                block_base58_decode(&block_base58_encode(&payload)).unwrap(),
                payload
            );
        }
        assert_eq!(block_base58_encode(&[]), "");
        assert_eq!(
            block_base58_decode(""),
            Err(AddressError(InvalidReason::Empty))
        );
        // Excluded look-alike characters are rejected as themselves.
        for bad in ['0', 'O', 'I', 'l'] {
            assert_eq!(
                block_base58_decode(&bad.to_string()),
                Err(AddressError(InvalidReason::InvalidChar(bad))),
                "{bad}"
            );
        }
    }

    #[test]
    fn block_base58_rejects_invalid_block_lengths_and_overflow() {
        // Final encoded blocks of 1, 4 or 8 chars are not in the
        // table (Python-verified reject set).
        for (s, chars) in [("1", 1usize), ("1111", 4), ("11111111", 8)] {
            assert_eq!(
                block_base58_decode(s),
                Err(AddressError(InvalidReason::InvalidBlockLength {
                    encoded_block_chars: chars
                })),
                "{s}"
            );
        }
        // A longer string whose FINAL block is a bad length too:
        // 11 + 1 = 12 chars.
        assert_eq!(
            block_base58_decode("111111111111"),
            Err(AddressError(InvalidReason::InvalidBlockLength {
                encoded_block_chars: 1
            }))
        );
        // Overflow: `z`×11 is a value far beyond 2^64-1, so it does
        // not fit the 8 bytes an 11-char block implies.
        assert_eq!(
            block_base58_decode("zzzzzzzzzzz"),
            Err(AddressError(InvalidReason::BlockOverflow {
                encoded_block_chars: 11
            }))
        );
        // Overflow in a partial block: the standard mainnet vector
        // truncated to 94 chars leaves a 6-char final block whose
        // value does not fit 4 bytes (Python-verified).
        assert_eq!(
            block_base58_decode(&STD_MAINNET[..94]),
            Err(AddressError(InvalidReason::BlockOverflow {
                encoded_block_chars: 6
            }))
        );
    }

    #[test]
    fn standard_mainnet_valid_decodes_and_encodes() {
        assert_eq!(STD_MAINNET.len(), STANDARD_CHARS);
        let d = decode_address(STD_MAINNET).unwrap();
        assert_eq!(d.class, AddressClass::Standard);
        assert_eq!(d.network, Network::Mainnet);
        assert_eq!(d.network_byte, 18);
        assert_eq!(d.spend_key, SPEND);
        assert_eq!(d.view_key, VIEW);
        assert_eq!(d.payment_id, None);
        // Encode is the exact inverse, via every entry point.
        assert_eq!(encode_standard_address(Network::Mainnet, &SPEND, &VIEW), STD_MAINNET);
        assert_eq!(
            encode_address(AddressClass::Standard, Network::Mainnet, &SPEND, &VIEW, None)
                .unwrap(),
            STD_MAINNET
        );
        assert_eq!(d.encode(), STD_MAINNET);
        // Trimming mirrors the core.
        assert_eq!(
            decode_address(&format!("  {STD_MAINNET}  ")).unwrap(),
            d
        );
        // Edge keys (Python-pinned): all-zero and all-0xff.
        assert_eq!(
            encode_standard_address(Network::Mainnet, &[0u8; 32], &[0u8; 32]),
            "41d7FXjswpK1111111111111111111111111111111111111111111111111111111111111111111111111111112KhNi4"
        );
        assert_eq!(
            encode_standard_address(Network::Mainnet, &[0xffu8; 32], &[0xffu8; 32]),
            "4BKnGLZNZ5pjpXCZedGfVQjpXCZedGfVQjpXCZedGfVQjpXCZedGfVQjpXCZedGfVQjpXCZedGfVQjpXCZedGfVQVmzCh57"
        );
    }

    #[test]
    fn published_example_addresses_verify() {
        // Published example addresses from the monero-oxide
        // documentation, each verified under the independent Python
        // implementation (block decode + Keccak-256 checksum + exact
        // re-encode) before pinning. They are NOT a same-keys pair.
        let published_std =
            "4B33mFPMq6mKi7Eiyd5XuyKRVMGVZz1Rqb9ZTyGApXW5d1aT7UBDZ89ewmnWFkzJ5wPd2SFbn313vCT8a4E2Qf4KQH4pNey";
        let d = decode_address(published_std).unwrap();
        assert_eq!(d.class, AddressClass::Standard);
        assert_eq!(d.network, Network::Mainnet);
        assert_eq!(
            d.spend_key,
            [
                0xf8, 0x63, 0x16, 0x61, 0xf6, 0xab, 0x4e, 0x6f, 0xda, 0x31, 0x0c, 0x79, 0x73, 0x30,
                0xd8, 0x6e, 0x23, 0xa6, 0x82, 0xf2, 0x0d, 0x5b, 0xc8, 0xcc, 0x27, 0xb1, 0x80, 0x51,
                0x19, 0x1f, 0x16, 0xd7,
            ]
        );
        assert_eq!(
            d.view_key,
            [
                0x4a, 0x15, 0x35, 0x06, 0x3a, 0xd1, 0xfe, 0xe2, 0xda, 0xbb, 0xf9, 0x09, 0xd4, 0xfd,
                0x9a, 0x87, 0x3e, 0x29, 0x54, 0x1b, 0x40, 0x1f, 0x09, 0x44, 0x75, 0x4e, 0x17, 0xc9,
                0xa4, 0x18, 0x20, 0xce,
            ]
        );
        assert_eq!(d.encode(), published_std);
        let published_int =
            "4Ljin4CrSNHKi7Eiyd5XuyKRVMGVZz1Rqb9ZTyGApXW5d1aT7UBDZ89ewmnWFkzJ5wPd2SFbn313vCT8a4E2Qf4KbaTH6MnpXSn88oBX35";
        let di = decode_address(published_int).unwrap();
        assert_eq!(di.class, AddressClass::Integrated);
        assert_eq!(di.network, Network::Mainnet);
        assert_eq!(
            di.payment_id,
            Some([0xf8, 0x63, 0x16, 0x61, 0xf6, 0xab, 0x4e, 0x6f])
        );
        assert_eq!(di.encode(), published_int);
    }

    #[test]
    fn integrated_address_payment_id_round_trip() {
        assert_eq!(INT_MAINNET.len(), INTEGRATED_CHARS);
        let d = decode_address(INT_MAINNET).unwrap();
        assert_eq!(d.class, AddressClass::Integrated);
        assert_eq!(d.network, Network::Mainnet);
        assert_eq!(d.network_byte, 19);
        assert_eq!(d.payment_id, Some(PAYID));
        assert_eq!(d.spend_key, SPEND);
        assert_eq!(d.view_key, VIEW);
        assert_eq!(
            encode_integrated_address(Network::Mainnet, &SPEND, &VIEW, &PAYID),
            INT_MAINNET
        );
        assert_eq!(d.encode(), INT_MAINNET);
        // The payment ID is load-bearing: a different ID is a
        // different address, and it decodes back to that ID.
        let other = encode_integrated_address(Network::Mainnet, &SPEND, &VIEW, &PAYID2);
        assert_ne!(other, INT_MAINNET);
        assert_eq!(decode_address(&other).unwrap().payment_id, Some(PAYID2));
        // Encode-side payment-ID discipline is typed.
        assert_eq!(
            encode_address(AddressClass::Integrated, Network::Mainnet, &SPEND, &VIEW, None),
            Err(AddressError(InvalidReason::MissingPaymentId))
        );
        assert_eq!(
            encode_address(
                AddressClass::Standard,
                Network::Mainnet,
                &SPEND,
                &VIEW,
                Some(&PAYID)
            ),
            Err(AddressError(InvalidReason::UnexpectedPaymentId))
        );
        assert_eq!(
            encode_address(
                AddressClass::Subaddress,
                Network::Mainnet,
                &SPEND,
                &VIEW,
                Some(&PAYID)
            ),
            Err(AddressError(InvalidReason::UnexpectedPaymentId))
        );
    }

    #[test]
    fn subaddress_class_decodes_and_encodes() {
        let d = decode_address(SUB_MAINNET).unwrap();
        assert_eq!(d.class, AddressClass::Subaddress);
        assert_eq!(d.network, Network::Mainnet);
        assert_eq!(d.network_byte, 42);
        assert_eq!(d.spend_key, SPEND2);
        assert_eq!(d.view_key, VIEW2);
        assert_eq!(d.payment_id, None);
        assert_eq!(encode_subaddress(Network::Mainnet, &SPEND2, &VIEW2), SUB_MAINNET);
        assert_eq!(d.encode(), SUB_MAINNET);
        // A subaddress is 95 chars like a standard address, but its
        // network byte (and hence its encoding) differs.
        assert_eq!(SUB_MAINNET.len(), STANDARD_CHARS);
        assert_ne!(SUB_MAINNET, STD_MAINNET);
    }

    #[test]
    fn testnet_and_stagenet_classes_all_valid() {
        // Every non-mainnet class is a first-class Valid form at
        // codec level (Python-pinned strings).
        let cases: [(&str, AddressClass, Network, u8); 6] = [
            (STD_TESTNET, AddressClass::Standard, Network::Testnet, 53),
            (INT_TESTNET, AddressClass::Integrated, Network::Testnet, 54),
            (SUB_TESTNET, AddressClass::Subaddress, Network::Testnet, 63),
            (STD_STAGENET, AddressClass::Standard, Network::Stagenet, 24),
            (INT_STAGENET, AddressClass::Integrated, Network::Stagenet, 25),
            (SUB_STAGENET, AddressClass::Subaddress, Network::Stagenet, 36),
        ];
        for (addr, class, network, byte) in cases {
            let d = decode_address(addr).unwrap();
            assert_eq!(d.class, class, "{addr}");
            assert_eq!(d.network, network, "{addr}");
            assert_eq!(d.network_byte, byte, "{addr}");
            assert!(d.network.is_test(), "{addr}");
            assert_eq!(d.encode(), addr, "{addr}");
        }
        assert!(!Network::Mainnet.is_test());
        // The network-byte table is exactly the nine W-8 bytes.
        for (class, network, byte) in [
            (AddressClass::Standard, Network::Mainnet, 18u8),
            (AddressClass::Integrated, Network::Mainnet, 19),
            (AddressClass::Subaddress, Network::Mainnet, 42),
            (AddressClass::Standard, Network::Testnet, 53),
            (AddressClass::Integrated, Network::Testnet, 54),
            (AddressClass::Subaddress, Network::Testnet, 63),
            (AddressClass::Standard, Network::Stagenet, 24),
            (AddressClass::Integrated, Network::Stagenet, 25),
            (AddressClass::Subaddress, Network::Stagenet, 36),
        ] {
            assert_eq!(network_byte(class, network), byte);
            assert_eq!(class_and_network(byte), Some((class, network)));
        }
    }

    #[test]
    fn encode_decode_exact_inverses_for_every_class() {
        // All nine (class × network) Python-pinned vectors:
        // decode -> encode is the identity on the string, and
        // encode -> decode is the identity on the parts.
        let cases: [(&str, AddressClass, Network, [u8; 32], [u8; 32], Option<[u8; 8]>); 9] = [
            (STD_MAINNET, AddressClass::Standard, Network::Mainnet, SPEND, VIEW, None),
            (INT_MAINNET, AddressClass::Integrated, Network::Mainnet, SPEND, VIEW, Some(PAYID)),
            (SUB_MAINNET, AddressClass::Subaddress, Network::Mainnet, SPEND2, VIEW2, None),
            (STD_TESTNET, AddressClass::Standard, Network::Testnet, SPEND, VIEW, None),
            (INT_TESTNET, AddressClass::Integrated, Network::Testnet, SPEND, VIEW, Some(PAYID)),
            (SUB_TESTNET, AddressClass::Subaddress, Network::Testnet, SPEND2, VIEW2, None),
            (STD_STAGENET, AddressClass::Standard, Network::Stagenet, SPEND, VIEW, None),
            (
                INT_STAGENET,
                AddressClass::Integrated,
                Network::Stagenet,
                SPEND,
                VIEW,
                Some(PAYID2),
            ),
            (SUB_STAGENET, AddressClass::Subaddress, Network::Stagenet, SPEND2, VIEW2, None),
        ];
        for (addr, class, network, spend, view, pid) in cases {
            let d = decode_address(addr).unwrap();
            assert_eq!(d.class, class, "{addr}");
            assert_eq!(d.network, network, "{addr}");
            assert_eq!(d.spend_key, spend, "{addr}");
            assert_eq!(d.view_key, view, "{addr}");
            assert_eq!(d.payment_id, pid, "{addr}");
            assert_eq!(d.encode(), addr, "{addr}");
            assert_eq!(
                encode_address(class, network, &spend, &view, pid.as_ref()).unwrap(),
                addr,
                "{addr}"
            );
        }
    }

    #[test]
    fn bad_checksum_rejected() {
        // The standard mainnet vector with its last character
        // flipped (Python-pinned): block-decodes, length is right,
        // network byte is known — the Keccak-256 checksum fails.
        let bad = "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBU1";
        assert_eq!(
            decode_address(bad),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        // il-wallet-core's own XMR valid fixture, `4` + `A`×94, is
        // shape-valid under the core's rule but fails here with
        // BadChecksum (Python-verified) — the core-vs-codec gap in
        // one string.
        let core_fixture = format!("4{}", "A".repeat(94));
        assert_eq!(
            decode_address(&core_fixture),
            Err(AddressError(InvalidReason::BadChecksum))
        );
        assert_eq!(
            classify(&core_fixture),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
    }

    #[test]
    fn bad_length_94_and_96_chars_rejected() {
        // 94 chars that block-decode cleanly to 68 bytes
        // (Python-constructed: the standard payload minus its last
        // byte, re-encoded) — BadLength naming the decoded count.
        let clean94 = "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ2czTKg";
        assert_eq!(clean94.len(), 94);
        assert_eq!(
            decode_address(clean94),
            Err(AddressError(InvalidReason::BadLength { decoded_bytes: 68 }))
        );
        // 96 chars: the standard address plus one char leaves an
        // 8-char final block, which the block table forbids.
        let plus96 = format!("{STD_MAINNET}1");
        assert_eq!(plus96.len(), 96);
        assert_eq!(
            decode_address(&plus96),
            Err(AddressError(InvalidReason::InvalidBlockLength {
                encoded_block_chars: 8
            }))
        );
        // The core's invalid fixture `4ABC` is invalid here too —
        // as an invalid block length (a lone 4-char block is not in
        // Monero's table), not merely a short decode.
        assert_eq!(
            decode_address("4ABC"),
            Err(AddressError(InvalidReason::InvalidBlockLength {
                encoded_block_chars: 4
            }))
        );
        assert_eq!(decode_address(""), Err(AddressError(InvalidReason::Empty)));
        assert_eq!(decode_address("   "), Err(AddressError(InvalidReason::Empty)));
    }

    #[test]
    fn unknown_network_byte_rejected() {
        // Network byte 99 under a VALID checksum and encoding
        // (Python-constructed) — UnknownNetworkByte naming the byte.
        let unknown99 = "HZRbt2QSfTK2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8Cf6chh";
        assert_eq!(
            decode_address(unknown99),
            Err(AddressError(InvalidReason::UnknownNetworkByte { byte: 99 }))
        );
        // The unofficial mainnet "featured" byte 70, also under a
        // valid checksum (Python-constructed), is NOT a W-8 class.
        let featured70 = "Ci66Ucf92hK2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89AKWck";
        assert_eq!(
            decode_address(featured70),
            Err(AddressError(InvalidReason::UnknownNetworkByte { byte: 70 }))
        );
        assert_eq!(class_and_network(70), None);
        assert_eq!(class_and_network(0), None);
        assert_eq!(class_and_network(255), None);
    }

    #[test]
    fn classify_covers_all_valid_kinds_and_invalid_reasons() {
        assert_eq!(
            classify(STD_MAINNET),
            Classification::Valid {
                kind: AddressKind::Standard { network: Network::Mainnet }
            }
        );
        assert_eq!(
            classify(INT_MAINNET),
            Classification::Valid {
                kind: AddressKind::Integrated {
                    network: Network::Mainnet,
                    payment_id: PAYID
                }
            }
        );
        assert_eq!(
            classify(SUB_MAINNET),
            Classification::Valid {
                kind: AddressKind::Subaddress { network: Network::Mainnet }
            }
        );
        assert_eq!(
            classify(STD_TESTNET),
            Classification::Valid {
                kind: AddressKind::Standard { network: Network::Testnet }
            }
        );
        assert_eq!(
            classify(INT_STAGENET),
            Classification::Valid {
                kind: AddressKind::Integrated {
                    network: Network::Stagenet,
                    payment_id: PAYID2
                }
            }
        );
        assert!(is_valid(SUB_STAGENET));
        // Invalid forms, one per typed reason.
        assert_eq!(
            classify(""),
            Classification::Invalid { reason: InvalidReason::Empty }
        );
        assert_eq!(
            classify("41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBU0"),
            Classification::Invalid { reason: InvalidReason::InvalidChar('0') }
        );
        assert_eq!(
            classify("zzzzzzzzzzz"),
            Classification::Invalid {
                reason: InvalidReason::BlockOverflow { encoded_block_chars: 11 }
            }
        );
        assert!(!is_valid("not-an-address"));
        assert!(!is_valid("4ABC"));
    }
}
