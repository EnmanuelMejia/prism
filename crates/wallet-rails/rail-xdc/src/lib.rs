//! `rail-xdc` -- XDC Network address codec core (pure, no I/O, no
//! network).
//!
//! Charter (spec row W-7): "**Multi-chain by default -- ISO
//! 20022-aligned rails** *(owner extension, order 2026-10-22 00:34)*:
//! XRP + XLM (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where
//! supportable; per-chain accounts/addresses inside the same wallet".
//! This crate builds the part of the XDC rail that needs no external
//! stack: the complete XDC address codec layer with REAL checksum
//! verification, following the landed `rail-evm` / `rail-xrp` pattern
//! (typed classify API, in-crate Keccak-256, in-module tests named
//! after behaviours, every pinned vector independently verified
//! before it was pinned). No manifest change and no new dependency:
//! the workspace `Cargo.lock` contains `sha2`/`sha1` but NO `sha3`,
//! `keccak` or `tiny-keccak` entry, so Keccak-f[1600] is implemented
//! in-crate from FIPS 202, exactly as `rail-evm` already does (rails
//! stay independent; the code is deliberately duplicated, not shared).
//!
//! # Address format
//!
//! An XDC account is a 20-byte EVM-style account. Its canonical
//! XDC-native display form is the literal lowercase prefix `xdc`
//! plus 40 hex characters -- 43 characters total. (The `0x` form is
//! 42 characters total; the 40 hex characters are the same in both.)
//!
//! # The checksum scheme -- FINDING (the brief's hypothesis is WRONG)
//!
//! The lane brief hypothesised an XDC variant of EIP-55 computed
//! over the `xdc`-prefixed string (`keccak256("xdc" + lower_hex)`).
//! That is NOT how XDC checksums work. The checksum is PLAIN EIP-55
//! over the BARE lowercase hex: capitalise hex letter `i` iff nibble
//! `i` of `keccak256(ascii(lowercase_40_hex))` is >= 8 -- the prefix
//! is not hashed, exactly as in EIP-55 itself (which also does not
//! hash its `0x`). The `xdc` prefix is a display spelling swapped in
//! after checksumming; the 40 hex characters, checksum
//! capitalisation included, are IDENTICAL under the `xdc` and `0x`
//! prefixes.
//!
//! Evidence (each item reproduced by the independent Python
//! implementation in this lane's `verify-vectors.py`, whose Keccak
//! was first self-tested against the published Keccak-256 and
//! official EIP-55 vectors):
//!
//! - the XDC developer integration guide (xdc.dev, "How to
//!   Integrate XDC Network", sec. 3) prints ONE account as
//!   `xdcA4e66f4Cc17752f331eaC6A20C00756156719519` and
//!   `0xA4e66f4Cc17752f331eaC6A20C00756156719519` and states "The 40
//!   hex characters after the prefix are always identical";
//! - the Keylo XDC wallet guide prints
//!   `0x71C7656EC7ab88b098defB751B7401B5f6d8976F` and
//!   `xdc71C7656EC7ab88b098defB751B7401B5f6d8976F` as the same
//!   address, "the other 40 characters never change";
//! - for BOTH accounts, plain EIP-55 over the bare hex reproduces
//!   the published capitalisation exactly, while BOTH prefixed
//!   schemes (`"xdc" + hex` and `"0x" + hex`) produce different
//!   capitalisations and fail. The test is discriminating, and the
//!   `xdc`-prefixed scheme's capitalisation of a known account is
//!   pinned in the tests below as a `BadChecksum` string.
//!
//! # Prefix / case POLICY (explicit, typed, test-pinned)
//!
//! - The prefix is literal and lowercase: `xdc` (canonical) or `0x`.
//!   An uppercase or mixed-case prefix (`XDC...`, `0X...`), a bare
//!   40-hex string with no prefix, or any other prefix is
//!   `BadPrefix`.
//! - The `0x` form is VALID but a DISTINCT typed class
//!   ([`AddressForm::Evm`], vs [`AddressForm::Xdc`] for the native
//!   form): XDC tooling treats the two spellings as interchangeable
//!   for the same account (the integration guide's conversion is a
//!   pure prefix swap; XDCScan resolves either spelling; the
//!   network has since standardised on `0x` display in newer
//!   tooling while stored `xdc` addresses keep working), so
//!   rejecting it would refuse real XDC addresses -- but it is
//!   never the canonical display form here. [`to_checksum_address`]
//!   normalises any valid input to the canonical `xdc` form;
//!   [`to_evm_address`] renders the `0x` form; both checksummed.
//! - All-lowercase and all-uppercase hex parts are ACCEPTED as
//!   unchecksummed forms and flagged as such ([`ChecksumState`]),
//!   mirroring EIP-55 / `rail-evm`: they carry no checksum
//!   protection, but they are well-formed addresses. A MIXED-case
//!   hex part claims a checksum, and if its capitalisation does not
//!   match EIP-55 it is rejected with `BadChecksum`.
//! - No network field exists at this layer, deliberately: XDC
//!   mainnet (chain id 50) and the Apothem testnet (chain id 51)
//!   use the IDENTICAL address format -- no prefix, version byte or
//!   checksum bit distinguishes them -- so no `Network` type is
//!   invented here (contrast `rail-xrp`, whose X-address prefix
//!   bytes really do encode the network).
//!
//! # Relationship to `il-wallet-core` (Legion tree copy, context only)
//!
//! That copy's XDC shape rule (its `Rail::Xdc` arm) is: trim, then
//! accept iff the string starts with the literal `xdc`, the rest is
//! exactly 40 chars, and every char is hex. No checksum is verified.
//! What the shape rule accepts that this codec REJECTS: any
//! mixed-case `xdc` string whose EIP-55 capitalisation is wrong
//! (`BadChecksum`, pinned in tests). What this codec accepts that
//! the shape rule REJECTS: every `0x`-form address (the core's own
//! invalid fixture for XDC is the `0x` zero address, which is
//! codec-Valid here as the distinct Evm class). Agreement zone:
//! every codec-valid `xdc`-native address passes the core's shape
//! rule too (literal `xdc` + 40 hex chars, any case). The core is
//! unchanged by this lane; wiring it to this codec is a follow-up.
//!
//! NOT built here (remains for the XDC rail): keys, signing,
//! chain / RPC interaction -- none built. `il-wallet-core` wiring
//! is a follow-up, not this lane.

use std::fmt;

// ===========================================================================
// Keccak-256 (FIPS 202 Keccak, in-crate -- see module docs for sourcing;
// deliberate duplication of rail-evm's, rails stay independent)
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

/// Keccak-256 digest of `data` (Keccak suffix `01`, pad10*1 -- this is
/// the original Keccak padding Ethereum uses, NOT FIPS SHA3's `0110`).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(KECCAK256_RATE);
    for block in &mut chunks {
        absorb_block(&mut state, block);
        keccak_f1600(&mut state);
    }
    // Final block: remainder + 0x01 suffix + 0x80 in the last rate byte.
    let rem = chunks.remainder();
    let mut block = [0u8; KECCAK256_RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x01;
    block[KECCAK256_RATE - 1] |= 0x80;
    absorb_block(&mut state, &block);
    keccak_f1600(&mut state);
    // Squeeze: 32 output bytes fit in the first rate block.
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ===========================================================================
// XDC addresses: `xdc` / `0x` prefix + 40 hex chars, plain EIP-55 checksum
// over the bare lowercase hex (see module docs for the finding)
// ===========================================================================

/// The canonical XDC-native prefix (literal, lowercase).
pub const XDC_PREFIX: &str = "xdc";
/// The interchangeable EVM prefix (literal, lowercase).
pub const EVM_PREFIX: &str = "0x";
/// Account length in bytes.
pub const ACCOUNT_BYTES: usize = 20;
/// Hex characters after either prefix.
pub const HEX_CHARS: usize = 40;
/// Total length of the canonical `xdc` form: 3 + 40.
pub const XDC_TOTAL_CHARS: usize = 43;
/// Total length of the `0x` form: 2 + 40.
pub const EVM_TOTAL_CHARS: usize = 42;

/// Which prefix spelling a valid address was presented in. The two
/// spellings name the SAME account (identical 20 bytes, identical
/// checksummed hex part); the distinction is presentational, and it
/// is kept typed so a wallet layer can normalise on purpose rather
/// than by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressForm {
    /// Canonical XDC-native form: `xdc` + 40 hex chars.
    Xdc,
    /// Interchangeable EVM form: `0x` + 40 hex chars.
    Evm,
}

impl AddressForm {
    /// The literal prefix of this form.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Xdc => XDC_PREFIX,
            Self::Evm => EVM_PREFIX,
        }
    }
}

impl fmt::Display for AddressForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xdc => write!(f, "xdc-native"),
            Self::Evm => write!(f, "0x (EVM)"),
        }
    }
}

/// Typed failure reasons for an XDC address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// The prefix is neither the literal lowercase `xdc` nor the
    /// literal lowercase `0x` (covers bare hex, `XDC...`, `0X...`
    /// and every other prefix).
    BadPrefix,
    /// Not exactly 40 hex characters after the prefix.
    BadLength,
    /// A non-hex character after the prefix.
    BadHex,
    /// Mixed case whose capitalisation does not match the EIP-55
    /// checksum over the bare lowercase hex.
    BadChecksum,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Empty => "empty address",
            Self::BadPrefix => "prefix is neither literal lowercase \"xdc\" nor \"0x\"",
            Self::BadLength => "expected prefix + exactly 40 hex chars",
            Self::BadHex => "non-hex character in address",
            Self::BadChecksum => "EIP-55 checksum capitalisation mismatch",
        };
        f.write_str(s)
    }
}

/// Error type for the strict parse / encode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressError(pub InvalidReason);

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid XDC address: {}", self.0)
    }
}
impl std::error::Error for AddressError {}

/// The checksum state of a format-valid address's hex part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChecksumState {
    /// All hex letters lowercase: unchecksummed, valid format.
    AllLower,
    /// All hex letters uppercase: unchecksummed, valid format.
    AllUpper,
    /// Mixed case (or no letters at all) matching the EIP-55
    /// capitalisation.
    ChecksummedValid,
    /// Mixed case NOT matching EIP-55. A state for diagnosis;
    /// [`classify`] / [`parse_address`] surface it as `BadChecksum`.
    ChecksummedInvalid,
}

/// Split off the prefix and validate the shape only: literal `xdc`
/// or `0x`, then exactly 40 hex chars. Returns the form and the
/// 40-char hex part (original case preserved). Checksum is NOT
/// consulted at this layer.
fn split_address(address: &str) -> Result<(AddressForm, &str), InvalidReason> {
    let a = address.trim();
    if a.is_empty() {
        return Err(InvalidReason::Empty);
    }
    let (form, rest) = if let Some(r) = a.strip_prefix(XDC_PREFIX) {
        (AddressForm::Xdc, r)
    } else if let Some(r) = a.strip_prefix(EVM_PREFIX) {
        (AddressForm::Evm, r)
    } else {
        return Err(InvalidReason::BadPrefix);
    };
    if rest.len() != HEX_CHARS {
        return Err(InvalidReason::BadLength);
    }
    if !rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(InvalidReason::BadHex);
    }
    Ok((form, rest))
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => unreachable!("split_address validated hexdigit"),
    }
}

/// Decode the 20 account bytes from a format-valid hex part.
fn decode_bytes(rest: &str) -> [u8; ACCOUNT_BYTES] {
    let b = rest.as_bytes();
    let mut out = [0u8; ACCOUNT_BYTES];
    for i in 0..ACCOUNT_BYTES {
        out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
    }
    out
}

/// The checksummed 40-char hex part (no prefix) of 20 account bytes:
/// lowercase hex, with each letter capitalised iff the corresponding
/// nibble of `keccak256(lowercase_hex_ascii)` is >= 8. This is plain
/// EIP-55 -- the hash input is the bare hex, NOT any prefixed string
/// (see the module docs for the finding and its evidence).
pub fn checksum_hex_for_bytes(bytes: &[u8; ACCOUNT_BYTES]) -> String {
    let mut lower = String::with_capacity(HEX_CHARS);
    for byte in bytes {
        lower.push_str(&format!("{byte:02x}"));
    }
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(HEX_CHARS);
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// The canonical XDC-native checksummed form of 20 account bytes:
/// `xdc` + the checksummed hex part. The exact inverse of
/// [`parse_address`] for the bytes it returns.
pub fn checksum_address_for_bytes(bytes: &[u8; ACCOUNT_BYTES]) -> String {
    let mut out = String::with_capacity(XDC_TOTAL_CHARS);
    out.push_str(XDC_PREFIX);
    out.push_str(&checksum_hex_for_bytes(bytes));
    out
}

/// The `0x`-form checksummed rendering of 20 account bytes. Its hex
/// part is identical to [`checksum_address_for_bytes`]'s -- only the
/// prefix differs.
pub fn evm_checksum_address_for_bytes(bytes: &[u8; ACCOUNT_BYTES]) -> String {
    let mut out = String::with_capacity(EVM_TOTAL_CHARS);
    out.push_str(EVM_PREFIX);
    out.push_str(&checksum_hex_for_bytes(bytes));
    out
}

/// Encode a 20-byte account as its canonical checksummed `xdc`
/// address; the exact inverse of [`parse_address`].
pub fn encode_address(account: &[u8; ACCOUNT_BYTES]) -> String {
    checksum_address_for_bytes(account)
}

/// Classify the checksum state of a format-valid address string
/// (either prefix). Format failures are `Err` with the typed reason;
/// a mixed-case checksum mismatch is `Ok(ChecksummedInvalid)` (a
/// state, so callers can distinguish "unchecksummed" from "wrongly
/// checksummed").
pub fn checksum_state(address: &str) -> Result<ChecksumState, AddressError> {
    let (_form, rest) = split_address(address).map_err(AddressError)?;
    let has_lower = rest.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = rest.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && !has_upper {
        return Ok(ChecksumState::AllLower);
    }
    if has_upper && !has_lower {
        return Ok(ChecksumState::AllUpper);
    }
    if !has_lower && !has_upper {
        // No letters at all: the checksummed form is the string itself.
        return Ok(ChecksumState::ChecksummedValid);
    }
    if checksum_hex_for_bytes(&decode_bytes(rest)) == rest {
        Ok(ChecksumState::ChecksummedValid)
    } else {
        Ok(ChecksumState::ChecksummedInvalid)
    }
}

/// Produce the canonical checksummed `xdc` form of an address in
/// either spelling. The input's own case is ignored (the bytes are
/// what matter), so a wrongly-capitalised mixed-case input is
/// normalised, not rejected; format failures (empty / prefix /
/// length / hex) are typed errors.
pub fn to_checksum_address(address: &str) -> Result<String, AddressError> {
    let (_form, rest) = split_address(address).map_err(AddressError)?;
    Ok(checksum_address_for_bytes(&decode_bytes(rest)))
}

/// Produce the checksummed `0x` form of an address in either
/// spelling; the mirror of [`to_checksum_address`].
pub fn to_evm_address(address: &str) -> Result<String, AddressError> {
    let (_form, rest) = split_address(address).map_err(AddressError)?;
    Ok(evm_checksum_address_for_bytes(&decode_bytes(rest)))
}

/// Strictly parse an address (either spelling) under full EIP-55
/// rules, returning its 20 account bytes. Mixed case with a bad
/// checksum is `BadChecksum`.
pub fn parse_address(address: &str) -> Result<[u8; ACCOUNT_BYTES], AddressError> {
    match classify(address) {
        Classification::Valid { .. } => {
            let (_form, rest) = split_address(address).map_err(AddressError)?;
            Ok(decode_bytes(rest))
        }
        Classification::Invalid { reason } => Err(AddressError(reason)),
    }
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-evm)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully validated address: prefix, length and hex checked,
    /// and a mixed-case hex part's EIP-55 checksum verified. `form`
    /// says which spelling was presented; `checksum` says which
    /// checksum state it is in.
    Valid { form: AddressForm, checksum: ChecksumState },
    Invalid { reason: InvalidReason },
}

/// Fully-validating classification of an XDC address string in
/// either spelling. All-lower / all-upper hex parts are `Valid` and
/// flagged as unchecksummed in the returned state; a mixed-case hex
/// part must carry the correct EIP-55 capitalisation.
pub fn classify(address: &str) -> Classification {
    let (form, _rest) = match split_address(address) {
        Ok(v) => v,
        Err(reason) => return Classification::Invalid { reason },
    };
    match checksum_state(address) {
        Ok(ChecksumState::ChecksummedInvalid) => {
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        }
        Ok(state) => Classification::Valid { form, checksum: state },
        Err(e) => Classification::Invalid { reason: e.0 },
    }
}

/// Convenience boolean: is this a fully valid XDC address under the
/// full rules (either spelling; a bad mixed-case checksum is NOT
/// valid)?
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

// ===========================================================================
// Tests -- every expected string below was computed INDEPENDENTLY of
// this crate first (verify-vectors.py: a pure-Python Keccak-256,
// self-tested against the published Keccak-256 vectors and the
// official EIP-55 vectors, then used to test the three candidate
// checksum schemes against the published XDC examples and to
// construct these vectors). The two published XDC accounts are the
// xdc.dev integration guide's example and the Keylo wallet guide's
// example; each is printed by its source under BOTH prefixes with
// one identical capitalisation, which plain EIP-55 over the bare
// hex reproduces and both prefixed schemes fail to reproduce.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// EIP-55's first official checksummed account, in XDC spelling.
    const ACCT_EIP55_1: [u8; 20] = [
        0x5a, 0xae, 0xb6, 0x05, 0x3f, 0x3e, 0x94, 0xc9, 0xb9, 0xa0, 0x9f, 0x33, 0x66, 0x94, 0x35,
        0xe7, 0xef, 0x1b, 0xea, 0xed,
    ];
    const XDC_EIP55_1: &str = "xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    const EVM_EIP55_1: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    /// The xdc.dev integration guide's example account.
    const XDC_PUBLISHED: &str = "xdcA4e66f4Cc17752f331eaC6A20C00756156719519";
    const EVM_PUBLISHED: &str = "0xA4e66f4Cc17752f331eaC6A20C00756156719519";
    /// The Keylo wallet guide's example account.
    const XDC_KEYLO: &str = "xdc71C7656EC7ab88b098defB751B7401B5f6d8976F";
    const EVM_KEYLO: &str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";

    #[test]
    fn keccak256_known_vectors() {
        // Published Keccak-256 vectors (Keccak padding, not SHA3):
        // empty string and "abc" are the canonical examples.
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
        // Multi-block absorb (>136-byte input): stable, and sensitive
        // to the block boundary.
        let long = vec![b'a'; 200];
        let d = keccak256(&long);
        assert_eq!(d, keccak256(&long));
        assert_ne!(d, keccak256(&long[..136]));
        assert_ne!(d, keccak256(&long[..135]));
    }

    #[test]
    fn xdc_checksum_is_plain_eip55_over_bare_hex() {
        // The published XDC accounts are printed by their sources
        // under BOTH prefixes with ONE capitalisation; the encoder
        // reproduces that exact capitalisation from the bare bytes,
        // for both spellings -- so the hashed string cannot contain
        // either prefix.
        for (xdc, evm) in [(XDC_PUBLISHED, EVM_PUBLISHED), (XDC_KEYLO, EVM_KEYLO)] {
            let acct = parse_address(xdc).unwrap();
            assert_eq!(encode_address(&acct), xdc);
            assert_eq!(evm_checksum_address_for_bytes(&acct), evm);
            assert_eq!(xdc[3..], evm[2..], "hex parts must be identical across the swap");
            assert_eq!(
                classify(xdc),
                Classification::Valid { form: AddressForm::Xdc, checksum: ChecksumState::ChecksummedValid }
            );
        }
        // The official EIP-55 checksummed vectors, respelled with
        // `xdc`, are checksummed-valid XDC addresses unchanged.
        assert_eq!(encode_address(&ACCT_EIP55_1), XDC_EIP55_1);
        assert_eq!(evm_checksum_address_for_bytes(&ACCT_EIP55_1), EVM_EIP55_1);
        // DISCRIMINATOR: the capitalisation the brief's hypothesised
        // scheme (keccak over "xdc" + lower hex) produces for this
        // same account -- Python-computed -- is a well-formed
        // mixed-case string that is BadChecksum under the real
        // scheme. If this crate ever hashed the prefixed string,
        // this assertion would invert.
        let prefixed_scheme_form = "xdc5aaEb6053F3E94C9B9A09f33669435E7eF1beaEd";
        assert_ne!(prefixed_scheme_form, XDC_EIP55_1);
        assert_eq!(
            classify(prefixed_scheme_form),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            checksum_state(prefixed_scheme_form).unwrap(),
            ChecksumState::ChecksummedInvalid
        );
    }

    #[test]
    fn checksummed_vectors_encode_and_parse() {
        // (account hex, canonical xdc form, 0x form, expected
        // checksum state of the canonical form) -- all
        // Python-computed and self-verified before pinning. The
        // sequential account's checksummed form happens to be
        // all-lowercase (no hash nibble >= 8 falls on any of its
        // letter positions), so its expected state is AllLower --
        // the same coincidence the de709f case below discusses.
        let vectors: [(&str, &str, &str, ChecksumState); 7] = [
            (
                "000102030405060708090a0b0c0d0e0f10111213",
                "xdc000102030405060708090a0b0c0d0e0f10111213",
                "0x000102030405060708090a0b0c0d0e0f10111213",
                ChecksumState::AllLower,
            ),
            (
                "ffffffffffffffffffffffffffffffffffffffff",
                "xdcFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF",
                "0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF",
                ChecksumState::ChecksummedValid,
            ),
            (
                "0000000000000000000000000000000000000000",
                "xdc0000000000000000000000000000000000000000",
                "0x0000000000000000000000000000000000000000",
                ChecksumState::ChecksummedValid,
            ),
            (
                "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
                XDC_EIP55_1,
                EVM_EIP55_1,
                ChecksumState::ChecksummedValid,
            ),
            (
                "dbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
                "xdcdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
                "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
                ChecksumState::ChecksummedValid,
            ),
            (
                "a4e66f4cc17752f331eac6a20c00756156719519",
                XDC_PUBLISHED,
                EVM_PUBLISHED,
                ChecksumState::ChecksummedValid,
            ),
            (
                "71c7656ec7ab88b098defb751b7401b5f6d8976f",
                XDC_KEYLO,
                EVM_KEYLO,
                ChecksumState::ChecksummedValid,
            ),
        ];
        for (hex, xdc, evm, state) in vectors {
            let mut acct = [0u8; ACCOUNT_BYTES];
            for i in 0..ACCOUNT_BYTES {
                acct[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            assert_eq!(xdc.len(), XDC_TOTAL_CHARS, "{xdc}");
            assert_eq!(evm.len(), EVM_TOTAL_CHARS, "{evm}");
            assert_eq!(encode_address(&acct), xdc, "{hex}");
            assert_eq!(checksum_address_for_bytes(&acct), xdc, "{hex}");
            assert_eq!(evm_checksum_address_for_bytes(&acct), evm, "{hex}");
            assert_eq!(parse_address(xdc).unwrap(), acct, "{xdc}");
            assert_eq!(parse_address(evm).unwrap(), acct, "{evm}");
            assert_eq!(
                classify(xdc),
                Classification::Valid { form: AddressForm::Xdc, checksum: state },
                "{xdc}"
            );
            assert!(is_valid(xdc) && is_valid(evm), "{xdc}");
        }
        // An account whose EIP-55 capitalisation is all-lowercase
        // (one of the EIP's own published lower examples): encoding
        // still yields that exact string, and its state is honestly
        // reported as AllLower -- a checksummed encoding that happens
        // to carry no capitals is indistinguishable from an
        // unchecksummed one, in XDC exactly as in EIP-55.
        let lower_acct: [u8; 20] = [
            0xde, 0x70, 0x9f, 0x21, 0x02, 0x30, 0x62, 0x20, 0x92, 0x10, 0x60, 0x31, 0x47, 0x15,
            0x62, 0x90, 0x80, 0xe2, 0xfb, 0x77,
        ];
        assert_eq!(encode_address(&lower_acct), "xdcde709f2102306220921060314715629080e2fb77");
        assert_eq!(
            checksum_state("xdcde709f2102306220921060314715629080e2fb77").unwrap(),
            ChecksumState::AllLower
        );
    }

    #[test]
    fn lowercase_and_uppercase_unchecksummed_accepted_but_flagged() {
        let lower = "xdc5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let upper = "xdc5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
        assert_eq!(
            classify(lower),
            Classification::Valid { form: AddressForm::Xdc, checksum: ChecksumState::AllLower }
        );
        assert_eq!(
            classify(upper),
            Classification::Valid { form: AddressForm::Xdc, checksum: ChecksumState::AllUpper }
        );
        // Flagged, never confused with a verified checksum.
        assert_ne!(checksum_state(lower).unwrap(), ChecksumState::ChecksummedValid);
        assert_ne!(checksum_state(upper).unwrap(), ChecksumState::ChecksummedValid);
        // Both decode to the same bytes as the checksummed form, and
        // both normalise to it.
        assert_eq!(parse_address(lower).unwrap(), ACCT_EIP55_1);
        assert_eq!(parse_address(upper).unwrap(), ACCT_EIP55_1);
        assert_eq!(to_checksum_address(lower).unwrap(), XDC_EIP55_1);
        assert_eq!(to_checksum_address(upper).unwrap(), XDC_EIP55_1);
        // The il-wallet-core shape-valid fixture for XDC
        // ("xdc" + "a1" * 20, all-lowercase hex) is codec-valid too,
        // in the agreement zone.
        let core_fixture = format!("xdc{}", "a1".repeat(20));
        assert_eq!(
            classify(&core_fixture),
            Classification::Valid { form: AddressForm::Xdc, checksum: ChecksumState::AllLower }
        );
    }

    #[test]
    fn evm_0x_form_is_valid_distinct_class_and_converts() {
        // Valid, but typed as the distinct Evm class -- never
        // silently equated with the canonical xdc spelling.
        assert_eq!(
            classify(EVM_EIP55_1),
            Classification::Valid { form: AddressForm::Evm, checksum: ChecksumState::ChecksummedValid }
        );
        assert_eq!(
            classify(EVM_PUBLISHED),
            Classification::Valid { form: AddressForm::Evm, checksum: ChecksumState::ChecksummedValid }
        );
        // Same account: both spellings parse to the same 20 bytes.
        assert_eq!(parse_address(EVM_EIP55_1).unwrap(), ACCT_EIP55_1);
        assert_eq!(parse_address(XDC_EIP55_1).unwrap(), parse_address(EVM_EIP55_1).unwrap());
        // Conversion is a pure prefix swap over the identical
        // checksummed hex part, in both directions.
        assert_eq!(to_checksum_address(EVM_EIP55_1).unwrap(), XDC_EIP55_1);
        assert_eq!(to_evm_address(XDC_EIP55_1).unwrap(), EVM_EIP55_1);
        assert_eq!(to_evm_address(EVM_KEYLO).unwrap(), EVM_KEYLO);
        assert_eq!(to_checksum_address(XDC_KEYLO).unwrap(), XDC_KEYLO);
        // Unchecksummed 0x forms are valid in the Evm class too.
        assert_eq!(
            classify("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
            Classification::Valid { form: AddressForm::Evm, checksum: ChecksumState::AllLower }
        );
        // The core's XDC invalid fixture -- the 0x zero address --
        // is the documented divergence: the shape rule rejects every
        // 0x string for XDC; this codec accepts it as a valid Evm
        // form (no letters, so its checksum state is ChecksummedValid).
        assert_eq!(
            classify("0x0000000000000000000000000000000000000000"),
            Classification::Valid { form: AddressForm::Evm, checksum: ChecksumState::ChecksummedValid }
        );
        assert_eq!(parse_address("0x0000000000000000000000000000000000000000").unwrap(), [0u8; 20]);
        // A bad mixed-case checksum is rejected in the 0x spelling
        // exactly as in the xdc spelling.
        assert_eq!(
            classify("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
    }

    #[test]
    fn bad_checksum_rejected() {
        // One letter's case flipped in a checksummed vector
        // (Python-verified): shape-valid, and il-wallet-core's shape
        // rule accepts it -- this codec rejects it.
        let bad = "xdc5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(checksum_state(bad).unwrap(), ChecksumState::ChecksummedInvalid);
        assert_eq!(
            classify(bad),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(parse_address(bad), Err(AddressError(InvalidReason::BadChecksum)));
        assert!(!is_valid(bad));
        // to_checksum_address normalises by bytes, so it repairs case:
        assert_eq!(to_checksum_address(bad).unwrap(), XDC_EIP55_1);
    }

    #[test]
    fn classify_covers_invalid_forms() {
        // Empty (after trim).
        assert_eq!(classify(""), Classification::Invalid { reason: InvalidReason::Empty });
        assert_eq!(classify("   "), Classification::Invalid { reason: InvalidReason::Empty });
        assert_eq!(parse_address(""), Err(AddressError(InvalidReason::Empty)));
        // Wrong prefix: bare hex, uppercase/mixed-case prefixes, and
        // unrelated prefixes are all BadPrefix -- the prefix is a
        // literal lowercase spelling, not hex, so its case is part
        // of the form.
        for bad in [
            "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "XDC5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "Xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "xdd5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        ] {
            assert_eq!(
                classify(bad),
                Classification::Invalid { reason: InvalidReason::BadPrefix },
                "{bad}"
            );
        }
        // Wrong length (either spelling, short and long).
        for bad in [
            "xdc5aaeb605",
            "xdc",
            "0x5aaeb605",
            "xdc5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00",
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00",
        ] {
            assert_eq!(
                classify(bad),
                Classification::Invalid { reason: InvalidReason::BadLength },
                "{bad}"
            );
        }
        // Non-hex at exactly 40 chars after a good prefix.
        assert_eq!(
            classify("xdcZZZZeb6053f3e94c9b9a09f33669435e7ef1beae"),
            Classification::Invalid { reason: InvalidReason::BadHex }
        );
        assert_eq!(
            classify("0xZZZZeb6053f3e94c9b9a09f33669435e7ef1beae"),
            Classification::Invalid { reason: InvalidReason::BadHex }
        );
        // Surrounding whitespace is trimmed (mirrors il-wallet-core).
        assert_eq!(
            classify(&format!("  {XDC_EIP55_1}  ")),
            Classification::Valid { form: AddressForm::Xdc, checksum: ChecksumState::ChecksummedValid }
        );
        assert_eq!(parse_address(&format!("  {XDC_EIP55_1}  ")).unwrap(), ACCT_EIP55_1);
        for bad in ["", "xdc", "0x123", "hello", "xdcZZZZ"] {
            assert!(!is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn encode_parse_round_trip_exact_inverse() {
        // encode -> parse is the identity on the bytes, and
        // parse -> encode is the identity on the canonical string,
        // for edge and ordinary accounts.
        let accounts: [[u8; ACCOUNT_BYTES]; 5] = [
            [0u8; 20],
            [0xffu8; 20],
            core::array::from_fn(|i| i as u8),
            ACCT_EIP55_1,
            core::array::from_fn(|i| (i * 37 + 11) as u8),
        ];
        for acct in accounts {
            let encoded = encode_address(&acct);
            assert_eq!(encoded.len(), XDC_TOTAL_CHARS);
            assert!(encoded.starts_with(XDC_PREFIX));
            assert_eq!(parse_address(&encoded).unwrap(), acct);
            assert_eq!(encode_address(&parse_address(&encoded).unwrap()), encoded);
            // The 0x rendering round-trips to the same bytes and
            // back to the same canonical xdc string.
            let evm = to_evm_address(&encoded).unwrap();
            assert_eq!(parse_address(&evm).unwrap(), acct);
            assert_eq!(to_checksum_address(&evm).unwrap(), encoded);
            // Checksumming is idempotent on the canonical form.
            assert_eq!(to_checksum_address(&encoded).unwrap(), encoded);
        }
    }
}
