//! `rail-hbar` -- Hedera HBAR account-address codec core (pure, no
//! I/O, no network).
//!
//! Charter (spec row W-7): "**Multi-chain by default — ISO
//! 20022-aligned rails** *(owner extension, order 2026-10-22 00:34)*:
//! XRP + XLM (owner-named), plus XDC, ALGO, ADA, HBAR, IOTA where
//! supportable; per-chain accounts/addresses inside the same wallet".
//! This crate builds the part of the HBAR rail that needs no
//! external stack: the complete Hedera account-ID codec layer --
//! dotted `shard.realm.num` form, the HIP-15 checksummed form with
//! REAL checksum verification, and the solidified (solidity) form --
//! following the landed `rail-xdc` / `rail-ada` pattern (typed
//! classify API, in-module tests named after behaviours, every
//! pinned vector independently verified in Python before it was
//! pinned). No manifest change and no new dependency.
//!
//! # Address forms
//!
//! A Hedera account ID is a `shard.realm.num` triple of
//! non-negative integers (e.g. `0.0.1234`): shard is 4 bytes, realm
//! and num are 8 bytes each (Hedera account-properties docs). Three
//! spellings are handled here, each a DISTINCT typed class
//! ([`AddressForm`]):
//!
//! - **Dotted** -- `0.0.1234`, the canonical no-checksum form.
//! - **DottedWithChecksum** -- `0.0.1234-pikcw`: the dotted form
//!   plus `-` plus the 5-lowercase-letter HIP-15 checksum.
//! - **Solidified** -- 40 hex characters (bare, or with a literal
//!   lowercase `0x` prefix): 4-byte shard + 8-byte realm + 8-byte
//!   num, all big-endian. This is the Hedera "solidity address"
//!   (the SDK's `fromSolidityAddress` slices exactly [0..4],
//!   [4..12], [12..20]); for the universal `0.0.<num>` case it
//!   coincides with the long-zero EVM form (12 zero bytes + the
//!   8-byte num).
//!
//! # HIP-15 checksum -- the algorithm (faithful transcription)
//!
//! Basis: HIP-15 as implemented in the official Hiero/Hedera
//! JavaScript SDK, `EntityIdHelper._checksum` (@hashgraph/sdk
//! 2.72.0, read 2026-11-17), cross-checked by an independent Python
//! implementation (`verify-vectors.py` in this lane's evidence)
//! which reproduces the SDK test fixtures `0.0.123-vfmkw` (mainnet)
//! and `0.0.123-esxsf` (testnet) from the algorithm alone. Given the
//! no-checksum address string `a` and the ledger ID bytes:
//!
//! - `d` = the characters of `a` as digits, with `.` mapped to 10;
//! - `s0` = sum of `d` at even indices (mod 11), `s1` = sum at odd
//!   indices (mod 11);
//! - `s` = weighted sum `s = (31*s + d[i]) mod 26^3` over all `d`;
//! - `h` = the ledger ID bytes followed by SIX zero bytes, and
//!   `sh = (31*sh + h[i]) mod 26^5` over `h` (note: mod 26^5, and
//!   the six trailing zeros are part of the spec -- for mainnet,
//!   whose ledger byte is 0, `sh` is 0 either way, but for testnet /
//!   previewnet the padding changes the result);
//! - `c = (((len(a) mod 5 * 11 + s0) * 11 + s1) * 26^3 + s + sh)
//!   mod 26^5`, then `c = c * 1_000_003 mod 26^5` (1000003 is the
//!   smallest prime above a million; the final permutation);
//! - the checksum is `c` written as 5 base-26 letters, most
//!   significant first, `a` = 0.
//!
//! One non-pin, recorded honestly: the SDK source's doc comment
//! illustrates `_checksum` with "0.0.123 -> laujm". That value does
//! NOT reproduce under the SDK's own code for mainnet (nor for any
//! single-byte ledger, nor at any zero-padding length), so it is
//! treated as a stale comment and is pinned NOWHERE in this crate.
//! Only values the Python implementation computes are pinned.
//!
//! # Ledger-ID decision (forced, explicit)
//!
//! A checksum cannot be computed or verified without knowing the
//! ledger, so the network is a PARAMETER, not a global: the primary
//! entry points are [`classify_for_network`] /
//! [`parse_address_for_network`] / [`encode_with_checksum`], taking
//! a [`Network`] (Mainnet ledger byte `0x00`, Testnet `0x01`,
//! Previewnet `0x02`). The un-suffixed [`classify`] /
//! [`parse_address`] / [`is_valid`] default to **Mainnet** -- the
//! production ledger, and the only network whose addresses carry
//! real HBAR -- and that default is test-pinned: a testnet checksum
//! presented to the default (mainnet) classifier is `BadChecksum`,
//! and the same string verifies under `Network::Testnet`.
//!
//! # Validation rules for the dotted form (test-pinned)
//!
//! - Exactly three dot-separated components; each is `0` or
//!   `[1-9][0-9]*` -- the SDK's HIP-15 parse regex
//!   (`^(0|(?:[1-9]\d*))\.(0|(?:[1-9]\d*))\.(0|(?:[1-9]\d*))
//!   (?:-([a-z]{5}))?$`). LEADING ZEROS ARE NOT CANONICAL: `00`,
//!   `01`, `007` in any component are `LeadingZero`.
//! - Ranges follow the wire widths: shard must fit in 4 bytes,
//!   realm and num in 8 bytes each; anything larger is
//!   `ComponentOutOfRange`.
//! - `num` must be > 0: entity number 0 is not an account, so
//!   `0.0.0` (and any `s.r.0`) is `ZeroNum`, not a valid address.
//! - A checksum suffix, when present, is exactly `-` plus 5
//!   lowercase letters `a-z`; any other suffix shape is
//!   `BadChecksumFormat`, and a well-formed suffix whose letters do
//!   not match the HIP-15 checksum for the network is
//!   `BadChecksum`.
//! - Surrounding whitespace is trimmed (mirrors il-wallet-core).
//! - A bare single number (`1234`, the SDK's shorthand) is NOT
//!   accepted here: `BadFormat`. A wallet address names the full
//!   triple; the shorthand is a CLI convenience, not an address.
//!
//! # Alias addresses -- explicit Unsupported class
//!
//! Hedera accounts can also be named by an ALIAS: the dotted form
//! whose third component is a 20-byte EVM address
//! (`0.0.<40 hex chars>`, the EVM-address-from-public-key form of
//! HIP-583) or a public-key-derived alias. An alias is NOT an
//! account number -- resolving it requires ledger state (the alias
//! -> account mapping lives on the network), which a pure codec
//! cannot do. Alias-shaped dotted inputs are therefore classified
//! [`Classification::Unsupported`] with
//! [`UnsupportedReason::AliasAddress`] -- named, typed, and never
//! silently misparsed as a number. A BARE 40-hex string, however,
//! is by definition the solidified form (see above) and is parsed
//! as such; a bare EVM alias is byte-indistinguishable from a
//! solidified address, so a wallet layer must present aliases in
//! the dotted form if it wants them recognised as aliases -- this
//! ambiguity is inherent to the Hedera formats, and it is stated
//! here rather than hidden.
//!
//! # Relationship to `il-wallet-core` (Legion tree copy, context only)
//!
//! That copy's HBAR shape rule (its `Rail::Hbar` arm) is: trim,
//! split on `.`, accept iff there are exactly 3 parts and every part
//! is non-empty all-ASCII-digits. No checksum, no ranges, no
//! leading-zero or zero-num rule. What the shape rule accepts that
//! this codec REJECTS: `0.0.0` (`ZeroNum`), leading-zero forms such
//! as `00.0.007` (`LeadingZero`), and components beyond the wire
//! widths (`ComponentOutOfRange`). What this codec accepts that the
//! shape rule REJECTS: every checksummed address (`0.0.123-vfmkw`)
//! and every solidified address. Agreement zone: every plain dotted
//! codec-valid address passes the shape rule too, including the
//! core's own valid fixture `0.0.123456`; the core's invalid
//! fixtures `0.0` and `a.b.c` are invalid here too (`BadFormat` /
//! `BadDigits`). The core is unchanged by this lane; wiring it to
//! this codec is a follow-up.
//!
//! NOT built here (remains for the HBAR rail): keys, signing,
//! chain / RPC interaction -- none built. `il-wallet-core` wiring
//! is a follow-up, not this lane.

use std::fmt;

// ===========================================================================
// Networks and ledger IDs
// ===========================================================================

/// A Hedera network, identified at this layer only by its ledger
/// ID, which the HIP-15 checksum is computed over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// Hedera mainnet -- ledger ID `0x00`.
    Mainnet,
    /// Hedera testnet -- ledger ID `0x01`.
    Testnet,
    /// Hedera previewnet -- ledger ID `0x02`.
    Previewnet,
}

impl Network {
    /// All networks, in ledger-ID order.
    pub const ALL: [Network; 3] = [Self::Mainnet, Self::Testnet, Self::Previewnet];

    /// The ledger ID bytes for this network (a single byte for all
    /// three current Hedera networks).
    pub fn ledger_id(self) -> &'static [u8] {
        match self {
            Self::Mainnet => &[0x00],
            Self::Testnet => &[0x01],
            Self::Previewnet => &[0x02],
        }
    }

    /// The network's name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Previewnet => "previewnet",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The default network for the un-suffixed entry points: mainnet.
/// See the module docs for why a default exists and why it is this
/// one.
pub const DEFAULT_NETWORK: Network = Network::Mainnet;

// ===========================================================================
// Account ID
// ===========================================================================

/// A Hedera account ID: shard (4 bytes on the wire), realm and num
/// (8 bytes each). `num > 0` for every account this codec accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId {
    pub shard: u32,
    pub realm: u64,
    pub num: u64,
}

impl AccountId {
    pub fn new(shard: u32, realm: u64, num: u64) -> Self {
        Self { shard, realm, num }
    }
}

impl fmt::Display for AccountId {
    /// The canonical dotted no-checksum form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.shard, self.realm, self.num)
    }
}

// ===========================================================================
// HIP-15 checksum
// ===========================================================================

const P3: u64 = 26 * 26 * 26;
const P5: u64 = 26 * 26 * 26 * 26 * 26;
/// Smallest prime above a million; HIP-15's final permutation.
const M: u64 = 1_000_003;
/// Weight of the polynomial sums; coprime to 26^5.
const W: u64 = 31;

/// The HIP-15 checksum (5 lowercase letters) of a canonical
/// no-checksum dotted address string under an arbitrary ledger ID.
/// This is the low-level primitive; prefer [`checksum_for`] for
/// typed accounts. `no_checksum_addr` is assumed canonical (the
/// dotted string exactly as it will be displayed); non-digit /
/// non-dot characters are treated as their digit value mod
/// nothing -- callers must pass a validated string, as
/// [`classify_for_network`] does.
pub fn hip15_checksum(ledger_id: &[u8], no_checksum_addr: &str) -> String {
    let d: Vec<u64> = no_checksum_addr
        .chars()
        .map(|c| if c == '.' { 10 } else { c as u64 - '0' as u64 })
        .collect();
    let (mut s0, mut s1, mut s) = (0u64, 0u64, 0u64);
    for (i, x) in d.iter().enumerate() {
        s = (W * s + x) % P3;
        if i % 2 == 0 {
            s0 = (s0 + x) % 11;
        } else {
            s1 = (s1 + x) % 11;
        }
    }
    // Ledger hash: the ledger ID bytes followed by six zero bytes,
    // weighted the same way, but modulo 26^5 (not 26^3).
    let mut sh = 0u64;
    for b in ledger_id.iter().copied().chain([0u8; 6]) {
        sh = (W * sh + b as u64) % P5;
    }
    let mut c = (((no_checksum_addr.len() as u64 % 5 * 11 + s0) * 11 + s1) * P3 + s + sh) % P5;
    c = c * M % P5;
    let mut answer = String::with_capacity(5);
    for _ in 0..5 {
        answer.insert(0, (b'a' + (c % 26) as u8) as char);
        c /= 26;
    }
    answer
}

/// The HIP-15 checksum of an account on a network.
pub fn checksum_for(account: &AccountId, network: Network) -> String {
    hip15_checksum(network.ledger_id(), &account.to_string())
}

// ===========================================================================
// Encoding
// ===========================================================================

/// Encode an account as its canonical dotted no-checksum form
/// (`0.0.1234`); the exact inverse of [`parse_address`].
pub fn encode_address(account: &AccountId) -> String {
    account.to_string()
}

/// Encode an account as its dotted form with the HIP-15 checksum
/// for `network` (`0.0.1234-pikcw` on mainnet); the exact inverse
/// of [`parse_address_for_network`] for the same network.
pub fn encode_with_checksum(account: &AccountId, network: Network) -> String {
    format!("{}-{}", account, checksum_for(account, network))
}

/// Hex characters in the solidified form.
pub const SOLIDITY_HEX_CHARS: usize = 40;
/// Bytes in the solidified form: 4 (shard) + 8 (realm) + 8 (num).
pub const SOLIDITY_BYTES: usize = 20;

/// Encode an account as its solidified form: 40 lowercase hex
/// characters, 4-byte shard + 8-byte realm + 8-byte num, all
/// big-endian, no prefix. The exact inverse of
/// [`parse_solidity_address`].
pub fn to_solidity_address(account: &AccountId) -> String {
    let mut bytes = [0u8; SOLIDITY_BYTES];
    bytes[0..4].copy_from_slice(&account.shard.to_be_bytes());
    bytes[4..12].copy_from_slice(&account.realm.to_be_bytes());
    bytes[12..20].copy_from_slice(&account.num.to_be_bytes());
    let mut out = String::with_capacity(SOLIDITY_HEX_CHARS);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ===========================================================================
// Classification API (for il-wallet-core consumption; mirrors rail-xdc)
// ===========================================================================

/// Which spelling a valid address was presented in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressForm {
    /// Canonical dotted form, no checksum: `0.0.1234`.
    Dotted,
    /// Dotted form with a verified HIP-15 checksum suffix:
    /// `0.0.1234-pikcw`.
    DottedWithChecksum,
    /// Solidified form: 40 hex chars (bare or `0x`-prefixed).
    Solidified,
}

impl fmt::Display for AddressForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Dotted => "dotted",
            Self::DottedWithChecksum => "dotted with checksum",
            Self::Solidified => "solidified",
        };
        f.write_str(s)
    }
}

/// Typed failure reasons for an HBAR address string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvalidReason {
    /// The (trimmed) address string is empty.
    Empty,
    /// Not a recognisable address shape at all: the dotted form
    /// does not have exactly three components, or a bare string is
    /// neither dotted nor a solidified candidate.
    BadFormat,
    /// A dotted component contains a non-digit character (and is
    /// not an alias shape -- see [`UnsupportedReason`]).
    BadDigits,
    /// A dotted component has a leading zero (`00`, `01`, `007`):
    /// leading zeros are not canonical under HIP-15.
    LeadingZero,
    /// A component exceeds its wire width (shard > 4 bytes, realm
    /// or num > 8 bytes).
    ComponentOutOfRange,
    /// The account number is 0: entity number 0 is not an account.
    ZeroNum,
    /// A checksum suffix is present but is not exactly `-` plus 5
    /// lowercase letters.
    BadChecksumFormat,
    /// A well-formed checksum suffix does not match the HIP-15
    /// checksum of the address for the network in use (this is
    /// also how a checksum minted for a DIFFERENT ledger presents:
    /// checksums are network-bound).
    BadChecksum,
    /// A solidified candidate is not exactly 40 hex characters
    /// (after the optional `0x` prefix).
    BadLength,
    /// A non-hex character in a solidified candidate.
    BadHex,
    /// An uppercase `0X` prefix on a solidified candidate: the
    /// prefix, when present, is the literal lowercase `0x`.
    BadPrefix,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Empty => "empty address",
            Self::BadFormat => "expected shard.realm.num, shard.realm.num-checksum, or a 40-hex solidified address",
            Self::BadDigits => "non-digit character in a dotted component",
            Self::LeadingZero => "leading zeros are not canonical in a dotted component",
            Self::ComponentOutOfRange => "component exceeds its wire width (shard 4 bytes, realm/num 8 bytes)",
            Self::ZeroNum => "account number 0 is not an account",
            Self::BadChecksumFormat => "checksum suffix is not exactly 5 lowercase letters after '-'",
            Self::BadChecksum => "HIP-15 checksum mismatch for this network",
            Self::BadLength => "solidified address is not exactly 40 hex chars",
            Self::BadHex => "non-hex character in solidified address",
            Self::BadPrefix => "solidified prefix is not the literal lowercase \"0x\"",
        };
        f.write_str(s)
    }
}

/// Named reasons an address shape is recognised but deliberately
/// not handled by this codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnsupportedReason {
    /// Alias address: the dotted form whose third component is a
    /// 20-byte EVM address / public-key-derived alias instead of an
    /// account number. Resolving an alias requires ledger state;
    /// a pure codec names it instead of misparsing it.
    AliasAddress,
}

impl fmt::Display for UnsupportedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AliasAddress => {
                f.write_str("alias address (EVM/public-key alias): resolution requires ledger state, out of scope for a pure codec")
            }
        }
    }
}

/// Error type for the strict parse / encode entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressError {
    Invalid(InvalidReason),
    Unsupported(UnsupportedReason),
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(r) => write!(f, "invalid HBAR address: {r}"),
            Self::Unsupported(r) => write!(f, "unsupported HBAR address: {r}"),
        }
    }
}
impl std::error::Error for AddressError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Classification {
    /// A fully validated account address. `checksum_network` is
    /// `Some(network)` iff the address carried a checksum suffix
    /// that verified for that network; it is `None` for the plain
    /// dotted and solidified forms (they carry no checksum).
    Valid {
        form: AddressForm,
        account: AccountId,
        checksum_network: Option<Network>,
    },
    Invalid {
        reason: InvalidReason,
    },
    /// A recognised address shape this codec deliberately does not
    /// resolve (aliases -- see [`UnsupportedReason`]).
    Unsupported {
        reason: UnsupportedReason,
    },
}

// ===========================================================================
// Parsing internals
// ===========================================================================

/// Parse one dotted component under the canonical rules: digits
/// only, no leading zeros, value at most `max`.
fn parse_component(part: &str, max: u64) -> Result<u64, InvalidReason> {
    if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
        return Err(InvalidReason::BadDigits);
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(InvalidReason::LeadingZero);
    }
    match part.parse::<u64>() {
        Ok(v) if v <= max => Ok(v),
        _ => Err(InvalidReason::ComponentOutOfRange),
    }
}

/// Is this dotted third component an alias shape? Exactly 40 hex
/// characters with at least one hex letter -- a 20-byte EVM
/// address used as an alias (HIP-583 form). (A 40-char all-digit
/// component is a decimal number, handled by the numeric path,
/// where it fails the range check.)
fn is_alias_component(part: &str) -> bool {
    part.len() == 40
        && part.chars().all(|c| c.is_ascii_hexdigit())
        && part.chars().any(|c| c.is_ascii_alphabetic())
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => unreachable!("caller validated hexdigit"),
    }
}

/// Decode a 40-char hex solidified address into its account.
fn decode_solidity(hex_part: &str) -> AccountId {
    let b = hex_part.as_bytes();
    let mut bytes = [0u8; SOLIDITY_BYTES];
    for i in 0..SOLIDITY_BYTES {
        bytes[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
    }
    AccountId {
        shard: u32::from_be_bytes(bytes[0..4].try_into().unwrap()),
        realm: u64::from_be_bytes(bytes[4..12].try_into().unwrap()),
        num: u64::from_be_bytes(bytes[12..20].try_into().unwrap()),
    }
}

/// Classify a solidified candidate (no dots in the string).
fn classify_solidity(a: &str) -> Classification {
    if a.starts_with("0X") {
        return Classification::Invalid { reason: InvalidReason::BadPrefix };
    }
    let hex_part = a.strip_prefix("0x").unwrap_or(a);
    if hex_part.len() != SOLIDITY_HEX_CHARS {
        return Classification::Invalid { reason: InvalidReason::BadLength };
    }
    if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Classification::Invalid { reason: InvalidReason::BadHex };
    }
    let account = decode_solidity(hex_part);
    if account.num == 0 {
        return Classification::Invalid { reason: InvalidReason::ZeroNum };
    }
    Classification::Valid { form: AddressForm::Solidified, account, checksum_network: None }
}

/// Fully-validating classification of an HBAR address string for
/// `network`. The dotted and solidified forms are
/// network-independent; a checksum suffix is verified against
/// `network`'s ledger ID and rejected (`BadChecksum`) if it was
/// minted for a different ledger.
pub fn classify_for_network(address: &str, network: Network) -> Classification {
    let a = address.trim();
    if a.is_empty() {
        return Classification::Invalid { reason: InvalidReason::Empty };
    }
    if !a.contains('.') {
        return classify_solidity(a);
    }
    // Dotted path: split off the optional checksum suffix.
    let (dotted, given_checksum) = match a.split_once('-') {
        Some((d, c)) => (d, Some(c)),
        None => (a, None),
    };
    let parts: Vec<&str> = dotted.split('.').collect();
    if parts.len() != 3 {
        return Classification::Invalid { reason: InvalidReason::BadFormat };
    }
    // Alias detection comes before numeric parsing of the third
    // component, so an alias is named, never misparsed.
    if is_alias_component(parts[2]) {
        return Classification::Unsupported { reason: UnsupportedReason::AliasAddress };
    }
    let shard = match parse_component(parts[0], u32::MAX as u64) {
        Ok(v) => v as u32,
        Err(r) => return Classification::Invalid { reason: r },
    };
    let realm = match parse_component(parts[1], u64::MAX) {
        Ok(v) => v,
        Err(r) => return Classification::Invalid { reason: r },
    };
    let num = match parse_component(parts[2], u64::MAX) {
        Ok(v) => v,
        Err(r) => return Classification::Invalid { reason: r },
    };
    if num == 0 {
        return Classification::Invalid { reason: InvalidReason::ZeroNum };
    }
    let account = AccountId { shard, realm, num };
    match given_checksum {
        None => Classification::Valid { form: AddressForm::Dotted, account, checksum_network: None },
        Some(c) => {
            if c.len() != 5 || !c.chars().all(|ch| ch.is_ascii_lowercase()) {
                return Classification::Invalid { reason: InvalidReason::BadChecksumFormat };
            }
            if checksum_for(&account, network) != c {
                return Classification::Invalid { reason: InvalidReason::BadChecksum };
            }
            Classification::Valid {
                form: AddressForm::DottedWithChecksum,
                account,
                checksum_network: Some(network),
            }
        }
    }
}

/// Fully-validating classification under the DEFAULT network
/// (mainnet -- see [`DEFAULT_NETWORK`] and the module docs).
pub fn classify(address: &str) -> Classification {
    classify_for_network(address, DEFAULT_NETWORK)
}

/// Strictly parse an address for `network`, returning its account.
/// The exact inverse of [`encode_address`] /
/// [`encode_with_checksum`] (same network) /
/// [`to_solidity_address`].
pub fn parse_address_for_network(address: &str, network: Network) -> Result<AccountId, AddressError> {
    match classify_for_network(address, network) {
        Classification::Valid { account, .. } => Ok(account),
        Classification::Invalid { reason } => Err(AddressError::Invalid(reason)),
        Classification::Unsupported { reason } => Err(AddressError::Unsupported(reason)),
    }
}

/// Strictly parse an address under the default (mainnet) network.
pub fn parse_address(address: &str) -> Result<AccountId, AddressError> {
    parse_address_for_network(address, DEFAULT_NETWORK)
}

/// Strictly parse a solidified address (bare 40 hex or
/// `0x`-prefixed), returning its account.
pub fn parse_solidity_address(address: &str) -> Result<AccountId, AddressError> {
    let a = address.trim();
    if a.is_empty() {
        return Err(AddressError::Invalid(InvalidReason::Empty));
    }
    match classify_solidity(a) {
        Classification::Valid { account, .. } => Ok(account),
        Classification::Invalid { reason } => Err(AddressError::Invalid(reason)),
        Classification::Unsupported { reason } => Err(AddressError::Unsupported(reason)),
    }
}

/// Convenience boolean: is this a fully valid HBAR address under
/// the default (mainnet) network's rules? (Unsupported alias
/// shapes are NOT valid here -- they are not account addresses a
/// wallet can pay without resolution.)
pub fn is_valid(address: &str) -> bool {
    matches!(classify(address), Classification::Valid { .. })
}

/// Convenience boolean for an explicit network.
pub fn is_valid_for_network(address: &str, network: Network) -> bool {
    matches!(classify_for_network(address, network), Classification::Valid { .. })
}

// ===========================================================================
// Tests -- every expected checksum below was computed INDEPENDENTLY
// of this crate first (verify-vectors.py: a pure-Python HIP-15
// transcribed from the algorithm in the official SDK source, which
// reproduced the remembered SDK fixtures 0.0.123-vfmkw (mainnet)
// and 0.0.123-esxsf (testnet) from the algorithm alone before any
// Rust was written). The SDK doc comment's "laujm" example does
// NOT reproduce under that algorithm and is pinned nowhere.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const ACCT_123: AccountId = AccountId { shard: 0, realm: 0, num: 123 };
    const ACCT_1234: AccountId = AccountId { shard: 0, realm: 0, num: 1234 };
    const ACCT_3: AccountId = AccountId { shard: 0, realm: 0, num: 3 };

    #[test]
    fn hip15_checksums_match_independent_python_vectors() {
        // (account, mainnet, testnet, previewnet) -- all Python-computed.
        let vectors: [(AccountId, &str, &str, &str); 8] = [
            (ACCT_3, "tzfmz", "dmqui", "nacbr"),
            (ACCT_123, "vfmkw", "esxsf", "ogizo"),
            (ACCT_1234, "pikcw", "yvvkf", "ijgro"),
            (AccountId::new(0, 0, 2), "lpifi", "vctmr", "eqeua"),
            (AccountId::new(0, 0, 1), "dfkxr", "mswfa", "wghmj"),
            (AccountId::new(0, 0, 100), "hhghj", "quros", "aicwb"),
            (AccountId::new(0, 0, 123456), "tmxpl", "daiwu", "mnued"),
            (AccountId::new(1, 2, 3), "islfi", "sfwmr", "bthua"),
        ];
        for (acct, main, test, prev) in vectors {
            assert_eq!(checksum_for(&acct, Network::Mainnet), main, "{acct} mainnet");
            assert_eq!(checksum_for(&acct, Network::Testnet), test, "{acct} testnet");
            assert_eq!(checksum_for(&acct, Network::Previewnet), prev, "{acct} previewnet");
            assert_eq!(encode_with_checksum(&acct, Network::Mainnet), format!("{acct}-{main}"));
            // The low-level primitive agrees, given the raw ledger byte.
            assert_eq!(hip15_checksum(&[0x00], &acct.to_string()), main);
            assert_eq!(hip15_checksum(&[0x01], &acct.to_string()), test);
            assert_eq!(hip15_checksum(&[0x02], &acct.to_string()), prev);
        }
        // Ledger IDs are the documented single bytes.
        assert_eq!(Network::Mainnet.ledger_id(), &[0x00]);
        assert_eq!(Network::Testnet.ledger_id(), &[0x01]);
        assert_eq!(Network::Previewnet.ledger_id(), &[0x02]);
    }

    #[test]
    fn plain_dotted_valid_and_round_trip() {
        assert_eq!(
            classify("0.0.1234"),
            Classification::Valid { form: AddressForm::Dotted, account: ACCT_1234, checksum_network: None }
        );
        assert_eq!(parse_address("0.0.1234").unwrap(), ACCT_1234);
        assert_eq!(encode_address(&ACCT_1234), "0.0.1234");
        // Non-zero shard/realm are first-class.
        let a = AccountId::new(1, 100, 456);
        assert_eq!(parse_address("1.100.456").unwrap(), a);
        assert_eq!(encode_address(&a), "1.100.456");
        // The il-wallet-core valid fixture is codec-valid.
        assert!(is_valid("0.0.123456"));
        assert_eq!(parse_address("0.0.123456").unwrap(), AccountId::new(0, 0, 123456));
        // Whitespace is trimmed (mirrors il-wallet-core).
        assert_eq!(parse_address("  0.0.1234  ").unwrap(), ACCT_1234);
        // Encode -> parse and parse -> encode are exact inverses.
        for acct in [ACCT_3, ACCT_123, ACCT_1234, a, AccountId::new(5, 7, 42)] {
            assert_eq!(parse_address(&encode_address(&acct)).unwrap(), acct);
            assert_eq!(encode_address(&parse_address(&encode_address(&acct)).unwrap()), encode_address(&acct));
        }
    }

    #[test]
    fn checksum_form_valid_mainnet_and_round_trip() {
        assert_eq!(
            classify("0.0.123-vfmkw"),
            Classification::Valid {
                form: AddressForm::DottedWithChecksum,
                account: ACCT_123,
                checksum_network: Some(Network::Mainnet),
            }
        );
        assert_eq!(
            classify("0.0.1234-pikcw"),
            Classification::Valid {
                form: AddressForm::DottedWithChecksum,
                account: ACCT_1234,
                checksum_network: Some(Network::Mainnet),
            }
        );
        assert_eq!(parse_address("0.0.3-tzfmz").unwrap(), ACCT_3);
        // Round-trips are exact inverses in both directions, per network.
        for net in Network::ALL {
            for acct in [ACCT_3, ACCT_123, ACCT_1234, AccountId::new(1, 2, 3)] {
                let encoded = encode_with_checksum(&acct, net);
                assert_eq!(parse_address_for_network(&encoded, net).unwrap(), acct, "{encoded}");
                assert_eq!(encode_with_checksum(&parse_address_for_network(&encoded, net).unwrap(), net), encoded);
            }
        }
    }

    #[test]
    fn checksum_wrong_ledger_rejected() {
        // The testnet checksum of 0.0.123 is esxsf; presented to the
        // default (mainnet) classifier it is a BadChecksum, and the
        // mainnet checksum is likewise BadChecksum on testnet. The
        // checksum is network-bound -- this is the ledger-ID
        // decision, pinned.
        assert_eq!(
            classify("0.0.123-esxsf"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify_for_network("0.0.123-esxsf", Network::Testnet),
            Classification::Valid {
                form: AddressForm::DottedWithChecksum,
                account: ACCT_123,
                checksum_network: Some(Network::Testnet),
            }
        );
        assert_eq!(
            classify_for_network("0.0.123-vfmkw", Network::Testnet),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify_for_network("0.0.123-vfmkw", Network::Previewnet),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert!(is_valid_for_network("0.0.123-ogizo", Network::Previewnet));
        assert!(!is_valid("0.0.123-ogizo"));
    }

    #[test]
    fn corrupted_checksum_rejected() {
        // One letter changed from the true mainnet checksum (vfmkw).
        assert_eq!(
            classify("0.0.123-vfmjx"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify("0.0.123-afmkw"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(
            classify("0.0.1234-aaaaa"),
            Classification::Invalid { reason: InvalidReason::BadChecksum }
        );
        assert_eq!(parse_address("0.0.123-vfmjx"), Err(AddressError::Invalid(InvalidReason::BadChecksum)));
        assert!(!is_valid("0.0.123-vfmjx"));
    }

    #[test]
    fn checksum_suffix_format_enforced() {
        // Exactly 5 lowercase letters after '-': everything else is
        // BadChecksumFormat, distinct from a wrong checksum.
        for bad in [
            "0.0.123-VFMKW",   // uppercase
            "0.0.123-Vfmkw",   // mixed case
            "0.0.123-vfmk",    // too short
            "0.0.123-vfmkwx",  // too long
            "0.0.123-vfmk1",   // digit in suffix
            "0.0.123-",        // empty suffix
        ] {
            assert_eq!(
                classify(bad),
                Classification::Invalid { reason: InvalidReason::BadChecksumFormat },
                "{bad}"
            );
        }
    }

    #[test]
    fn malformed_triples_and_leading_zeros_and_zero() {
        // Empty.
        assert_eq!(classify(""), Classification::Invalid { reason: InvalidReason::Empty });
        assert_eq!(classify("   "), Classification::Invalid { reason: InvalidReason::Empty });
        // Wrong component counts (incl. the core's invalid fixture "0.0").
        assert_eq!(classify("0.0"), Classification::Invalid { reason: InvalidReason::BadFormat });
        assert_eq!(classify("0.0.1.2"), Classification::Invalid { reason: InvalidReason::BadFormat });
        assert_eq!(classify("0..123"), Classification::Invalid { reason: InvalidReason::BadDigits });
        // The bare-number shorthand is not an address here: with no
        // dots it falls to the solidified path and fails its length.
        assert_eq!(classify("1234"), Classification::Invalid { reason: InvalidReason::BadLength });
        // Non-digits (incl. the core's invalid fixture "a.b.c").
        // Negative components: '-' is the checksum separator, so a
        // leading '-' leaves an empty dotted part (BadFormat) and a
        // '-' inside the triple leaves an empty component (BadDigits).
        assert_eq!(classify("a.b.c"), Classification::Invalid { reason: InvalidReason::BadDigits });
        assert_eq!(classify("0.0.12a"), Classification::Invalid { reason: InvalidReason::BadDigits });
        assert_eq!(classify("0.0.-1"), Classification::Invalid { reason: InvalidReason::BadDigits });
        assert_eq!(classify("-1.0.5"), Classification::Invalid { reason: InvalidReason::BadFormat });
        // Leading zeros are NOT canonical, in any component.
        for bad in ["00.0.123", "0.00.123", "0.0.007", "01.2.3"] {
            assert_eq!(
                classify(bad),
                Classification::Invalid { reason: InvalidReason::LeadingZero },
                "{bad}"
            );
        }
        // "0" itself is the canonical zero component (shard/realm).
        assert!(is_valid("0.0.1"));
        // num == 0 is not an account -- 0.0.0 above all. The core's
        // shape rule ACCEPTS these; this codec rejects them (pinned
        // divergence).
        assert_eq!(classify("0.0.0"), Classification::Invalid { reason: InvalidReason::ZeroNum });
        assert_eq!(classify("1.2.0"), Classification::Invalid { reason: InvalidReason::ZeroNum });
        // Wire-width ranges: shard 4 bytes, realm/num 8 bytes.
        assert_eq!(
            classify("4294967296.0.1"), // 2^32 shard
            Classification::Invalid { reason: InvalidReason::ComponentOutOfRange }
        );
        assert_eq!(
            classify("0.0.18446744073709551616"), // 2^64 num
            Classification::Invalid { reason: InvalidReason::ComponentOutOfRange }
        );
        assert!(is_valid("4294967295.0.1"));
        assert!(is_valid("0.18446744073709551615.1"));
    }

    #[test]
    fn solidified_form_valid_distinct_class_and_round_trip() {
        // Python-constructed: 4-byte shard + 8-byte realm + 8-byte num, BE.
        let cases: [(AccountId, &str); 5] = [
            (ACCT_1234, "00000000000000000000000000000000000004d2"),
            (ACCT_3, "0000000000000000000000000000000000000003"),
            (ACCT_123, "000000000000000000000000000000000000007b"),
            (AccountId::new(1, 2, 3), "0000000100000000000000020000000000000003"),
            (AccountId::new(0, 100, 456), "00000000000000000000006400000000000001c8"),
        ];
        for (acct, hex) in cases {
            assert_eq!(hex.len(), SOLIDITY_HEX_CHARS);
            assert_eq!(to_solidity_address(&acct), hex, "{acct}");
            assert_eq!(parse_solidity_address(hex).unwrap(), acct, "{hex}");
            assert_eq!(
                classify(hex),
                Classification::Valid { form: AddressForm::Solidified, account: acct, checksum_network: None },
                "{hex}"
            );
            // The 0x-prefixed spelling is the same Solidified class.
            let prefixed = format!("0x{hex}");
            assert_eq!(parse_address(&prefixed).unwrap(), acct);
            assert_eq!(
                classify(&prefixed),
                Classification::Valid { form: AddressForm::Solidified, account: acct, checksum_network: None }
            );
            // Round-trip is an exact inverse.
            assert_eq!(to_solidity_address(&parse_address(hex).unwrap()), hex);
        }
        // Hex case is ignored on input (no checksum lives in the
        // hex form); the canonical encoding is lowercase.
        assert_eq!(
            parse_solidity_address("00000000000000000000000000000000000004D2").unwrap(),
            ACCT_1234
        );
        assert_eq!(
            to_solidity_address(&parse_solidity_address("00000000000000000000000000000000000004D2").unwrap()),
            "00000000000000000000000000000000000004d2"
        );
        // The core's shape rule rejects every solidified address;
        // this codec accepts it as its own class (pinned divergence).
        // Malformed solidified candidates:
        assert_eq!(classify("00000000000000000000000000000000000004d"), Classification::Invalid { reason: InvalidReason::BadLength }); // 39
        assert_eq!(classify("000000000000000000000000000000000000004d2"), Classification::Invalid { reason: InvalidReason::BadLength }); // 41
        assert_eq!(classify("zzzz000000000000000000000000000000000003"), Classification::Invalid { reason: InvalidReason::BadHex });
        assert_eq!(classify("0X0000000000000000000000000000000000000003"), Classification::Invalid { reason: InvalidReason::BadPrefix });
        // A solidified zero account is not an account either.
        assert_eq!(
            classify("0000000000000000000000000000000000000000"),
            Classification::Invalid { reason: InvalidReason::ZeroNum }
        );
        assert_eq!(
            parse_solidity_address("0000000000000000000000000000000000000000"),
            Err(AddressError::Invalid(InvalidReason::ZeroNum))
        );
    }

    #[test]
    fn alias_form_is_named_unsupported_never_misparsed() {
        // The HIP-583 dotted alias form from the Hedera docs:
        // 0.0.<EVM address from public key>.
        let alias = "0.0.b794f5ea0ba39494ce839613fffba74279579268";
        assert_eq!(
            classify(alias),
            Classification::Unsupported { reason: UnsupportedReason::AliasAddress }
        );
        assert_eq!(
            parse_address(alias),
            Err(AddressError::Unsupported(UnsupportedReason::AliasAddress))
        );
        assert!(!is_valid(alias));
        // Uppercase hex alias is still an alias shape.
        assert_eq!(
            classify("0.0.B794F5EA0BA39494CE839613FFFBA74279579268"),
            Classification::Unsupported { reason: UnsupportedReason::AliasAddress }
        );
        // A 40-char all-DIGIT third component is not an alias: it is
        // a decimal number, and it fails on range, as a number.
        assert_eq!(
            classify("0.0.1234567890123456789012345678901234567890"),
            Classification::Invalid { reason: InvalidReason::ComponentOutOfRange }
        );
        // A short hex-letter third component is neither a number nor
        // a 20-byte alias: BadDigits.
        assert_eq!(classify("0.0.abc"), Classification::Invalid { reason: InvalidReason::BadDigits });
    }

    #[test]
    fn encode_parse_round_trip_exact_inverse_all_forms() {
        let accounts = [
            ACCT_3,
            ACCT_123,
            ACCT_1234,
            AccountId::new(0, 0, 1),
            AccountId::new(4294967295, 18446744073709551615, 18446744073709551615),
            AccountId::new(5, 7, 42),
        ];
        for acct in accounts {
            // Dotted.
            assert_eq!(parse_address(&encode_address(&acct)).unwrap(), acct);
            // Checksummed, every network.
            for net in Network::ALL {
                let s = encode_with_checksum(&acct, net);
                assert_eq!(parse_address_for_network(&s, net).unwrap(), acct);
                assert_eq!(encode_with_checksum(&parse_address_for_network(&s, net).unwrap(), net), s);
            }
            // Solidified, bare and prefixed.
            let sol = to_solidity_address(&acct);
            assert_eq!(parse_address(&sol).unwrap(), acct);
            assert_eq!(parse_address(&format!("0x{sol}")).unwrap(), acct);
            assert_eq!(to_solidity_address(&parse_address(&sol).unwrap()), sol);
            // Cross-form agreement: every form names the same account.
            assert_eq!(
                parse_address(&encode_with_checksum(&acct, Network::Mainnet)).unwrap(),
                parse_address(&sol).unwrap()
            );
        }
    }
}
