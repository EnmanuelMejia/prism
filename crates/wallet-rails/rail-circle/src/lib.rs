//! `rail-circle` — Circle USDC + CCTP codec / record core (pure, no
//! I/O, no network, no credentials).
//!
//! Charter (spec row W-11): "**Circle USDC + CCTP** | Access class
//! PUBLIC API — primary fiat<->crypto bridge". This crate is the
//! OFFLINE validation/record layer for that rail, built to the same
//! pattern as its landed siblings (`rail-evm`, `rail-xlm`, `rail-btc`,
//! …): published registries, typed errors, full local validation —
//! and nothing that touches a network.
//!
//! # What is built here
//!
//! - The **CCTP domain registry** ([`CctpDomain`], [`domain_by_id`],
//!   [`domain_by_name`], [`all_domains`]): Circle's published CCTP
//!   domain IDs for every chain this wallet program can actually
//!   serve — the EVM chains Ethereum (0), Avalanche (1), OP Mainnet
//!   (2), Arbitrum (3), Base (6) and Polygon PoS (7), plus Noble (4),
//!   the Cosmos USDC chain.
//! - **USDC amount validation** ([`USDC_DECIMALS`],
//!   [`parse_usdc_amount`], [`format_usdc_amount`],
//!   [`validate_amount_minor`]) in the wallet core's own convention:
//!   signed `i128` scaled integers at 6 decimals (micro-USDC), exact
//!   decimal conversion, over-precision a typed error, never rounding.
//! - The **CCTP transfer record** ([`CctpTransfer`]) and its full
//!   local validation: distinct source/destination domains, positive
//!   amount, and a bytes32 mint recipient checked per destination
//!   family (see below).
//! - **Plain (same-chain) USDC destination validation**
//!   ([`validate_usdc_destination`], [`classify_usdc_destination`]):
//!   for EVM chains a USDC destination is an EVM address, validated by
//!   delegating to the `rail-evm` codec.
//!
//! # Solana (CCTP domain 5) is EXCLUDED — deliberately
//!
//! Circle publishes Solana as CCTP domain 5. It is NOT in this
//! registry: this wallet program has no Solana rail, so SOL is not a
//! served chain in this program today and a registry entry for it
//! would claim a capability that does not exist. Looking domain 5 up
//! is a distinct typed error ([`DomainError::ExcludedDomain`]), not a
//! generic "unknown", so callers can tell "known chain, not served"
//! apart from "no such domain". The exclusion is pinned by test.
//!
//! # EVM validation delegates to `rail-evm` — by construction, not copy
//!
//! `il-wallet-core` validates Circle destinations through its shared
//! `Rail::Evm | Rail::Circle` arm, which delegates to
//! `rail_evm::classify` (full EIP-55 validation). This crate delegates
//! to the SAME codec for plain USDC destinations and for the EVM form
//! of CCTP mint recipients, so rail-circle and the wallet core can
//! never disagree about an EVM address: there is one codec and both
//! consume it. (Depending on `il-wallet-core` from here would invert
//! the tree's dependency direction — the core depends on the rails —
//! so delegation is to `rail-evm` directly, exactly as the core does.)
//!
//! # Mint-recipient validation, per destination family
//!
//! A CCTP mint recipient is a bytes32 value. For an **EVM**
//! destination domain it MUST be a left-padded EVM address: the high
//! 12 bytes zero and the low 20 bytes a valid EVM address under the
//! `rail-evm` codec — checked, and reported as
//! [`RecipientValidation::EvmAddressVerified`]. For the **Noble /
//! Cosmos** destination the recipient is checked as bytes32 ONLY and
//! labelled [`RecipientValidation::FormOnlyBytes32`]: no Cosmos
//! address codec exists in this tree, and this crate does not imply
//! one does. The same form-only labelling applies to a Noble sender.
//!
//! # Same-domain transfers are NOT CCTP
//!
//! A CCTP transfer burns on one domain and mints on another, so
//! `source == destination` is refused by [`CctpTransfer`] with the
//! distinct typed reason [`TransferError::SameDomain`]. A same-chain
//! USDC movement is a plain transfer; its destination is validated by
//! [`validate_usdc_destination`] instead. The two are modelled
//! separately rather than sharing one record with a flag.
//!
//! # NOT built here (the W-11 remainder)
//!
//! Live Circle API integration is NOT built: no API client, no
//! network, no credentials, no transfer execution, no CCTP message
//! passing and no attestation fetching. This crate is the offline
//! validation/record layer only — the layer its sibling rails have
//! landed at — and W-11 stays PARTIAL on exactly that remainder.
//! The `il-iso20022` dependency stays for the future ISO 20022
//! wiring, as in every other rail.
//!
//! # Record encoding (no serde — the sibling pattern)
//!
//! No rail crate in this tree uses serde; records round-trip through
//! a documented canonical text encoding instead
//! ([`CctpTransfer::to_record_string`] /
//! [`CctpTransfer::from_record_string`]), pinned by round-trip tests.

use std::fmt;

// ===========================================================================
// CCTP domain registry (Circle's published domain IDs)
// ===========================================================================

/// The chain family a CCTP domain belongs to. The family decides how
/// addresses on that domain are validated: EVM domains have the
/// `rail-evm` codec; the Cosmos domain (Noble) is form-only in this
/// tree (no Cosmos address codec exists here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainFamily {
    Evm,
    Cosmos,
}

impl fmt::Display for ChainFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evm => write!(f, "EVM"),
            Self::Cosmos => write!(f, "Cosmos"),
        }
    }
}

/// One served CCTP domain: Circle's published domain `id`, the
/// chain's canonical `name`, and its `family`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CctpDomain {
    pub id: u32,
    pub name: &'static str,
    pub family: ChainFamily,
}

/// Ethereum — CCTP domain 0.
pub const DOMAIN_ETHEREUM: CctpDomain = CctpDomain {
    id: 0,
    name: "Ethereum",
    family: ChainFamily::Evm,
};
/// Avalanche — CCTP domain 1.
pub const DOMAIN_AVALANCHE: CctpDomain = CctpDomain {
    id: 1,
    name: "Avalanche",
    family: ChainFamily::Evm,
};
/// OP Mainnet (Optimism) — CCTP domain 2.
pub const DOMAIN_OP_MAINNET: CctpDomain = CctpDomain {
    id: 2,
    name: "OP Mainnet",
    family: ChainFamily::Evm,
};
/// Arbitrum — CCTP domain 3.
pub const DOMAIN_ARBITRUM: CctpDomain = CctpDomain {
    id: 3,
    name: "Arbitrum",
    family: ChainFamily::Evm,
};
/// Noble, the Cosmos USDC chain — CCTP domain 4.
pub const DOMAIN_NOBLE: CctpDomain = CctpDomain {
    id: 4,
    name: "Noble",
    family: ChainFamily::Cosmos,
};
/// Base — CCTP domain 6.
pub const DOMAIN_BASE: CctpDomain = CctpDomain {
    id: 6,
    name: "Base",
    family: ChainFamily::Evm,
};
/// Polygon PoS — CCTP domain 7.
pub const DOMAIN_POLYGON_POS: CctpDomain = CctpDomain {
    id: 7,
    name: "Polygon PoS",
    family: ChainFamily::Evm,
};

/// Circle's published CCTP domain ID for Solana. Named ONLY so the
/// exclusion can be reported precisely; Solana is not a served chain
/// in this wallet program (no Solana rail) and is never returned by
/// the registry lookups as a domain.
pub const SOLANA_CCTP_DOMAIN_ID: u32 = 5;

/// Every CCTP domain this wallet program serves, in domain-ID order.
/// Solana (5) is absent by design — see the module docs.
pub fn all_domains() -> [CctpDomain; 7] {
    [
        DOMAIN_ETHEREUM,
        DOMAIN_AVALANCHE,
        DOMAIN_OP_MAINNET,
        DOMAIN_ARBITRUM,
        DOMAIN_NOBLE,
        DOMAIN_BASE,
        DOMAIN_POLYGON_POS,
    ]
}

/// Typed failure reasons for a CCTP domain lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DomainError {
    /// No CCTP domain with this ID exists in Circle's published set
    /// (as far as this registry models it).
    UnknownDomainId(u32),
    /// No served CCTP domain with this name.
    UnknownDomainName(String),
    /// The ID/name IS a published CCTP domain, but the chain is not
    /// served by this wallet program, so it is excluded from the
    /// registry. Carries the published ID and chain name (today this
    /// is exactly Solana, domain 5: no Solana rail exists here).
    ExcludedDomain { id: u32, name: &'static str },
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDomainId(id) => write!(f, "unknown CCTP domain id {id}"),
            Self::UnknownDomainName(name) => write!(f, "unknown CCTP domain name {name:?}"),
            Self::ExcludedDomain { id, name } => write!(
                f,
                "CCTP domain {id} ({name}) is a published Circle domain but is \
                 excluded: this wallet program does not serve that chain"
            ),
        }
    }
}
impl std::error::Error for DomainError {}

/// Resolve a CCTP domain by Circle's published domain ID. Domain 5
/// is [`DomainError::ExcludedDomain`] (Solana, not served); any other
/// unlisted ID is [`DomainError::UnknownDomainId`].
pub fn domain_by_id(id: u32) -> Result<CctpDomain, DomainError> {
    if id == SOLANA_CCTP_DOMAIN_ID {
        return Err(DomainError::ExcludedDomain { id, name: "Solana" });
    }
    all_domains()
        .into_iter()
        .find(|d| d.id == id)
        .ok_or(DomainError::UnknownDomainId(id))
}

/// Resolve a CCTP domain by chain name. Matching is case-insensitive
/// on the canonical name; the documented aliases "Optimism" (OP
/// Mainnet) and "Polygon" (Polygon PoS) also resolve. "Solana" is
/// [`DomainError::ExcludedDomain`]; anything else unlisted is
/// [`DomainError::UnknownDomainName`].
pub fn domain_by_name(name: &str) -> Result<CctpDomain, DomainError> {
    let n = name.trim();
    if n.eq_ignore_ascii_case("solana") {
        return Err(DomainError::ExcludedDomain {
            id: SOLANA_CCTP_DOMAIN_ID,
            name: "Solana",
        });
    }
    if n.eq_ignore_ascii_case("optimism") {
        return Ok(DOMAIN_OP_MAINNET);
    }
    if n.eq_ignore_ascii_case("polygon") {
        return Ok(DOMAIN_POLYGON_POS);
    }
    all_domains()
        .into_iter()
        .find(|d| d.name.eq_ignore_ascii_case(n))
        .ok_or_else(|| DomainError::UnknownDomainName(name.to_string()))
}

// ===========================================================================
// USDC amounts — the wallet core's i128 scaled-integer convention at 6 dp
// ===========================================================================

/// USDC's decimal scale: 6 fractional digits (micro-USDC is the minor
/// unit). The same constant `il-wallet-core`'s asset registry records
/// for `USDC` on `Rail::Circle`.
pub const USDC_DECIMALS: u32 = 6;

/// Typed failure reasons for a USDC amount.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AmountError {
    /// A transfer amount must be strictly positive; zero and negative
    /// minor-unit amounts are refused.
    NonPositive { minor: i128 },
    /// The decimal input carries more fractional digits than USDC's
    /// 6 — refused, never rounded (the core's `OverPrecision` rule).
    OverPrecision { input: String },
    /// The decimal input is not digits with at most one decimal point.
    InvalidAmount { input: String, reason: String },
    /// The amount overflows the `i128` scaled range.
    AmountOverflow,
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonPositive { minor } => {
                write!(
                    f,
                    "USDC transfer amount must be positive, got {minor} micro-USDC"
                )
            }
            Self::OverPrecision { input } => write!(
                f,
                "amount {input:?} has more than {USDC_DECIMALS} fractional digits for USDC; \
                 refusing to round"
            ),
            Self::InvalidAmount { input, reason } => {
                write!(f, "invalid USDC amount {input:?}: {reason}")
            }
            Self::AmountOverflow => {
                write!(f, "USDC amount overflowed the i128 scaled range")
            }
        }
    }
}
impl std::error::Error for AmountError {}

/// Validate a minor-unit (micro-USDC) transfer amount: strictly
/// positive. Returns the amount unchanged on success.
pub fn validate_amount_minor(minor: i128) -> Result<i128, AmountError> {
    if minor <= 0 {
        return Err(AmountError::NonPositive { minor });
    }
    Ok(minor)
}

/// Exact decimal-string → micro-USDC conversion, mirroring
/// `il-wallet-core`'s `Ledger::parse_amount` for the USDC asset:
/// optional leading `-`/`+`, digits, at most one `.`; more than 6
/// fractional digits is [`AmountError::OverPrecision`], never a
/// rounding. Like the core's conversion this is a pure conversion —
/// it may return zero or a negative value; transfer positivity is
/// enforced by [`validate_amount_minor`] / [`CctpTransfer::new`].
pub fn parse_usdc_amount(input: &str) -> Result<i128, AmountError> {
    let s = input.trim();
    let invalid = |reason: &str| AmountError::InvalidAmount {
        input: input.to_string(),
        reason: reason.to_string(),
    };
    if s.is_empty() {
        return Err(invalid("empty amount"));
    }
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if s.is_empty()
        || !s.chars().all(|c| c.is_ascii_digit() || c == '.')
        || s.matches('.').count() > 1
    {
        return Err(invalid("expected digits with at most one decimal point"));
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, fr)) => (i, fr),
        None => (s, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(invalid("no digits"));
    }
    if frac_part.len() > USDC_DECIMALS as usize {
        return Err(AmountError::OverPrecision {
            input: input.to_string(),
        });
    }
    let scale = 10i128.pow(USDC_DECIMALS);
    let int_val: i128 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse::<i128>()
            .map_err(|_| AmountError::AmountOverflow)?
    };
    let mut frac_padded = frac_part.to_string();
    while frac_padded.len() < USDC_DECIMALS as usize {
        frac_padded.push('0');
    }
    let frac_val: i128 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded
            .parse::<i128>()
            .map_err(|_| AmountError::AmountOverflow)?
    };
    let v = int_val
        .checked_mul(scale)
        .and_then(|x| x.checked_add(frac_val))
        .ok_or(AmountError::AmountOverflow)?;
    Ok(if neg { -v } else { v })
}

/// Parse a decimal USDC amount AND enforce transfer positivity —
/// the one-call form transfer construction uses.
pub fn parse_transfer_amount(input: &str) -> Result<i128, AmountError> {
    validate_amount_minor(parse_usdc_amount(input)?)
}

/// Micro-USDC → canonical decimal string with exactly 6 fractional
/// digits (the core's `format_amount` shape for USDC; parse∘format is
/// the identity on scaled integers).
pub fn format_usdc_amount(minor: i128) -> String {
    let scale = 10i128.pow(USDC_DECIMALS);
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    format!("{}{}.{:06}", sign, abs / scale as u128, abs % scale as u128)
}

// ===========================================================================
// Plain (same-chain) USDC destinations — delegation to the rail-evm codec
// ===========================================================================

/// Classification of a plain USDC destination address, mirroring the
/// sibling rails' classify API. The verdict IS `rail_evm::classify`'s:
/// this type only renames it into this crate's vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestinationClassification {
    Valid { checksum: rail_evm::ChecksumState },
    Invalid { reason: rail_evm::InvalidReason },
}

/// Fully-validating classification of a plain (same-chain) USDC
/// destination. USDC destinations on the served EVM chains are EVM
/// addresses, so this delegates to `rail_evm::classify` — the exact
/// codec `il-wallet-core`'s shared `Rail::Evm | Rail::Circle` arm
/// consumes — and rail-circle and the core therefore agree on every
/// address by construction.
pub fn classify_usdc_destination(address: &str) -> DestinationClassification {
    match rail_evm::classify(address) {
        rail_evm::Classification::Valid { checksum } => {
            DestinationClassification::Valid { checksum }
        }
        rail_evm::Classification::Invalid { reason } => {
            DestinationClassification::Invalid { reason }
        }
    }
}

/// Error for the strict plain-destination entry point; carries the
/// `rail-evm` codec's typed reason verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DestinationError(pub rail_evm::InvalidReason);

impl fmt::Display for DestinationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid USDC destination: EVM address failed full validation: {}",
            self.0
        )
    }
}
impl std::error::Error for DestinationError {}

/// Validate a plain (same-chain) USDC destination address under the
/// shared codec's full rules (shape + EIP-55 checksum for mixed-case
/// input; all-lower / all-upper unchecksummed forms are valid, exactly
/// the core arm's documented policy, because the verdict is the
/// codec's).
pub fn validate_usdc_destination(address: &str) -> Result<(), DestinationError> {
    match classify_usdc_destination(address) {
        DestinationClassification::Valid { .. } => Ok(()),
        DestinationClassification::Invalid { reason } => Err(DestinationError(reason)),
    }
}

/// Convenience boolean form of [`classify_usdc_destination`].
pub fn is_valid_usdc_destination(address: &str) -> bool {
    matches!(
        classify_usdc_destination(address),
        DestinationClassification::Valid { .. }
    )
}

// ===========================================================================
// Bytes32 mint recipient
// ===========================================================================

/// Typed failure reasons for a bytes32 mint-recipient value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RecipientError {
    /// Not exactly 64 hex characters (after an optional `0x`).
    BadLength { hex_chars: usize },
    /// A non-hex character in the hex form.
    BadHex,
    /// The source EVM address string failed the `rail-evm` codec.
    InvalidEvmAddress(rail_evm::InvalidReason),
}

impl fmt::Display for RecipientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength { hex_chars } => {
                write!(
                    f,
                    "mint recipient must be 64 hex chars (bytes32), got {hex_chars}"
                )
            }
            Self::BadHex => write!(f, "non-hex character in mint recipient"),
            Self::InvalidEvmAddress(r) => write!(f, "invalid EVM address for mint recipient: {r}"),
        }
    }
}
impl std::error::Error for RecipientError {}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// A CCTP mint recipient: exactly 32 bytes. On-chain CCTP carries the
/// recipient in this form for every destination family; what the
/// bytes must MEAN differs per family and is enforced by
/// [`CctpTransfer::validate`] / [`MintRecipient::validate_for_domain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MintRecipient(pub [u8; 32]);

impl MintRecipient {
    /// Wrap raw bytes32.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse the hex form: `0x` + 64 hex chars, or a bare 64 hex
    /// chars. Case-insensitive (bytes32 carries no checksum casing).
    pub fn from_hex_str(s: &str) -> Result<Self, RecipientError> {
        let t = s.trim();
        let hex = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        if hex.len() != 64 {
            return Err(RecipientError::BadLength {
                hex_chars: hex.len(),
            });
        }
        let b = hex.as_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = hex_nibble(b[2 * i]).ok_or(RecipientError::BadHex)?;
            let lo = hex_nibble(b[2 * i + 1]).ok_or(RecipientError::BadHex)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Build the left-padded bytes32 form of an EVM address string,
    /// parsed under the full `rail-evm` rules (a bad-checksum
    /// mixed-case address is refused by the codec, as in the core).
    pub fn from_evm_address(address: &str) -> Result<Self, RecipientError> {
        let bytes =
            rail_evm::parse_address(address).map_err(|e| RecipientError::InvalidEvmAddress(e.0))?;
        let mut out = [0u8; 32];
        out[12..].copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// The canonical hex form: `0x` + 64 lowercase hex chars.
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(66);
        s.push_str("0x");
        for byte in self.0 {
            s.push_str(&format!("{byte:02x}"));
        }
        s
    }

    /// True iff the high 12 bytes are all zero — the left-padding an
    /// EVM address must carry in bytes32 form.
    pub fn is_left_padded_evm_form(&self) -> bool {
        self.0[..12].iter().all(|&b| b == 0)
    }

    /// The EVM address in the low 20 bytes, in canonical EIP-55
    /// checksummed form (via the `rail-evm` encoder) — `Some` only
    /// when the value is in left-padded EVM form.
    pub fn evm_address(&self) -> Option<String> {
        if !self.is_left_padded_evm_form() {
            return None;
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&self.0[12..]);
        Some(rail_evm::checksum_address_for_bytes(&addr))
    }

    /// Validate this recipient for a destination domain, returning
    /// HOW it was validated — the label is part of the result, so a
    /// form-only check can never be silently upgraded in a report:
    ///
    /// - EVM destination: the value must be left-padded and its low
    ///   20 bytes must pass the `rail-evm` codec (checked by
    ///   classifying the canonical checksummed rendering, which the
    ///   codec must accept as `ChecksummedValid`).
    /// - Cosmos destination (Noble): bytes32 form only. No Cosmos
    ///   address codec exists in this tree; nothing stronger is
    ///   claimed.
    pub fn validate_for_domain(
        &self,
        destination: CctpDomain,
    ) -> Result<RecipientValidation, TransferError> {
        match destination.family {
            ChainFamily::Evm => {
                if !self.is_left_padded_evm_form() {
                    return Err(TransferError::RecipientNotLeftPadded {
                        destination: destination.name,
                    });
                }
                let addr = self.evm_address().expect("left-padded form checked above");
                match rail_evm::classify(&addr) {
                    rail_evm::Classification::Valid {
                        checksum: rail_evm::ChecksumState::ChecksummedValid,
                    } => Ok(RecipientValidation::EvmAddressVerified),
                    rail_evm::Classification::Valid { .. } => {
                        // Unreachable for a canonical rendering, but
                        // never silently accept a lesser state.
                        Err(TransferError::RecipientInvalidEvm {
                            destination: destination.name,
                            reason: rail_evm::InvalidReason::BadChecksum,
                        })
                    }
                    rail_evm::Classification::Invalid { reason } => {
                        Err(TransferError::RecipientInvalidEvm {
                            destination: destination.name,
                            reason,
                        })
                    }
                }
            }
            ChainFamily::Cosmos => Ok(RecipientValidation::FormOnlyBytes32),
        }
    }
}

impl fmt::Display for MintRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// HOW a mint recipient (or a Cosmos sender) was validated. The
/// form-only variant is a label of record: it states plainly that no
/// address codec checked the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecipientValidation {
    /// EVM destination: left-padding verified and the low 20 bytes
    /// passed the `rail-evm` codec as an EVM address.
    EvmAddressVerified,
    /// Cosmos destination (Noble): bytes32 FORM ONLY — no Cosmos
    /// address codec exists in this tree, so no address-level
    /// validation was or could be performed.
    FormOnlyBytes32,
}

impl fmt::Display for RecipientValidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EvmAddressVerified => write!(f, "EVM address verified via rail-evm codec"),
            Self::FormOnlyBytes32 => {
                write!(
                    f,
                    "bytes32 form only (no Cosmos address codec in this tree)"
                )
            }
        }
    }
}

// ===========================================================================
// CCTP transfer record + validation
// ===========================================================================

/// Typed failure reasons for a CCTP transfer record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TransferError {
    /// A domain in the record does not resolve in the registry.
    Domain(DomainError),
    /// Source and destination are the same domain. CCTP burns on one
    /// domain and mints on another; a same-domain movement is a plain
    /// transfer (validate its destination with
    /// [`validate_usdc_destination`]), NOT a CCTP transfer. This is a
    /// distinct reason by design, so the two flows can never be
    /// confused in a report.
    SameDomain { domain: &'static str },
    /// The amount failed USDC amount validation.
    Amount(AmountError),
    /// EVM destination, but the mint recipient's high 12 bytes are
    /// not all zero — it is not a left-padded EVM address.
    RecipientNotLeftPadded { destination: &'static str },
    /// EVM destination, left-padded, but the low 20 bytes failed the
    /// `rail-evm` codec.
    RecipientInvalidEvm {
        destination: &'static str,
        reason: rail_evm::InvalidReason,
    },
    /// The sender string is empty (after trimming).
    EmptySender,
    /// EVM source domain, but the sender failed the `rail-evm` codec.
    SenderInvalidEvm {
        source: &'static str,
        reason: rail_evm::InvalidReason,
    },
    /// A record-string field is malformed (see
    /// [`CctpTransfer::from_record_string`]).
    BadRecord { reason: String },
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(e) => write!(f, "{e}"),
            Self::SameDomain { domain } => write!(
                f,
                "same-domain transfer on {domain} is not a CCTP transfer \
                 (CCTP burns and mints on different domains); use a plain transfer"
            ),
            Self::Amount(e) => write!(f, "{e}"),
            Self::RecipientNotLeftPadded { destination } => write!(
                f,
                "mint recipient for EVM destination {destination} is not a \
                 left-padded EVM address (high 12 bytes must be zero)"
            ),
            Self::RecipientInvalidEvm {
                destination,
                reason,
            } => write!(
                f,
                "mint recipient for EVM destination {destination} failed \
                 EVM validation: {reason}"
            ),
            Self::EmptySender => write!(f, "sender is empty"),
            Self::SenderInvalidEvm { source, reason } => write!(
                f,
                "sender for EVM source {source} failed EVM validation: {reason}"
            ),
            Self::BadRecord { reason } => write!(f, "malformed CCTP record: {reason}"),
        }
    }
}
impl std::error::Error for TransferError {}

impl From<DomainError> for TransferError {
    fn from(e: DomainError) -> Self {
        Self::Domain(e)
    }
}
impl From<AmountError> for TransferError {
    fn from(e: AmountError) -> Self {
        Self::Amount(e)
    }
}

/// A CCTP transfer record: burn USDC on `source_domain`, mint on
/// `destination_domain`, `amount_minor` micro-USDC, to
/// `mint_recipient`, sent by `sender` (an address string on the
/// source domain). Construct through [`CctpTransfer::new`] or
/// re-check an existing record with [`CctpTransfer::validate`]; the
/// fields are public in the sibling-struct style, so `validate` is
/// the invariant keeper for records built by hand.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CctpTransfer {
    pub source_domain: CctpDomain,
    pub destination_domain: CctpDomain,
    /// Amount in micro-USDC (i128 scaled integer at 6 dp — the core
    /// convention). Must be strictly positive.
    pub amount_minor: i128,
    pub mint_recipient: MintRecipient,
    /// Sender address on the source domain, as presented. For an EVM
    /// source it is fully validated by the `rail-evm` codec; for the
    /// Noble/Cosmos source it is form-only (non-empty) and labelled
    /// as such by [`CctpTransfer::sender_validation`].
    pub sender: String,
}

/// HOW a transfer's sender was validated (same honesty rule as
/// [`RecipientValidation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SenderValidation {
    /// EVM source: the sender passed the `rail-evm` codec.
    EvmAddressVerified,
    /// Cosmos source (Noble): non-empty string, FORM ONLY — no Cosmos
    /// address codec exists in this tree.
    FormOnly,
}

impl CctpTransfer {
    /// Build and fully validate a CCTP transfer record.
    pub fn new(
        source_domain: CctpDomain,
        destination_domain: CctpDomain,
        amount_minor: i128,
        mint_recipient: MintRecipient,
        sender: impl Into<String>,
    ) -> Result<Self, TransferError> {
        let t = Self {
            source_domain,
            destination_domain,
            amount_minor,
            mint_recipient,
            sender: sender.into(),
        };
        t.validate()?;
        Ok(t)
    }

    /// Full local validation of this record:
    ///
    /// 1. both domains resolve in the registry (a hand-built record
    ///    carrying an unlisted domain value is refused);
    /// 2. source ≠ destination ([`TransferError::SameDomain`]);
    /// 3. amount strictly positive micro-USDC;
    /// 4. mint recipient valid for the destination family (see
    ///    [`MintRecipient::validate_for_domain`]);
    /// 5. sender non-empty, and for an EVM source a valid EVM
    ///    address under the `rail-evm` codec.
    pub fn validate(&self) -> Result<(), TransferError> {
        // (1) The stored domains must be the registry's own values.
        let src = domain_by_id(self.source_domain.id)?;
        let dst = domain_by_id(self.destination_domain.id)?;
        if src != self.source_domain || dst != self.destination_domain {
            return Err(TransferError::Domain(DomainError::UnknownDomainId(
                if src != self.source_domain {
                    self.source_domain.id
                } else {
                    self.destination_domain.id
                },
            )));
        }
        // (2) CCTP is cross-domain by definition.
        if self.source_domain.id == self.destination_domain.id {
            return Err(TransferError::SameDomain {
                domain: self.source_domain.name,
            });
        }
        // (3) Amount.
        validate_amount_minor(self.amount_minor)?;
        // (4) Mint recipient, per destination family.
        self.mint_recipient
            .validate_for_domain(self.destination_domain)?;
        // (5) Sender, per source family.
        self.sender_validation()?;
        Ok(())
    }

    /// How the mint recipient validates for this record's
    /// destination — including the form-only label for Noble.
    pub fn recipient_validation(&self) -> Result<RecipientValidation, TransferError> {
        self.mint_recipient
            .validate_for_domain(self.destination_domain)
    }

    /// How the sender validates for this record's source family.
    pub fn sender_validation(&self) -> Result<SenderValidation, TransferError> {
        let s = self.sender.trim();
        if s.is_empty() {
            return Err(TransferError::EmptySender);
        }
        match self.source_domain.family {
            ChainFamily::Evm => match rail_evm::classify(s) {
                rail_evm::Classification::Valid { .. } => Ok(SenderValidation::EvmAddressVerified),
                rail_evm::Classification::Invalid { reason } => {
                    Err(TransferError::SenderInvalidEvm {
                        source: self.source_domain.name,
                        reason,
                    })
                }
            },
            ChainFamily::Cosmos => Ok(SenderValidation::FormOnly),
        }
    }

    /// Canonical record encoding (the no-serde sibling pattern):
    /// `cctp-v1|src=<domain id>|dst=<domain id>|amount=<micro-USDC>`
    /// `|recipient=<0x + 64 hex>|sender=<sender string>`.
    /// The sender must not contain `|` (no served sender form does);
    /// [`CctpTransfer::from_record_string`] is its exact inverse for
    /// every record this function produces.
    pub fn to_record_string(&self) -> String {
        format!(
            "cctp-v1|src={}|dst={}|amount={}|recipient={}|sender={}",
            self.source_domain.id,
            self.destination_domain.id,
            self.amount_minor,
            self.mint_recipient.to_hex(),
            self.sender.trim(),
        )
    }

    /// Parse a record produced by [`CctpTransfer::to_record_string`]
    /// and fully validate it (domains resolve, cross-domain, amount,
    /// recipient and sender rules all re-checked — a parsed record is
    /// never trusted on its face).
    pub fn from_record_string(s: &str) -> Result<Self, TransferError> {
        let bad = |reason: &str| TransferError::BadRecord {
            reason: reason.to_string(),
        };
        let parts: Vec<&str> = s.trim().split('|').collect();
        if parts.len() != 6 || parts[0] != "cctp-v1" {
            return Err(bad("expected cctp-v1 with 6 pipe-separated fields"));
        }
        let field = |idx: usize, key: &str| -> Result<&str, TransferError> {
            parts[idx]
                .strip_prefix(key)
                .ok_or_else(|| bad(&format!("field {} must start with {key}", idx)))
        };
        let src_id: u32 = field(1, "src=")?
            .parse()
            .map_err(|_| bad("src is not a domain id"))?;
        let dst_id: u32 = field(2, "dst=")?
            .parse()
            .map_err(|_| bad("dst is not a domain id"))?;
        let amount: i128 = field(3, "amount=")?
            .parse()
            .map_err(|_| bad("amount is not an integer"))?;
        let recipient = MintRecipient::from_hex_str(field(4, "recipient=")?)
            .map_err(|e| bad(&format!("recipient: {e}")))?;
        let sender = field(5, "sender=")?.to_string();
        Self::new(
            domain_by_id(src_id)?,
            domain_by_id(dst_id)?,
            amount,
            recipient,
            sender,
        )
    }
}

// ===========================================================================
// Tests — domain IDs are Circle's published CCTP values; EVM address
// vectors are the official EIP-55 examples (via the rail-evm codec).
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Official EIP-55 checksummed vector (also a rail-evm fixture).
    const CHECKSUMMED: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    /// The same address all-lowercase (unchecksummed, valid).
    const LOWER: &str = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
    /// Mixed case whose capitalisation is NOT the EIP-55 checksum.
    const BAD_CHECKSUM: &str = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

    fn padded_recipient() -> MintRecipient {
        MintRecipient::from_evm_address(CHECKSUMMED).unwrap()
    }

    // -- registry -----------------------------------------------------

    #[test]
    fn registry_resolves_every_domain_by_id_and_name() {
        let expected: [(u32, &str, ChainFamily); 7] = [
            (0, "Ethereum", ChainFamily::Evm),
            (1, "Avalanche", ChainFamily::Evm),
            (2, "OP Mainnet", ChainFamily::Evm),
            (3, "Arbitrum", ChainFamily::Evm),
            (4, "Noble", ChainFamily::Cosmos),
            (6, "Base", ChainFamily::Evm),
            (7, "Polygon PoS", ChainFamily::Evm),
        ];
        assert_eq!(all_domains().len(), 7);
        for (id, name, family) in expected {
            let by_id = domain_by_id(id).unwrap();
            assert_eq!(by_id.name, name);
            assert_eq!(by_id.family, family);
            let by_name = domain_by_name(name).unwrap();
            assert_eq!(by_name, by_id, "{name}");
            // Name lookup is case-insensitive.
            assert_eq!(domain_by_name(&name.to_lowercase()).unwrap(), by_id);
        }
        // Documented aliases resolve to the same domains.
        assert_eq!(domain_by_name("Optimism").unwrap(), DOMAIN_OP_MAINNET);
        assert_eq!(domain_by_name("Polygon").unwrap(), DOMAIN_POLYGON_POS);
        // Registry order is domain-ID order and matches the constants.
        let ids: Vec<u32> = all_domains().iter().map(|d| d.id).collect();
        assert_eq!(ids, vec![0, 1, 2, 3, 4, 6, 7]);
    }

    #[test]
    fn registry_unknown_domains_are_typed_errors() {
        assert_eq!(domain_by_id(8), Err(DomainError::UnknownDomainId(8)));
        assert_eq!(domain_by_id(99), Err(DomainError::UnknownDomainId(99)));
        assert_eq!(
            domain_by_name("Dogechain"),
            Err(DomainError::UnknownDomainName("Dogechain".to_string()))
        );
        assert_eq!(
            domain_by_name(""),
            Err(DomainError::UnknownDomainName(String::new()))
        );
    }

    #[test]
    fn solana_domain_5_is_excluded_and_tested() {
        // The exclusion is a behaviour, not a comment: domain 5 is
        // absent from the registry and both lookups refuse it with
        // the DISTINCT excluded reason (not "unknown").
        assert!(all_domains().iter().all(|d| d.id != SOLANA_CCTP_DOMAIN_ID));
        assert!(all_domains().iter().all(|d| d.name != "Solana"));
        assert_eq!(
            domain_by_id(5),
            Err(DomainError::ExcludedDomain {
                id: 5,
                name: "Solana"
            })
        );
        assert_eq!(
            domain_by_name("Solana"),
            Err(DomainError::ExcludedDomain {
                id: 5,
                name: "Solana"
            })
        );
        assert_eq!(
            domain_by_name("solana"),
            Err(DomainError::ExcludedDomain {
                id: 5,
                name: "Solana"
            })
        );
        // …and the excluded error is distinguishable from unknown.
        assert_ne!(domain_by_id(5), domain_by_id(8));
    }

    // -- amounts --------------------------------------------------------

    #[test]
    fn amounts_zero_and_negative_rejected() {
        assert_eq!(
            validate_amount_minor(0),
            Err(AmountError::NonPositive { minor: 0 })
        );
        assert_eq!(
            validate_amount_minor(-1),
            Err(AmountError::NonPositive { minor: -1 })
        );
        assert_eq!(
            validate_amount_minor(-1_000_000),
            Err(AmountError::NonPositive { minor: -1_000_000 })
        );
        assert_eq!(validate_amount_minor(1), Ok(1));
        // The decimal path enforces the same rule for transfers.
        assert_eq!(
            parse_transfer_amount("0"),
            Err(AmountError::NonPositive { minor: 0 })
        );
        assert_eq!(
            parse_transfer_amount("0.000000"),
            Err(AmountError::NonPositive { minor: 0 })
        );
        assert_eq!(
            parse_transfer_amount("-2.50"),
            Err(AmountError::NonPositive { minor: -2_500_000 })
        );
    }

    #[test]
    fn amounts_decimal_conversion_exact_at_6dp() {
        // Exactly 6 decimal places accepted, converted exactly.
        assert_eq!(parse_usdc_amount("1.000001").unwrap(), 1_000_001);
        assert_eq!(parse_usdc_amount("123.456789").unwrap(), 123_456_789);
        assert_eq!(parse_usdc_amount("0.000001").unwrap(), 1);
        assert_eq!(parse_usdc_amount("2.5").unwrap(), 2_500_000);
        assert_eq!(parse_usdc_amount("42").unwrap(), 42_000_000);
        assert_eq!(parse_usdc_amount(".5").unwrap(), 500_000);
        assert_eq!(parse_usdc_amount("+3.25").unwrap(), 3_250_000);
        // Pure conversion mirrors the core: sign is preserved here;
        // positivity is the transfer layer's rule.
        assert_eq!(parse_usdc_amount("-2.50").unwrap(), -2_500_000);
        assert_eq!(parse_usdc_amount("0").unwrap(), 0);
        // Format is the exact inverse, 6 dp always.
        assert_eq!(format_usdc_amount(1_000_001), "1.000001");
        assert_eq!(format_usdc_amount(123_456_789), "123.456789");
        assert_eq!(format_usdc_amount(1), "0.000001");
        assert_eq!(format_usdc_amount(0), "0.000000");
        assert_eq!(format_usdc_amount(-2_500_000), "-2.500000");
        for v in [1i128, 999_999, 1_000_000, 123_456_789, 42_000_000] {
            assert_eq!(parse_usdc_amount(&format_usdc_amount(v)).unwrap(), v);
        }
    }

    #[test]
    fn amounts_7dp_rejected_never_rounded() {
        // 7 fractional digits is OverPrecision — a typed refusal,
        // exactly the core's rule (no silent rounding of money).
        for input in ["0.0000001", "1.1234567", "10.0000005"] {
            assert_eq!(
                parse_usdc_amount(input),
                Err(AmountError::OverPrecision {
                    input: input.to_string()
                }),
                "{input}"
            );
            assert_eq!(
                parse_transfer_amount(input),
                Err(AmountError::OverPrecision {
                    input: input.to_string()
                }),
                "{input}"
            );
        }
        // Malformed inputs are InvalidAmount, a different reason.
        for input in ["", "abc", "1.2.3", ".", "1,000.00"] {
            assert!(
                matches!(
                    parse_usdc_amount(input),
                    Err(AmountError::InvalidAmount { .. })
                ),
                "{input}"
            );
        }
    }

    // -- plain same-chain destinations ----------------------------------

    #[test]
    fn same_chain_destination_uses_shared_codec() {
        // Known-valid forms validate (checksummed + unchecksummed,
        // the core arm's documented policy — the codec's verdict).
        for a in [
            CHECKSUMMED,
            LOWER,
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert!(validate_usdc_destination(a).is_ok(), "{a}");
            assert!(is_valid_usdc_destination(a), "{a}");
        }
        // A checksum-invalid mixed-case address is rejected, with the
        // codec's BadChecksum reason carried verbatim.
        assert_eq!(
            validate_usdc_destination(BAD_CHECKSUM),
            Err(DestinationError(rail_evm::InvalidReason::BadChecksum))
        );
        assert!(!is_valid_usdc_destination(BAD_CHECKSUM));
        assert_eq!(
            classify_usdc_destination(BAD_CHECKSUM),
            DestinationClassification::Invalid {
                reason: rail_evm::InvalidReason::BadChecksum
            }
        );
        // Shape failures carry their codec reasons too.
        assert_eq!(
            validate_usdc_destination("0x123"),
            Err(DestinationError(rail_evm::InvalidReason::BadLength))
        );
        assert_eq!(
            validate_usdc_destination("not-an-address"),
            Err(DestinationError(rail_evm::InvalidReason::BadPrefix))
        );
    }

    #[test]
    fn same_chain_destination_agrees_with_rail_evm_on_every_input() {
        // Agreement with the shared codec is asserted, not assumed:
        // for every probe, this crate's verdict equals rail-evm's.
        let probes = [
            CHECKSUMMED,
            LOWER,
            BAD_CHECKSUM,
            "0xFB6916095CA1DF60BB79CE92CE3EA74C37C5D359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0x0000000000000000000000000000000000000000",
            "0xZZZZeb6053f3e94c9b9a09f33669435e7ef1beae",
            "0x5aaeb605",
            "",
            "hello",
        ];
        for p in probes {
            let codec_says_valid = matches!(
                rail_evm::classify(p),
                rail_evm::Classification::Valid { .. }
            );
            assert_eq!(is_valid_usdc_destination(p), codec_says_valid, "{p}");
        }
    }

    // -- mint recipient ---------------------------------------------------

    #[test]
    fn mint_recipient_hex_and_evm_forms() {
        let r = padded_recipient();
        // Left-padded: 12 zero bytes + the EIP-55 vector's 20 bytes.
        assert!(r.is_left_padded_evm_form());
        assert_eq!(
            r.to_hex(),
            "0x0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
        );
        // Hex round-trips, with and without the 0x prefix.
        assert_eq!(MintRecipient::from_hex_str(&r.to_hex()).unwrap(), r);
        assert_eq!(MintRecipient::from_hex_str(&r.to_hex()[2..]).unwrap(), r);
        // The embedded address renders back in canonical EIP-55 form.
        assert_eq!(r.evm_address().as_deref(), Some(CHECKSUMMED));
        // A bad-checksum address string cannot enter via from_evm_address.
        assert_eq!(
            MintRecipient::from_evm_address(BAD_CHECKSUM),
            Err(RecipientError::InvalidEvmAddress(
                rail_evm::InvalidReason::BadChecksum
            ))
        );
        // Hex shape errors are typed.
        assert_eq!(
            MintRecipient::from_hex_str("0x1234"),
            Err(RecipientError::BadLength { hex_chars: 4 })
        );
        let mut bad_hex = "0x".to_string();
        bad_hex.push_str(&"z".repeat(64));
        assert_eq!(
            MintRecipient::from_hex_str(&bad_hex),
            Err(RecipientError::BadHex)
        );
    }

    // -- CCTP transfers ---------------------------------------------------

    #[test]
    fn cctp_valid_ethereum_to_base_transfer() {
        let t = CctpTransfer::new(
            DOMAIN_ETHEREUM,
            DOMAIN_BASE,
            parse_transfer_amount("250.75").unwrap(),
            padded_recipient(),
            CHECKSUMMED,
        )
        .unwrap();
        assert_eq!(t.amount_minor, 250_750_000);
        assert_eq!(
            t.recipient_validation().unwrap(),
            RecipientValidation::EvmAddressVerified
        );
        assert_eq!(
            t.sender_validation().unwrap(),
            SenderValidation::EvmAddressVerified
        );
        assert!(t.validate().is_ok());
    }

    #[test]
    fn cctp_same_domain_refused_distinctly() {
        // Same-domain is refused with its OWN reason — not a generic
        // invalid, not the amount/domain/recipient reasons.
        let err = CctpTransfer::new(
            DOMAIN_BASE,
            DOMAIN_BASE,
            1_000_000,
            padded_recipient(),
            CHECKSUMMED,
        )
        .unwrap_err();
        assert_eq!(err, TransferError::SameDomain { domain: "Base" });
        // Distinctness: it equals no other variant constructed here.
        assert_ne!(
            err,
            TransferError::Amount(AmountError::NonPositive { minor: 0 })
        );
        assert_ne!(err, TransferError::EmptySender);
        // Ethereum→Ethereum and Noble→Noble are same-domain too.
        for d in [DOMAIN_ETHEREUM, DOMAIN_NOBLE] {
            let sender = if d.family == ChainFamily::Evm {
                CHECKSUMMED
            } else {
                "noble1sender"
            };
            assert_eq!(
                CctpTransfer::new(d, d, 1, MintRecipient::from_bytes([7u8; 32]), sender),
                Err(TransferError::SameDomain { domain: d.name })
            );
        }
        // The plain-transfer route for same-chain movement exists
        // separately and validates the same address fine.
        assert!(validate_usdc_destination(CHECKSUMMED).is_ok());
    }

    #[test]
    fn cctp_evm_recipient_high_bytes_rejected() {
        // A recipient whose high 12 bytes are nonzero is not a
        // left-padded EVM address: rejected for an EVM destination.
        let mut bytes = [0u8; 32];
        bytes[11] = 0x01; // last of the high 12 bytes
        bytes[12..].copy_from_slice(&rail_evm::parse_address(LOWER).unwrap());
        let r = MintRecipient::from_bytes(bytes);
        assert!(!r.is_left_padded_evm_form());
        assert_eq!(r.evm_address(), None);
        assert_eq!(
            r.validate_for_domain(DOMAIN_BASE),
            Err(TransferError::RecipientNotLeftPadded {
                destination: "Base"
            })
        );
        assert_eq!(
            CctpTransfer::new(DOMAIN_ETHEREUM, DOMAIN_BASE, 1_000_000, r, CHECKSUMMED),
            Err(TransferError::RecipientNotLeftPadded {
                destination: "Base"
            })
        );
        // Fully nonzero high bytes are rejected the same way.
        let r2 = MintRecipient::from_bytes([0xffu8; 32]);
        assert_eq!(
            r2.validate_for_domain(DOMAIN_ETHEREUM),
            Err(TransferError::RecipientNotLeftPadded {
                destination: "Ethereum"
            })
        );
    }

    #[test]
    fn cctp_evm_recipient_left_padded_passes() {
        let r = padded_recipient();
        assert_eq!(
            r.validate_for_domain(DOMAIN_BASE),
            Ok(RecipientValidation::EvmAddressVerified)
        );
        assert_eq!(
            r.validate_for_domain(DOMAIN_ARBITRUM),
            Ok(RecipientValidation::EvmAddressVerified)
        );
        // The zero address is a valid (if unusual) left-padded form.
        let zero = MintRecipient::from_bytes([0u8; 32]);
        assert_eq!(
            zero.validate_for_domain(DOMAIN_ETHEREUM),
            Ok(RecipientValidation::EvmAddressVerified)
        );
        assert_eq!(
            zero.evm_address().as_deref(),
            Some("0x0000000000000000000000000000000000000000")
        );
    }

    #[test]
    fn cctp_noble_destination_is_form_only_and_labelled() {
        // For Noble, ANY bytes32 passes — including one that would be
        // rejected as not-left-padded for an EVM destination — and
        // the result is LABELLED form-only, never "verified".
        let raw = MintRecipient::from_bytes([0xabu8; 32]);
        assert_eq!(
            raw.validate_for_domain(DOMAIN_NOBLE),
            Ok(RecipientValidation::FormOnlyBytes32)
        );
        assert_eq!(
            raw.validate_for_domain(DOMAIN_BASE),
            Err(TransferError::RecipientNotLeftPadded {
                destination: "Base"
            })
        );
        // A full Noble-destination transfer validates, and both its
        // recipient label and a Noble sender's label say form-only.
        let t = CctpTransfer::new(
            DOMAIN_NOBLE,
            DOMAIN_ETHEREUM,
            5_000_000,
            padded_recipient(),
            "noble1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8yf83s",
        )
        .unwrap();
        assert_eq!(t.sender_validation().unwrap(), SenderValidation::FormOnly);
        let t2 =
            CctpTransfer::new(DOMAIN_ETHEREUM, DOMAIN_NOBLE, 5_000_000, raw, CHECKSUMMED).unwrap();
        assert_eq!(
            t2.recipient_validation().unwrap(),
            RecipientValidation::FormOnlyBytes32
        );
        // The label's text itself refuses to claim codec validation.
        assert!(RecipientValidation::FormOnlyBytes32
            .to_string()
            .contains("form only"));
    }

    #[test]
    fn cctp_amount_and_sender_rules_enforced() {
        // Zero / negative amounts cannot construct a transfer.
        for amt in [0i128, -1, -1_000_000] {
            assert_eq!(
                CctpTransfer::new(
                    DOMAIN_ETHEREUM,
                    DOMAIN_BASE,
                    amt,
                    padded_recipient(),
                    CHECKSUMMED
                ),
                Err(TransferError::Amount(AmountError::NonPositive {
                    minor: amt
                }))
            );
        }
        // An EVM sender must pass the codec; a bad checksum is refused.
        assert_eq!(
            CctpTransfer::new(
                DOMAIN_ETHEREUM,
                DOMAIN_BASE,
                1,
                padded_recipient(),
                BAD_CHECKSUM
            ),
            Err(TransferError::SenderInvalidEvm {
                source: "Ethereum",
                reason: rail_evm::InvalidReason::BadChecksum,
            })
        );
        // Empty sender refused on any source family.
        assert_eq!(
            CctpTransfer::new(DOMAIN_ETHEREUM, DOMAIN_BASE, 1, padded_recipient(), "  "),
            Err(TransferError::EmptySender)
        );
        assert_eq!(
            CctpTransfer::new(DOMAIN_NOBLE, DOMAIN_BASE, 1, padded_recipient(), ""),
            Err(TransferError::EmptySender)
        );
        // A hand-built record with a forged domain value is refused
        // by validate(): the id resolves but the name does not match
        // the registry's own entry.
        let forged = CctpTransfer {
            source_domain: CctpDomain {
                id: 6,
                name: "Not Base",
                family: ChainFamily::Evm,
            },
            destination_domain: DOMAIN_ETHEREUM,
            amount_minor: 1,
            mint_recipient: padded_recipient(),
            sender: CHECKSUMMED.to_string(),
        };
        assert!(matches!(forged.validate(), Err(TransferError::Domain(_))));
        // A hand-built record carrying the excluded Solana id is
        // refused through the registry's excluded error.
        let sol = CctpTransfer {
            source_domain: CctpDomain {
                id: 5,
                name: "Solana",
                family: ChainFamily::Evm,
            },
            destination_domain: DOMAIN_ETHEREUM,
            amount_minor: 1,
            mint_recipient: padded_recipient(),
            sender: CHECKSUMMED.to_string(),
        };
        assert_eq!(
            sol.validate(),
            Err(TransferError::Domain(DomainError::ExcludedDomain {
                id: 5,
                name: "Solana"
            }))
        );
    }

    // -- record round-trip --------------------------------------------------

    #[test]
    fn transfer_record_round_trips() {
        // EVM -> EVM.
        let t = CctpTransfer::new(
            DOMAIN_ETHEREUM,
            DOMAIN_BASE,
            250_750_000,
            padded_recipient(),
            CHECKSUMMED,
        )
        .unwrap();
        let rec = t.to_record_string();
        assert_eq!(
            rec,
            "cctp-v1|src=0|dst=6|amount=250750000|\
             recipient=0x0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed|\
             sender=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
        let back = CctpTransfer::from_record_string(&rec).unwrap();
        assert_eq!(back, t);
        assert_eq!(back.to_record_string(), rec);
        // EVM -> Noble (form-only recipient), and Noble -> EVM
        // (form-only sender): both round-trip with bookkeeping intact.
        let raw = MintRecipient::from_bytes([0xabu8; 32]);
        for t in [
            CctpTransfer::new(DOMAIN_ETHEREUM, DOMAIN_NOBLE, 5_000_000, raw, CHECKSUMMED).unwrap(),
            CctpTransfer::new(
                DOMAIN_NOBLE,
                DOMAIN_ETHEREUM,
                5_000_000,
                padded_recipient(),
                "noble1sender",
            )
            .unwrap(),
        ] {
            let rec = t.to_record_string();
            let back = CctpTransfer::from_record_string(&rec).unwrap();
            assert_eq!(back, t);
            assert_eq!(back.source_domain, t.source_domain);
            assert_eq!(back.destination_domain, t.destination_domain);
            assert_eq!(back.amount_minor, t.amount_minor);
            assert_eq!(back.mint_recipient, t.mint_recipient);
            assert_eq!(back.sender, t.sender);
        }
        // Malformed records are typed errors, and a record encoding a
        // same-domain or excluded-domain transfer fails validation on
        // parse — the string is never trusted on its face.
        assert!(matches!(
            CctpTransfer::from_record_string("garbage"),
            Err(TransferError::BadRecord { .. })
        ));
        assert!(matches!(
            CctpTransfer::from_record_string(
                "cctp-v1|src=6|dst=6|amount=1|\
                 recipient=0x0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed|\
                 sender=0x5aAeb6053F3E94C9b9A09f33669435e7Ef1BeAed"
            ),
            Err(TransferError::SameDomain { .. })
        ));
        assert!(matches!(
            CctpTransfer::from_record_string(
                "cctp-v1|src=5|dst=6|amount=1|\
                 recipient=0x0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed|\
                 sender=0x5aAeb6053F3E94C9b9A09f33669435e7Ef1BeAed"
            ),
            Err(TransferError::Domain(DomainError::ExcludedDomain { .. }))
        ));
    }
}
