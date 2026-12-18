//! `rail-fednow` -- FedNow identifier-validation + partner-capability
//! core (pure, no I/O, no network).
//!
//! Charter (spec row W-12): "**FedNow rail -- access class:
//! FI-PARTNER** *(owner extension)*: instant USD settlement reachable
//! **only** through a participating bank/FI partner or a stablecoin
//! bridge; the adapter is designed to the FedNow ISO 20022 message
//! set; partner availability/limits feature-detected, never assumed
//! (Q-33)".
//!
//! Quirk Q-33: "**FedNow is 24/7/365 at the network level but
//! FI-dependent at the user level**: reachability, send/receive
//! enablement, and limits are set by the participating financial
//! institution; two users on the same wallet can have different
//! FedNow capability. The adapter must feature-detect per partner
//! and degrade honestly".
//!
//! This crate builds ONLY the part that needs no partner and no
//! external stack, following the landed rails' pattern (e.g.
//! `rail-hbar`: typed classify API, decisions documented, pinned
//! vectors independently computed before pinning):
//!
//! 1. ABA routing-number validation (real checksum + prefix class).
//! 2. Bank-account shape validation (shape ONLY -- see below).
//! 3. A `(routing, account)` destination classify in the landed
//!    rails' `Valid | Invalid { reason }` shape.
//! 4. A partner-capability model (Q-33 as code): capability is
//!    REPORTED data; absent data never yields `Available`.
//! 5. A typed FedNow ISO 20022 message-kind identifier surface.
//!    Message PAYLOADS / serialisation are NOT built here --
//!    `il-iso20022` owns message modelling.
//!
//! No partner integration, no activation, no network: with no
//! partner configured the rail's resting state is
//! [`CapabilityOutcome::PartnerRequired`], which is NOT an error.
//!
//! # ABA routing numbers -- basis
//!
//! Exactly 9 digits. Checksum (ABA / Wikipedia "Routing transit
//! number", citing the ABA Key to Routing Numbers):
//! `3*(d1+d4+d7) + 7*(d2+d5+d8) + (d3+d6+d9) == 0 (mod 10)`
//! (weights 3-7-1 repeating). First-two-digits classes, same
//! source: the first two digits "must be in the ranges 00 through
//! 12, 21 through 32, 61 through 72, or 80" -- 00 = United States
//! Government, 01-12 = Federal Reserve districts (normal), 21-32 =
//! thrift institutions (district + 20; assigned only through 1985
//! but still in use by successors), 61-72 = electronic transaction
//! identifiers (district + 60), 80 = traveller's cheques. A passing
//! checksum proves only arithmetic consistency (~1 in 10 random
//! 9-digit strings passes); it does NOT prove the number is
//! assigned to a live institution.
//!
//! # Bank account numbers -- honest shape rule
//!
//! US bank account numbers have NO national checksum. This crate
//! therefore models only documented SHAPE: ASCII digits, length
//! 4..=17 -- the same bounds `il-wallet-core`'s current FedNow
//! address rule uses (`<9-digit routing>:<4-17 digit account>`), so
//! the two crates agree on shape by construction. A shape pass
//! NEVER proves an account exists, is open, or belongs to anyone:
//! validity beyond shape is the partner FI's to confirm.

use std::fmt;

/// Access class stamped on this rail by spec W-12. Mirrors the
/// string `il-wallet-core`'s `Rail::access_class()` returns for
/// `Rail::FedNow`.
pub const ACCESS_CLASS: &str = "FI-PARTNER";
/// [`ACCESS_CLASS`] with its spec-row citation, in the exact form
/// `il-wallet-core` names it.
pub const ACCESS_CLASS_WITH_ROW: &str = "FI-PARTNER (W-12)";

// ----------------------------------------------------------------
// Routing numbers
// ----------------------------------------------------------------

/// Why a routing number is invalid. Typed, in the landed rails'
/// style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoutingInvalidReason {
    /// Not exactly 9 characters long.
    BadLength,
    /// A character that is not an ASCII digit.
    NonDigit,
    /// First-two-digits prefix outside every assigned class
    /// (00, 01-12, 21-32, 61-72, 80).
    BadPrefixClass,
    /// The ABA 3-7-1 checksum does not total a multiple of 10.
    BadChecksum,
}

/// The class denoted by a valid routing number's first two digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoutingPrefixClass {
    /// 00 -- United States Government.
    Government,
    /// 01-12 -- Federal Reserve district (normal) routing.
    FederalReserveDistrict,
    /// 21-32 -- thrift institutions (district + 20).
    Thrift,
    /// 61-72 -- electronic transaction identifiers (district + 60).
    Electronic,
    /// 80 -- traveller's cheques.
    TravellersCheque,
}

fn prefix_class(prefix: u32) -> Option<RoutingPrefixClass> {
    match prefix {
        0 => Some(RoutingPrefixClass::Government),
        1..=12 => Some(RoutingPrefixClass::FederalReserveDistrict),
        21..=32 => Some(RoutingPrefixClass::Thrift),
        61..=72 => Some(RoutingPrefixClass::Electronic),
        80 => Some(RoutingPrefixClass::TravellersCheque),
        _ => None,
    }
}

/// A routing number that passed length, digit, prefix-class and
/// checksum validation. Construct only via [`RoutingNumber::parse`]
/// / [`classify_routing_number`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutingNumber(String);

impl RoutingNumber {
    pub fn parse(s: &str) -> Result<Self, RoutingInvalidReason> {
        match classify_routing_number(s) {
            RoutingClassification::Valid { routing } => Ok(routing),
            RoutingClassification::Invalid { reason } => Err(reason),
        }
    }
    pub fn as_str(&self) -> &str { &self.0 }
    /// The class denoted by this number's first two digits.
    pub fn prefix_class(&self) -> RoutingPrefixClass {
        // Invariant: parse only constructs values whose prefix is
        // in a known class.
        let p: u32 = self.0[..2].parse().expect("two ASCII digits");
        prefix_class(p).expect("validated prefix class")
    }
}
impl fmt::Display for RoutingNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

/// Classification of a routing-number string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingClassification {
    Valid { routing: RoutingNumber },
    Invalid { reason: RoutingInvalidReason },
}

/// Fully-validating routing classification. Check order is fixed
/// and documented: length, digits, prefix class, checksum -- so a
/// number failing several rules reports the FIRST in this order.
pub fn classify_routing_number(s: &str) -> RoutingClassification {
    if s.chars().count() != 9 {
        return RoutingClassification::Invalid { reason: RoutingInvalidReason::BadLength };
    }
    if !s.chars().all(|c| c.is_ascii_digit()) {
        return RoutingClassification::Invalid { reason: RoutingInvalidReason::NonDigit };
    }
    let d: Vec<u32> = s.chars().map(|c| c.to_digit(10).expect("ascii digit")).collect();
    let prefix = d[0] * 10 + d[1];
    if prefix_class(prefix).is_none() {
        return RoutingClassification::Invalid { reason: RoutingInvalidReason::BadPrefixClass };
    }
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    if sum % 10 != 0 {
        return RoutingClassification::Invalid { reason: RoutingInvalidReason::BadChecksum };
    }
    RoutingClassification::Valid { routing: RoutingNumber(s.to_string()) }
}

pub fn is_valid_routing_number(s: &str) -> bool {
    matches!(classify_routing_number(s), RoutingClassification::Valid { .. })
}

// ----------------------------------------------------------------
// Account numbers (shape only -- no national checksum exists)
// ----------------------------------------------------------------

/// Why an account identifier fails its SHAPE rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountInvalidReason {
    /// Length outside 4..=17 digits.
    BadLength,
    /// A character that is not an ASCII digit.
    NonDigit,
}

/// Minimum / maximum account-identifier length (digits). These are
/// the bounds `il-wallet-core`'s FedNow rule already uses.
pub const ACCOUNT_MIN_LEN: usize = 4;
pub const ACCOUNT_MAX_LEN: usize = 17;

/// A bank account identifier that passed SHAPE validation only.
/// This type does NOT assert the account exists -- see crate docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountNumber(String);

impl AccountNumber {
    pub fn parse(s: &str) -> Result<Self, AccountInvalidReason> {
        match classify_account_number(s) {
            AccountClassification::Valid { account } => Ok(account),
            AccountClassification::Invalid { reason } => Err(reason),
        }
    }
    pub fn as_str(&self) -> &str { &self.0 }
}
impl fmt::Display for AccountNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountClassification {
    Valid { account: AccountNumber },
    Invalid { reason: AccountInvalidReason },
}

pub fn classify_account_number(s: &str) -> AccountClassification {
    if !(ACCOUNT_MIN_LEN..=ACCOUNT_MAX_LEN).contains(&s.chars().count()) {
        return AccountClassification::Invalid { reason: AccountInvalidReason::BadLength };
    }
    if !s.chars().all(|c| c.is_ascii_digit()) {
        return AccountClassification::Invalid { reason: AccountInvalidReason::NonDigit };
    }
    AccountClassification::Valid { account: AccountNumber(s.to_string()) }
}

// ----------------------------------------------------------------
// Destination = (routing, account)
// ----------------------------------------------------------------

/// A validated FedNow destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FedNowDestination {
    pub routing: RoutingNumber,
    pub account: AccountNumber,
}
impl FedNowDestination {
    /// The `<routing>:<account>` colon form `il-wallet-core` uses.
    pub fn to_colon_form(&self) -> String {
        format!("{}:{}", self.routing.as_str(), self.account.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestinationInvalidReason {
    /// No `:` separator in the colon form (pair form only is
    /// reported through the component reasons below).
    BadFormat,
    Routing(RoutingInvalidReason),
    Account(AccountInvalidReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationClassification {
    Valid { destination: FedNowDestination },
    Invalid { reason: DestinationInvalidReason },
}

/// Classify a destination given as separate routing / account
/// strings. Routing is checked first.
pub fn classify_destination(routing: &str, account: &str) -> DestinationClassification {
    let routing = match RoutingNumber::parse(routing) {
        Ok(r) => r,
        Err(e) => return DestinationClassification::Invalid { reason: DestinationInvalidReason::Routing(e) },
    };
    let account = match AccountNumber::parse(account) {
        Ok(a) => a,
        Err(e) => return DestinationClassification::Invalid { reason: DestinationInvalidReason::Account(e) },
    };
    DestinationClassification::Valid { destination: FedNowDestination { routing, account } }
}

/// Classify the `<routing>:<account>` colon form (the shape
/// `il-wallet-core` currently validates inline).
pub fn classify_destination_colon_form(s: &str) -> DestinationClassification {
    match s.split_once(':') {
        Some((r, a)) if !a.contains(':') => classify_destination(r, a),
        _ => DestinationClassification::Invalid { reason: DestinationInvalidReason::BadFormat },
    }
}

// ----------------------------------------------------------------
// Partner capability (Q-33 as code)
// ----------------------------------------------------------------

/// Direction of a proposed FedNow movement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction { Send, Receive }

/// Capability as REPORTED by / for a specific FI partner. Every
/// field is reported data supplied by the caller (from the
/// partner's own feature detection); this crate invents none of
/// it, and two partners -- or two users at one partner -- may
/// legitimately carry different records (Q-33).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartnerCapability {
    /// Partner identifier (caller's namespace, e.g. the FI's
    /// routing number or an internal partner id).
    pub partner_id: String,
    pub send_enabled: bool,
    pub receive_enabled: bool,
    /// Per-transaction limit, in minor units (USD cents), as
    /// reported by the partner.
    pub per_transaction_limit_minor: u64,
}

/// Typed outcome of evaluating a proposed movement against the
/// (possibly absent) partner capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityOutcome {
    /// Partner present, direction enabled, amount within the
    /// reported limit.
    Available,
    /// No partner configured. This is the rail's RESTING state
    /// (W-12: activatable only with an FI partner), NOT an error.
    PartnerRequired,
    /// Partner present, but this direction is not enabled for it.
    DirectionNotEnabled,
    /// Amount exceeds the partner's reported per-transaction
    /// limit; the exact reported limit is surfaced.
    LimitExceeded { limit_minor: u64 },
}

/// Pure capability evaluation. Absent capability data NEVER yields
/// [`CapabilityOutcome::Available`]: `None` is `PartnerRequired`.
pub fn evaluate_capability(
    capability: Option<&PartnerCapability>,
    direction: Direction,
    amount_minor: u64,
) -> CapabilityOutcome {
    let cap = match capability {
        None => return CapabilityOutcome::PartnerRequired,
        Some(c) => c,
    };
    let enabled = match direction {
        Direction::Send => cap.send_enabled,
        Direction::Receive => cap.receive_enabled,
    };
    if !enabled {
        return CapabilityOutcome::DirectionNotEnabled;
    }
    if amount_minor > cap.per_transaction_limit_minor {
        return CapabilityOutcome::LimitExceeded { limit_minor: cap.per_transaction_limit_minor };
    }
    CapabilityOutcome::Available
}

// ----------------------------------------------------------------
// FedNow ISO 20022 message-kind identifiers (identifiers only)
// ----------------------------------------------------------------

/// Core FedNow ISO 20022 message kinds this rail is designed to
/// (W-12). Basis: the FedNow message catalog as summarised from
/// Federal Reserve / industry sources read 2026-11-17 -- pacs.008
/// customer credit transfer, pacs.009 FI credit transfer (FedNow:
/// liquidity transfers), pacs.004 payment return, pacs.002 payment
/// status report, pacs.028 payment status request, camt.056 return
/// request, camt.029 resolution / return-request response,
/// pain.013 request-for-payment, pain.014 request-for-payment
/// response. Versions are PINNED only where verified against a
/// source that also matches `il-iso20022`'s own constants
/// (pacs.008.001.08, pacs.002.001.10) or the FedNow readiness
/// versions (pacs.004.001.10); other kinds carry no pinned version
/// and none is invented. `camt.057` is deliberately NOT included:
/// it could not be verified as a FedNow message in the sources
/// consulted, so it parses as unsupported rather than assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    Pacs008,
    Pacs002,
    Pacs004,
    Pacs009,
    Pacs028,
    Camt056,
    Camt029,
    Pain013,
    Pain014,
}

impl MessageKind {
    /// Bare identifier, e.g. `"pacs.008"`.
    pub fn identifier(self) -> &'static str {
        match self {
            Self::Pacs008 => "pacs.008",
            Self::Pacs002 => "pacs.002",
            Self::Pacs004 => "pacs.004",
            Self::Pacs009 => "pacs.009",
            Self::Pacs028 => "pacs.028",
            Self::Camt056 => "camt.056",
            Self::Camt029 => "camt.029",
            Self::Pain013 => "pain.013",
            Self::Pain014 => "pain.014",
        }
    }
    /// Full versioned identifier ONLY where a version is verified
    /// (see enum docs); `None` otherwise -- never invented.
    pub fn pinned_full_identifier(self) -> Option<&'static str> {
        match self {
            Self::Pacs008 => Some("pacs.008.001.08"),
            Self::Pacs002 => Some("pacs.002.001.10"),
            Self::Pacs004 => Some("pacs.004.001.10"),
            _ => None,
        }
    }
    pub fn parse(s: &str) -> Result<Self, MessageKindError> {
        parse_message_kind(s)
    }
}
impl fmt::Display for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.identifier()) }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MessageKindError {
    /// Not shaped like `<family>.<3 digits>` or
    /// `<family>.<3 digits>.001.<2 digits>`.
    BadFormat,
    /// Well-formed ISO 20022 identifier, but not a FedNow core
    /// kind this crate can defend (e.g. `camt.057`, `pacs.003`).
    Unsupported,
    /// Versioned identifier whose version differs from the
    /// verified pinned version for that kind.
    BadVersion { expected: &'static str },
}

pub fn parse_message_kind(s: &str) -> Result<MessageKind, MessageKindError> {
    let parts: Vec<&str> = s.split('.').collect();
    let (family, number, versioned): (&str, &str, Option<String>) = match parts.as_slice() {
        [f, n] => (*f, *n, None),
        [f, n, variant, version] => {
            if *variant != "001" || version.len() != 2 || !version.chars().all(|c| c.is_ascii_digit()) {
                return Err(MessageKindError::BadFormat);
            }
            (*f, *n, Some(format!("{f}.{n}.001.{version}")))
        }
        _ => return Err(MessageKindError::BadFormat),
    };
    if number.len() != 3 || !number.chars().all(|c| c.is_ascii_digit()) {
        return Err(MessageKindError::BadFormat);
    }
    let kind = match (family, number) {
        ("pacs", "008") => MessageKind::Pacs008,
        ("pacs", "002") => MessageKind::Pacs002,
        ("pacs", "004") => MessageKind::Pacs004,
        ("pacs", "009") => MessageKind::Pacs009,
        ("pacs", "028") => MessageKind::Pacs028,
        ("camt", "056") => MessageKind::Camt056,
        ("camt", "029") => MessageKind::Camt029,
        ("pain", "013") => MessageKind::Pain013,
        ("pain", "014") => MessageKind::Pain014,
        ("pacs" | "camt" | "pain" | "admi" | "head", _) => return Err(MessageKindError::Unsupported),
        _ => return Err(MessageKindError::BadFormat),
    };
    if let (Some(given), Some(pinned)) = (versioned, kind.pinned_full_identifier()) {
        if given != pinned {
            return Err(MessageKindError::BadVersion { expected: pinned });
        }
    }
    Ok(kind)
}

// ----------------------------------------------------------------
// Tests. Every routing vector below was computed in Python first
// (verify-vectors.py in this lane's evidence): check digits were
// SOLVED by the script, and the published numbers 021000021 /
// 011000015 / 091000019 were accepted only after the script
// verified their checksums arithmetically.
// ----------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_valid_published_numbers() {
        for n in ["021000021", "011000015", "091000019"] {
            assert!(is_valid_routing_number(n), "{n}");
            assert_eq!(RoutingNumber::parse(n).unwrap().prefix_class(),
                       RoutingPrefixClass::FederalReserveDistrict);
        }
    }
    #[test]
    fn routing_valid_each_prefix_class() {
        // Python-computed: 261000014 thrift, 611000017 electronic,
        // 801000018 traveller's, 001000012 government.
        assert_eq!(RoutingNumber::parse("261000014").unwrap().prefix_class(), RoutingPrefixClass::Thrift);
        assert_eq!(RoutingNumber::parse("611000017").unwrap().prefix_class(), RoutingPrefixClass::Electronic);
        assert_eq!(RoutingNumber::parse("801000018").unwrap().prefix_class(), RoutingPrefixClass::TravellersCheque);
        assert_eq!(RoutingNumber::parse("001000012").unwrap().prefix_class(), RoutingPrefixClass::Government);
    }
    #[test]
    fn routing_checksum_corrupt_is_rejected() {
        // Single-digit corruptions of 021000021 (Python-verified).
        assert_eq!(classify_routing_number("121000021"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::BadChecksum });
        assert_eq!(classify_routing_number("021000022"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::BadChecksum });
    }
    #[test]
    fn routing_bad_length_and_non_digit() {
        assert_eq!(classify_routing_number("02100002"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::BadLength });
        assert_eq!(classify_routing_number("0210000210"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::BadLength });
        assert_eq!(classify_routing_number("02100002a"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::NonDigit });
    }
    #[test]
    fn routing_bad_prefix_class_despite_valid_checksum() {
        // 131000018: Python-computed VALID checksum, prefix 13 in
        // no assigned class -- prefix is checked, not just sums.
        assert_eq!(classify_routing_number("131000018"),
                   RoutingClassification::Invalid { reason: RoutingInvalidReason::BadPrefixClass });
    }
    #[test]
    fn account_shape_rules() {
        assert!(AccountNumber::parse("1234").is_ok());
        assert!(AccountNumber::parse("12345678901234567").is_ok()); // 17
        assert_eq!(AccountNumber::parse("123"), Err(AccountInvalidReason::BadLength));
        assert_eq!(AccountNumber::parse("123456789012345678"), Err(AccountInvalidReason::BadLength)); // 18
        assert_eq!(AccountNumber::parse("1234a"), Err(AccountInvalidReason::NonDigit));
        assert_eq!(AccountNumber::parse(""), Err(AccountInvalidReason::BadLength));
    }
    #[test]
    fn destination_classify_agrees_and_disagrees() {
        // The il-wallet-core fixture address must classify Valid.
        match classify_destination_colon_form("021000021:123456789") {
            DestinationClassification::Valid { destination } => {
                assert_eq!(destination.to_colon_form(), "021000021:123456789");
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        // Wallet-core also rejects these two, and so do we (its
        // reasons are generic; ours are typed and stricter below).
        assert!(matches!(classify_destination_colon_form("12345:123456789"),
                         DestinationClassification::Invalid { .. }));
        assert_eq!(classify_destination_colon_form("021000021"),
                   DestinationClassification::Invalid { reason: DestinationInvalidReason::BadFormat });
        // Pair form: bad routing surfaces the routing reason.
        assert_eq!(classify_destination("021000022", "123456789"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Routing(RoutingInvalidReason::BadChecksum) });
        assert_eq!(classify_destination("021000021", "12"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Account(AccountInvalidReason::BadLength) });
    }
    #[test]
    fn destination_rejects_checksum_valid_shape_but_bad_checksum_routing_that_wallet_core_accepts() {
        // CONSISTENCY DELTA, pinned deliberately: il-wallet-core's
        // shape-only rule ACCEPTS 021000022 (9 digits) as a routing
        // number; this core REJECTS it (BadChecksum).
        assert_eq!(classify_destination("021000022", "123456789"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Routing(RoutingInvalidReason::BadChecksum) });
    }
    fn cap(send: bool, recv: bool, limit: u64) -> PartnerCapability {
        PartnerCapability { partner_id: "partner-fi-1".into(), send_enabled: send,
                            receive_enabled: recv, per_transaction_limit_minor: limit }
    }
    #[test]
    fn capability_no_partner_is_partner_required_not_available() {
        assert_eq!(evaluate_capability(None, Direction::Send, 100), CapabilityOutcome::PartnerRequired);
        assert_eq!(evaluate_capability(None, Direction::Receive, 100), CapabilityOutcome::PartnerRequired);
    }
    #[test]
    fn capability_direction_not_enabled() {
        let c = cap(true, false, 1_000_00);
        assert_eq!(evaluate_capability(Some(&c), Direction::Receive, 100), CapabilityOutcome::DirectionNotEnabled);
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 100), CapabilityOutcome::Available);
    }
    #[test]
    fn capability_limit_exceeded_surfaces_exact_limit() {
        let c = cap(true, true, 25_000_00);
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 25_000_01),
                   CapabilityOutcome::LimitExceeded { limit_minor: 25_000_00 });
        // Exactly at the limit is within it.
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 25_000_00), CapabilityOutcome::Available);
    }
    #[test]
    fn capability_two_users_same_wallet_can_differ_q33() {
        let a = cap(true, true, 1_000_00);
        let b = PartnerCapability { partner_id: "partner-fi-2".into(), send_enabled: false,
                                    receive_enabled: true, per_transaction_limit_minor: 500_00 };
        assert_eq!(evaluate_capability(Some(&a), Direction::Send, 900_00), CapabilityOutcome::Available);
        assert_eq!(evaluate_capability(Some(&b), Direction::Send, 900_00), CapabilityOutcome::DirectionNotEnabled);
    }
    #[test]
    fn access_class_stamp_matches_wallet_core() {
        assert_eq!(ACCESS_CLASS, "FI-PARTNER");
        assert_eq!(ACCESS_CLASS_WITH_ROW, "FI-PARTNER (W-12)");
    }
    #[test]
    fn message_kind_parse_valid() {
        assert_eq!(parse_message_kind("pacs.008"), Ok(MessageKind::Pacs008));
        assert_eq!(parse_message_kind("pacs.008.001.08"), Ok(MessageKind::Pacs008));
        assert_eq!(parse_message_kind("pacs.002.001.10"), Ok(MessageKind::Pacs002));
        assert_eq!(parse_message_kind("pacs.004.001.10"), Ok(MessageKind::Pacs004));
        assert_eq!(parse_message_kind("camt.056"), Ok(MessageKind::Camt056));
        assert_eq!(parse_message_kind("camt.029"), Ok(MessageKind::Camt029));
        assert_eq!(parse_message_kind("pain.013"), Ok(MessageKind::Pain013));
        assert_eq!(parse_message_kind("pacs.028"), Ok(MessageKind::Pacs028));
        assert_eq!(MessageKind::Pacs008.pinned_full_identifier(), Some("pacs.008.001.08"));
    }
    #[test]
    fn message_kind_parse_invalid_and_unsupported() {
        assert_eq!(parse_message_kind("pacs.008.001.09"),
                   Err(MessageKindError::BadVersion { expected: "pacs.008.001.08" }));
        assert_eq!(parse_message_kind("camt.057"), Err(MessageKindError::Unsupported));
        assert_eq!(parse_message_kind("pacs.003"), Err(MessageKindError::Unsupported));
        assert_eq!(parse_message_kind("pacs008"), Err(MessageKindError::BadFormat));
        assert_eq!(parse_message_kind("xxxx.008"), Err(MessageKindError::BadFormat));
        assert_eq!(parse_message_kind("pacs.08"), Err(MessageKindError::BadFormat));
        assert_eq!(parse_message_kind(""), Err(MessageKindError::BadFormat));
    }
}
