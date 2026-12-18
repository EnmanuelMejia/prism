//! `rail-swift` -- SWIFT identifier-validation + partner-capability
//! core (pure, no I/O, no network).
//!
//! Charter (spec row W-13): "**SWIFT rail -- access class:
//! BANK-PARTNER** *(owner extension)*: gpi / ISO 20022 cross-border
//! messaging via partner institutions; SWIFT's
//! blockchain-interconnect and tokenized-asset trials tracked as a
//! **research item**".
//!
//! This crate builds ONLY the part that needs no bank partner and
//! no external stack, following the landed rails' pattern (e.g.
//! `rail-fednow`: typed classify API, decisions documented, pinned
//! vectors independently computed before pinning):
//!
//! 1. BIC validation (ISO 9362) -- structure + typed location
//!    semantics.
//! 2. IBAN validation (ISO 13616) -- structure, a per-country
//!    length table for a defensible subset, and the mod-97
//!    checksum (ISO 7064 MOD 97-10).
//! 3. Destination classification with THREE entry points (see
//!    "Destinations" below): BIC alone, IBAN alone, and the
//!    (BIC, IBAN) pair. An IBAN-only destination is legitimate in
//!    SEPA, so the pair is NOT the only `Valid` shape.
//! 4. A minimal partner-capability model in `rail-fednow`'s
//!    pattern: capability is REPORTED data from a bank partner;
//!    absent data never yields `Available`.
//!
//! No partner integration, no gpi messaging, no activation, no
//! network: with no partner configured the rail's resting state is
//! [`CapabilityOutcome::PartnerRequired`], which is NOT an error.
//! Message modelling is NOT built here -- `il-iso20022` owns it.
//!
//! # BIC -- basis (ISO 9362)
//!
//! 8 or 11 characters: 4-letter institution code, 2-letter country
//! code (ISO 3166-1 alpha-2 SHAPE -- see below), 2-character
//! alphanumeric location code, optional 3-character alphanumeric
//! branch code. Branch `XXX` denotes the head office; an 8-char
//! BIC has no branch code and identifies the institution's primary
//! office. Location-code semantics, from the second (final)
//! character of the location code, per the ISO 9362 structure as
//! summarised in SWIFT / reference documentation read 2026-11-17:
//! `0` = test BIC (not a live-network BIC), `1` = passive SWIFT
//! participant, `2` = reverse billing (recipient pays for the
//! message, rather than the usual sender-pays). These are TYPED
//! ([`LocationKind`]) but are NOT validity failures: a test BIC is
//! a structurally valid BIC that must not be used for live
//! payments, which is a routing decision above this crate.
//!
//! Country-code membership is NOT checked for BICs: this crate
//! validates that positions 5-6 are two uppercase ASCII letters
//! and does NOT carry an ISO 3166 membership table, so a
//! structurally sound BIC with an unassigned country code passes
//! structure. A structure pass also never proves the BIC is
//! registered with SWIFT or that the institution exists -- the
//! authoritative BIC directory is SWIFT's (SwiftRef), which is
//! partner / licensed data, not this crate's.
//!
//! # IBAN -- basis (ISO 13616, SWIFT IBAN Registry)
//!
//! Structure: 2-letter country code, 2 check digits, BBAN of up to
//! 30 alphanumeric characters; total length at most 34. Per-country
//! total lengths are FIXED in the SWIFT IBAN Registry. This crate
//! carries a length table for a DEFENSIBLE SUBSET only -- 31
//! country codes whose lengths were cross-checked against the
//! Registry as republished in multiple sources read 2026-11-17
//! (see [`iban_country_length`]). For a country IN the table, a
//! wrong total length is `WrongCountryLength` even if mod-97
//! passes. For a country NOT in the table, validation is
//! structure + mod-97 ONLY, and that fact is typed on the result:
//! [`Iban::country_length_checked`] is `false`. Country-code
//! membership (ISO 3166 / Registry participation) is NOT checked
//! for IBANs either, for the same reason as BICs.
//!
//! Mod-97: move the first 4 characters to the end, convert letters
//! A=10..Z=35, and the resulting number mod 97 must equal 1. The
//! implementation is chunk-wise remainder arithmetic over at most
//! two decimal digits per character -- no bignum, no dependency.
//!
//! Electronic vs print format -- DECIDED: IBANs are accepted in
//! electronic format (no spaces) AND in print format (groups
//! separated by single ASCII spaces, e.g. `GB29 NWBK 6016 1331
//! 9268 19`); ASCII spaces are stripped before validation and the
//! stored form is always the electronic form. No other separator
//! or whitespace is stripped -- tabs, hyphens etc. fail character
//! checks. [`Iban::to_print_format`] renders groups of 4. BICs are
//! accepted in electronic form only (no spaces), mirroring
//! `il-wallet-core`'s uppercase-only shape rule: lowercase is
//! rejected, never folded.

use std::fmt;

/// Access class stamped on this rail by spec W-13. Mirrors the
/// string `il-wallet-core`'s `Rail::access_class()` returns for
/// `Rail::Swift`.
pub const ACCESS_CLASS: &str = "BANK-PARTNER";
/// [`ACCESS_CLASS`] with its spec-row citation, in the exact form
/// `il-wallet-core` names it.
pub const ACCESS_CLASS_WITH_ROW: &str = "BANK-PARTNER (W-13)";

// ----------------------------------------------------------------
// BIC (ISO 9362)
// ----------------------------------------------------------------

/// Why a BIC is invalid. Typed, in the landed rails' style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BicInvalidReason {
    /// Not exactly 8 or 11 characters long.
    BadLength,
    /// Positions 1-4 (institution code) are not all uppercase
    /// ASCII letters.
    BadInstitutionCode,
    /// Positions 5-6 (country code) are not two uppercase ASCII
    /// letters. (Shape only -- ISO 3166 membership is not checked;
    /// see crate docs.)
    BadCountryCode,
    /// Positions 7-8 (location code) are not alphanumeric
    /// (uppercase letters / digits).
    BadLocationCode,
    /// Positions 9-11 (branch code, when present) are not
    /// alphanumeric (uppercase letters / digits).
    BadBranchCode,
}

/// The semantics denoted by the SECOND character of a BIC's
/// location code (ISO 9362; see crate docs). Typed information,
/// never a validity failure by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocationKind {
    /// Second location character is `0`: a test BIC, as opposed
    /// to a BIC used on the live network.
    Test,
    /// Second location character is `1`: a passive participant in
    /// the SWIFT network.
    PassiveParticipant,
    /// Second location character is `2`: reverse billing -- the
    /// recipient pays for the message.
    ReverseBilling,
    /// Any other second location character: an ordinary location
    /// code with no special typed semantics.
    Standard,
}

fn location_kind(location: &str) -> LocationKind {
    match location.as_bytes()[1] {
        b'0' => LocationKind::Test,
        b'1' => LocationKind::PassiveParticipant,
        b'2' => LocationKind::ReverseBilling,
        _ => LocationKind::Standard,
    }
}

/// A BIC that passed structural validation. Construct only via
/// [`Bic::parse`] / [`classify_bic`]. A pass proves STRUCTURE
/// only -- not SWIFT registration or institution existence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Bic(String);

impl Bic {
    pub fn parse(s: &str) -> Result<Self, BicInvalidReason> {
        match classify_bic(s) {
            BicClassification::Valid { bic } => Ok(bic),
            BicClassification::Invalid { reason } => Err(reason),
        }
    }
    pub fn as_str(&self) -> &str { &self.0 }
    /// Positions 1-4.
    pub fn institution_code(&self) -> &str { &self.0[..4] }
    /// Positions 5-6 (shape-validated only; membership unchecked).
    pub fn country_code(&self) -> &str { &self.0[4..6] }
    /// Positions 7-8.
    pub fn location_code(&self) -> &str { &self.0[6..8] }
    /// The typed semantics of the location code's second char.
    pub fn location_kind(&self) -> LocationKind { location_kind(self.location_code()) }
    /// Positions 9-11, when an 11-char BIC; `None` for 8-char.
    pub fn branch_code(&self) -> Option<&str> {
        if self.0.len() == 11 { Some(&self.0[8..11]) } else { None }
    }
    /// True when the branch code is `XXX`, which denotes the head
    /// office. (An 8-char BIC has no branch code at all.)
    pub fn branch_is_head_office(&self) -> bool { self.branch_code() == Some("XXX") }
    /// True when this is a test BIC (location kind [`LocationKind::Test`]).
    pub fn is_test_bic(&self) -> bool { self.location_kind() == LocationKind::Test }
}
impl fmt::Display for Bic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

/// Classification of a BIC string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BicClassification {
    Valid { bic: Bic },
    Invalid { reason: BicInvalidReason },
}

/// Fully-validating BIC classification. Check order is fixed and
/// documented: length, institution, country, location, branch --
/// so a BIC failing several rules reports the FIRST in this order.
pub fn classify_bic(s: &str) -> BicClassification {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() != 8 && chars.len() != 11 {
        return BicClassification::Invalid { reason: BicInvalidReason::BadLength };
    }
    let upper_letter = |c: char| c.is_ascii_uppercase();
    let alnum = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    if !chars[..4].iter().all(|&c| upper_letter(c)) {
        return BicClassification::Invalid { reason: BicInvalidReason::BadInstitutionCode };
    }
    if !chars[4..6].iter().all(|&c| upper_letter(c)) {
        return BicClassification::Invalid { reason: BicInvalidReason::BadCountryCode };
    }
    if !chars[6..8].iter().all(|&c| alnum(c)) {
        return BicClassification::Invalid { reason: BicInvalidReason::BadLocationCode };
    }
    if chars.len() == 11 && !chars[8..11].iter().all(|&c| alnum(c)) {
        return BicClassification::Invalid { reason: BicInvalidReason::BadBranchCode };
    }
    BicClassification::Valid { bic: Bic(s.to_string()) }
}

pub fn is_valid_bic(s: &str) -> bool {
    matches!(classify_bic(s), BicClassification::Valid { .. })
}

// ----------------------------------------------------------------
// IBAN (ISO 13616)
// ----------------------------------------------------------------

/// Why an IBAN is invalid. Typed, in the landed rails' style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IbanInvalidReason {
    /// Total length (after stripping print-format spaces) outside
    /// 15..=34 -- the range spanned by the SWIFT IBAN Registry
    /// (shortest registered format: NO at 15; ISO maximum: 34).
    BadLength,
    /// Positions 1-2 are not two uppercase ASCII letters. (Shape
    /// only -- Registry membership is not checked; see docs.)
    BadCountryCode,
    /// Positions 3-4 are not two ASCII digits.
    BadCheckDigitFormat,
    /// A BBAN character that is not an uppercase ASCII letter or
    /// digit (also catches unstripped separators / lowercase).
    BadCharacter,
    /// The country IS in this crate's length table and the total
    /// length differs from the Registry length for it. Reported
    /// before mod-97, so a mod-97-valid IBAN of the wrong length
    /// for its country is rejected here.
    WrongCountryLength { expected: usize },
    /// The ISO 7064 MOD 97-10 checksum does not equal 1.
    BadMod97,
}

/// Per-country total IBAN length for the subset this crate can
/// defend, from the SWIFT IBAN Registry (Registration Authority
/// for ISO 13616), cross-checked 2026-11-17. `None` means the
/// country is NOT in the table: validation for it is structure +
/// mod-97 only (typed via [`Iban::country_length_checked`]).
/// The full Registry covers many more countries; absence here is
/// a scope statement, not a claim that the country has no IBAN.
pub fn iban_country_length(country_code: &str) -> Option<usize> {
    Some(match country_code {
        "AE" => 23, "AT" => 20, "BE" => 16, "BG" => 22, "CH" => 21,
        "CZ" => 24, "DE" => 22, "DK" => 18, "EE" => 20, "ES" => 24,
        "FI" => 18, "FR" => 27, "GB" => 22, "GR" => 27, "HR" => 21,
        "HU" => 28, "IE" => 22, "IT" => 27, "LT" => 20, "LU" => 20,
        "LV" => 21, "MT" => 31, "NL" => 18, "NO" => 15, "PL" => 28,
        "PT" => 25, "RO" => 24, "SE" => 24, "SI" => 19, "SK" => 24,
        "TR" => 26,
        _ => return None,
    })
}

/// ISO 7064 MOD 97-10 over an already-rearranged IBAN, computed
/// chunk-wise: each character contributes one decimal digit, or
/// two for a letter (A=10..Z=35), folded into a running remainder
/// -- no big number is ever materialised.
fn mod97_is_one(rearranged: &[char]) -> bool {
    let mut rem: u32 = 0;
    for &c in rearranged {
        if c.is_ascii_digit() {
            rem = (rem * 10 + c.to_digit(10).expect("ascii digit")) % 97;
        } else {
            let v = (c as u32) - ('A' as u32) + 10; // 10..=35
            rem = (rem * 10 + v / 10) % 97;
            rem = (rem * 10 + v % 10) % 97;
        }
    }
    rem == 1
}

/// An IBAN that passed validation. Construct only via
/// [`Iban::parse`] / [`classify_iban`]. The stored form is always
/// the electronic (space-free) form. A pass proves structure,
/// (table-scoped) country length, and checksum consistency -- it
/// does NOT prove the account exists or is open.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Iban(String);

impl Iban {
    pub fn parse(s: &str) -> Result<Self, IbanInvalidReason> {
        match classify_iban(s) {
            IbanClassification::Valid { iban } => Ok(iban),
            IbanClassification::Invalid { reason } => Err(reason),
        }
    }
    /// The electronic (space-free) form.
    pub fn as_str(&self) -> &str { &self.0 }
    /// Positions 1-2.
    pub fn country_code(&self) -> &str { &self.0[..2] }
    /// Positions 3-4.
    pub fn check_digits(&self) -> &str { &self.0[2..4] }
    /// Everything after the first 4 characters.
    pub fn bban(&self) -> &str { &self.0[4..] }
    /// True iff this IBAN's country is in [`iban_country_length`]'s
    /// table, i.e. its total length was checked against the
    /// Registry length. `false` means structure + mod-97 only.
    pub fn country_length_checked(&self) -> bool {
        iban_country_length(self.country_code()).is_some()
    }
    /// Print format: groups of 4 separated by single spaces (the
    /// final group may be shorter).
    pub fn to_print_format(&self) -> String {
        let mut out = String::with_capacity(self.0.len() + self.0.len() / 4);
        for (i, c) in self.0.chars().enumerate() {
            if i > 0 && i % 4 == 0 { out.push(' '); }
            out.push(c);
        }
        out
    }
}
impl fmt::Display for Iban {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}

/// Classification of an IBAN string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IbanClassification {
    Valid { iban: Iban },
    Invalid { reason: IbanInvalidReason },
}

/// Fully-validating IBAN classification. Print-format ASCII
/// spaces are stripped first (see crate docs). Check order is
/// fixed and documented: overall length, country shape, check-
/// digit shape, BBAN characters, per-country length (table
/// countries only), mod-97 -- so an IBAN failing several rules
/// reports the FIRST in this order.
pub fn classify_iban(s: &str) -> IbanClassification {
    let stripped: String = s.chars().filter(|&c| c != ' ').collect();
    let chars: Vec<char> = stripped.chars().collect();
    if !(15..=34).contains(&chars.len()) {
        return IbanClassification::Invalid { reason: IbanInvalidReason::BadLength };
    }
    if !chars[..2].iter().all(|c| c.is_ascii_uppercase()) {
        return IbanClassification::Invalid { reason: IbanInvalidReason::BadCountryCode };
    }
    if !chars[2..4].iter().all(|c| c.is_ascii_digit()) {
        return IbanClassification::Invalid { reason: IbanInvalidReason::BadCheckDigitFormat };
    }
    if !chars[4..].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return IbanClassification::Invalid { reason: IbanInvalidReason::BadCharacter };
    }
    let country: String = chars[..2].iter().collect();
    if let Some(expected) = iban_country_length(&country) {
        if chars.len() != expected {
            return IbanClassification::Invalid {
                reason: IbanInvalidReason::WrongCountryLength { expected },
            };
        }
    }
    // Rearranged: BBAN + country + check digits.
    let rearranged: Vec<char> = chars[4..].iter().chain(chars[..4].iter()).copied().collect();
    if !mod97_is_one(&rearranged) {
        return IbanClassification::Invalid { reason: IbanInvalidReason::BadMod97 };
    }
    IbanClassification::Valid { iban: Iban(stripped) }
}

pub fn is_valid_iban(s: &str) -> bool {
    matches!(classify_iban(s), IbanClassification::Valid { .. })
}

// ----------------------------------------------------------------
// Destinations -- three entry points
// ----------------------------------------------------------------
//
// 1. `classify_bic` alone: validates a BIC as an IDENTIFIER. A
//    BIC alone identifies an institution, not an account, so on
//    its own it is not a payment destination.
// 2. `classify_iban` alone, and `classify_destination_iban_only`:
//    an IBAN-only destination. Legitimate in SEPA, where the IBAN
//    suffices to route to the account and a BIC is not required
//    of the sender -- this is a first-class `Valid` shape here,
//    NOT a degenerate pair.
// 3. `classify_destination` / `classify_destination_colon_form`:
//    the (BIC, IBAN) pair, the usual cross-border SWIFT shape --
//    the BIC routes to the institution, the IBAN identifies the
//    account at it. Both components must validate; the BIC is
//    checked first.

/// A validated SWIFT destination: an IBAN, with the routing BIC
/// present for the pair shape and absent for IBAN-only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SwiftDestination {
    pub bic: Option<Bic>,
    pub iban: Iban,
}
impl SwiftDestination {
    /// The `<BIC>:<IBAN>` colon form for a PAIR destination;
    /// `None` for an IBAN-only destination (there is no BIC to
    /// put before the colon). This crate's pair serialisation,
    /// in the style of `il-wallet-core`'s FedNow colon form --
    /// note `il-wallet-core`'s current SWIFT rule itself takes a
    /// single IBAN *or* a single BIC, not a colon pair (see the
    /// consistency test below).
    pub fn to_colon_form(&self) -> Option<String> {
        self.bic.as_ref().map(|b| format!("{}:{}", b.as_str(), self.iban.as_str()))
    }
    /// True when this destination carries no BIC (SEPA IBAN-only).
    pub fn is_iban_only(&self) -> bool { self.bic.is_none() }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestinationInvalidReason {
    /// No `:` separator, or more than one, in the colon form.
    BadFormat,
    Bic(BicInvalidReason),
    Iban(IbanInvalidReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationClassification {
    Valid { destination: SwiftDestination },
    Invalid { reason: DestinationInvalidReason },
}

/// Classify a (BIC, IBAN) pair destination. BIC checked first.
pub fn classify_destination(bic: &str, iban: &str) -> DestinationClassification {
    let bic = match Bic::parse(bic) {
        Ok(b) => b,
        Err(e) => return DestinationClassification::Invalid { reason: DestinationInvalidReason::Bic(e) },
    };
    let iban = match Iban::parse(iban) {
        Ok(i) => i,
        Err(e) => return DestinationClassification::Invalid { reason: DestinationInvalidReason::Iban(e) },
    };
    DestinationClassification::Valid { destination: SwiftDestination { bic: Some(bic), iban } }
}

/// Classify an IBAN-only destination (legitimate in SEPA; no BIC
/// required or assumed).
pub fn classify_destination_iban_only(iban: &str) -> DestinationClassification {
    match Iban::parse(iban) {
        Ok(i) => DestinationClassification::Valid {
            destination: SwiftDestination { bic: None, iban: i },
        },
        Err(e) => DestinationClassification::Invalid { reason: DestinationInvalidReason::Iban(e) },
    }
}

/// Classify the `<BIC>:<IBAN>` colon pair form.
pub fn classify_destination_colon_form(s: &str) -> DestinationClassification {
    match s.split_once(':') {
        Some((b, i)) if !i.contains(':') => classify_destination(b, i),
        _ => DestinationClassification::Invalid { reason: DestinationInvalidReason::BadFormat },
    }
}

// ----------------------------------------------------------------
// Partner capability (bank-partner honesty, fednow pattern)
// ----------------------------------------------------------------

/// Direction of a proposed SWIFT movement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction { Send, Receive }

/// Capability as REPORTED by / for a specific bank partner. Every
/// field is reported data supplied by the caller (from the
/// partner's own feature detection); this crate invents none of
/// it, and two partners may legitimately carry different records.
/// The fednow pattern transfers cleanly here because W-13 is the
/// same access shape as W-12, one class up: reachable only
/// through a partner institution, with partner-set enablement and
/// limits. One honest difference: SWIFT is cross-border and
/// multi-currency, and this crate has no currency model, so
/// `per_transaction_limit_minor` is denominated in the minor
/// units OF THE TRANSACTION'S CURRENCY, exactly as the partner
/// reported it for that currency -- comparing an amount against
/// it in any other currency is the caller's error, not a
/// conversion this crate performs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartnerCapability {
    /// Partner identifier (caller's namespace, e.g. the partner
    /// bank's BIC or an internal partner id).
    pub partner_id: String,
    pub send_enabled: bool,
    pub receive_enabled: bool,
    /// Per-transaction limit, in minor units of the transaction
    /// currency, as reported by the partner (see struct docs).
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
    /// (W-13: activatable only with a bank partner), NOT an error.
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
// Tests. Every IBAN vector below was computed in Python first
// (verify_vectors.py in this lane's evidence): the published
// registry examples were accepted only after the script verified
// their mod-97 arithmetically, and the generated vectors' check
// digits were SOLVED by the script (98 - mod97) before pinning.
// BIC vectors are the published SWIFT-documentation examples
// DEUTDEFF / DEUTDEFF500, plus synthetic location-semantics codes
// built to the structural rules. No real person's identifiers
// appear anywhere in these tests.
// ----------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    // ---- BIC ----

    #[test]
    fn bic_valid_published_examples_8_and_11() {
        // Published SWIFT-documentation examples for Deutsche Bank.
        let b8 = Bic::parse("DEUTDEFF").unwrap();
        assert_eq!(b8.institution_code(), "DEUT");
        assert_eq!(b8.country_code(), "DE");
        assert_eq!(b8.location_code(), "FF");
        assert_eq!(b8.branch_code(), None);
        assert_eq!(b8.location_kind(), LocationKind::Standard);
        let b11 = Bic::parse("DEUTDEFF500").unwrap();
        assert_eq!(b11.branch_code(), Some("500"));
        assert!(!b11.branch_is_head_office());
    }
    #[test]
    fn bic_branch_xxx_is_head_office() {
        let b = Bic::parse("DEUTDEFFXXX").unwrap();
        assert_eq!(b.branch_code(), Some("XXX"));
        assert!(b.branch_is_head_office());
    }
    #[test]
    fn bic_location_semantics_are_typed() {
        // Synthetic codes built to the rules: location FF -> F0/F1/F2.
        assert_eq!(Bic::parse("DEUTDEF0").unwrap().location_kind(), LocationKind::Test);
        assert!(Bic::parse("DEUTDEF0").unwrap().is_test_bic());
        assert_eq!(Bic::parse("DEUTDEF1").unwrap().location_kind(), LocationKind::PassiveParticipant);
        assert_eq!(Bic::parse("DEUTDEF2").unwrap().location_kind(), LocationKind::ReverseBilling);
        // A test BIC is still structurally Valid -- semantics are
        // typed, not a validity failure.
        assert!(is_valid_bic("DEUTDEF0"));
    }
    #[test]
    fn bic_bad_position_classes() {
        assert_eq!(Bic::parse("DEU1DEFF"), Err(BicInvalidReason::BadInstitutionCode));
        assert_eq!(Bic::parse("deutdeff"), Err(BicInvalidReason::BadInstitutionCode)); // no case folding
        assert_eq!(Bic::parse("DEUTD1FF"), Err(BicInvalidReason::BadCountryCode));
        assert_eq!(Bic::parse("DEUTDE!F"), Err(BicInvalidReason::BadLocationCode));
        assert_eq!(Bic::parse("DEUTDEFF50!"), Err(BicInvalidReason::BadBranchCode));
    }
    #[test]
    fn bic_bad_length() {
        for s in ["DEUTDEF", "DEUTDEFF5", "DEUTDEFF50", "DEUTDEFF5000", ""] {
            assert_eq!(classify_bic(s), BicClassification::Invalid { reason: BicInvalidReason::BadLength }, "{s}");
        }
    }

    // ---- IBAN ----

    #[test]
    fn iban_valid_published_registry_examples() {
        // The well-known SWIFT IBAN Registry examples, each
        // verified arithmetically by the Python script first.
        for ib in [
            "GB29NWBK60161331926819", "DE89370400440532013000",
            "FR1420041010050500013M02606", "CH9300762011623852957",
            "NL91ABNA0417164300", "BE68539007547034",
            "ES9121000418450200051332", "IT60X0542811101000000123456",
            "NO9386011117947", "PL61109010140000071219812874",
        ] {
            let parsed = Iban::parse(ib).unwrap_or_else(|e| panic!("{ib}: {e:?}"));
            assert!(parsed.country_length_checked(), "{ib} country should be in the table");
            assert_eq!(parsed.as_str(), ib);
        }
        let de = Iban::parse("DE89370400440532013000").unwrap();
        assert_eq!(de.country_code(), "DE");
        assert_eq!(de.check_digits(), "89");
        assert_eq!(de.bban(), "370400440532013000");
    }
    #[test]
    fn iban_valid_python_generated_vectors() {
        // Check digits SOLVED in Python (98 - mod97) before pinning.
        for ib in [
            "AT111234567890123456", "CZ9512345678901234567890",
            "IE29AIBK93115212345678", "LV72BANK1234567890123",
            "MT07BANK12345678901234567890123", "TR621234567890123456789012",
            "AE841234567890123456789", "BG80BNBG96611020345678",
        ] {
            assert!(is_valid_iban(ib), "{ib}");
            assert!(Iban::parse(ib).unwrap().country_length_checked(), "{ib}");
        }
    }
    #[test]
    fn iban_print_format_is_accepted_and_normalised() {
        let p = Iban::parse("GB29 NWBK 6016 1331 9268 19").unwrap();
        assert_eq!(p.as_str(), "GB29NWBK60161331926819");
        assert_eq!(p.to_print_format(), "GB29 NWBK 6016 1331 9268 19");
        assert!(is_valid_iban("DE89 3704 0044 0532 0130 00"));
    }
    #[test]
    fn iban_mod97_corruption_is_rejected() {
        // Single-digit corruptions of published examples
        // (Python-verified to fail mod-97).
        assert_eq!(Iban::parse("GB29NWBK60161331926810"), Err(IbanInvalidReason::BadMod97));
        assert_eq!(Iban::parse("DE89370400440532013001"), Err(IbanInvalidReason::BadMod97));
    }
    #[test]
    fn iban_wrong_country_length_rejected_despite_valid_mod97() {
        // Both are mod-97 VALID (Python-generated) but the wrong
        // total length for their (in-table) country: DE expects
        // 22, GB expects 22.
        assert_eq!(Iban::parse("DE571234567890123456789"),
                   Err(IbanInvalidReason::WrongCountryLength { expected: 22 }));
        assert_eq!(Iban::parse("GB24NWBK6016133192681"),
                   Err(IbanInvalidReason::WrongCountryLength { expected: 22 }));
    }
    #[test]
    fn iban_unknown_country_is_structure_and_mod97_only_typed() {
        // ZZ is not in the length table (and not a Registry IBAN
        // country); the Python-generated vector passes structure +
        // mod-97, and the result TYPES that its length was not
        // Registry-checked.
        let ib = Iban::parse("ZZ591234567890123456").unwrap();
        assert!(!ib.country_length_checked());
        assert_eq!(iban_country_length("ZZ"), None);
        assert_eq!(iban_country_length("DE"), Some(22));
        assert_eq!(iban_country_length("MT"), Some(31));
        assert_eq!(iban_country_length("NO"), Some(15));
    }
    #[test]
    fn iban_bad_shapes() {
        assert_eq!(Iban::parse("DE893704004405320130001234567890123"), Err(IbanInvalidReason::BadLength)); // 35 > 34
        assert_eq!(Iban::parse("DE89"), Err(IbanInvalidReason::BadLength));
        assert_eq!(Iban::parse("1E89370400440532013000"), Err(IbanInvalidReason::BadCountryCode));
        assert_eq!(Iban::parse("DEAB370400440532013000"), Err(IbanInvalidReason::BadCheckDigitFormat));
        assert_eq!(Iban::parse("DE8937040044053201300a"), Err(IbanInvalidReason::BadCharacter)); // lowercase in BBAN
        assert_eq!(Iban::parse("DE89-370400440532013000"), Err(IbanInvalidReason::BadCharacter)); // hyphen not stripped
    }

    // ---- Destinations ----

    #[test]
    fn destination_pair_and_iban_only_both_valid() {
        // The il-wallet-core fixture identifiers, as a pair here.
        match classify_destination("DEUTDEFF", "DE89370400440532013000") {
            DestinationClassification::Valid { destination } => {
                assert!(!destination.is_iban_only());
                assert_eq!(destination.to_colon_form().as_deref(),
                           Some("DEUTDEFF:DE89370400440532013000"));
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        // IBAN-only (SEPA) is a first-class Valid shape.
        match classify_destination_iban_only("FR1420041010050500013M02606") {
            DestinationClassification::Valid { destination } => {
                assert!(destination.is_iban_only());
                assert_eq!(destination.to_colon_form(), None);
            }
            other => panic!("expected Valid, got {other:?}"),
        }
        // Colon pair form round-trips.
        assert!(matches!(classify_destination_colon_form("DEUTDEFF:DE89370400440532013000"),
                         DestinationClassification::Valid { .. }));
    }
    #[test]
    fn destination_disagreement_surfaces_component_reason() {
        assert_eq!(classify_destination("DEU1DEFF", "DE89370400440532013000"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Bic(BicInvalidReason::BadInstitutionCode) });
        assert_eq!(classify_destination("DEUTDEFF", "DE89370400440532013001"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Iban(IbanInvalidReason::BadMod97) });
        assert_eq!(classify_destination_iban_only("DE89370400440532013001"),
                   DestinationClassification::Invalid {
                       reason: DestinationInvalidReason::Iban(IbanInvalidReason::BadMod97) });
        assert_eq!(classify_destination_colon_form("DEUTDEFF"),
                   DestinationClassification::Invalid { reason: DestinationInvalidReason::BadFormat });
    }
    #[test]
    fn wallet_core_consistency_deltas_are_pinned() {
        // il-wallet-core's current SWIFT rule accepts a single
        // IBAN by SHAPE (15..=34 chars, first 2 uppercase, next 2
        // digits, all upper/digit) OR a single BIC by SHAPE
        // (8/11 chars, first 6 uppercase, all upper/digit); its
        // fixtures are the singles "DE89370400440532013000" and
        // "DEUTDEFF" (valid) and "XX" (invalid). The colon pair
        // form in wallet-core belongs to its FEDNOW rule, not its
        // Swift rule. Agreements and DELTAS vs this core:
        // AGREE valid: both fixture singles validate here too.
        assert!(is_valid_iban("DE89370400440532013000"));
        assert!(is_valid_bic("DEUTDEFF"));
        // AGREE invalid: "XX" fails here (BIC BadLength, IBAN BadLength).
        assert!(!is_valid_bic("XX"));
        assert!(!is_valid_iban("XX"));
        // DELTA (stricter here, IBAN): wallet-core's shape-only
        // rule ACCEPTS the mod-97-corrupt "DE89370400440532013001"
        // and a mod-97-valid IBAN of the wrong length for its
        // country; this core REJECTS both (BadMod97 /
        // WrongCountryLength, the latter pinned in its own test).
        // BIC rules AGREE in effect: wallet-core's "first 6
        // uppercase, rest upper/digit, length 8/11" is exactly
        // this core's institution+country-letters / location+
        // branch-alphanumeric rule, unseparated -- here the
        // positions are typed separately and location semantics
        // (test / passive / reverse-billing) are surfaced.
        assert_eq!(Iban::parse("DE89370400440532013001"), Err(IbanInvalidReason::BadMod97));
        // DELTA (pair shape): wallet-core takes ONE identifier;
        // this core additionally validates the (BIC, IBAN) pair
        // and the IBAN-only destination as destination shapes.
    }

    // ---- Capability ----

    fn cap(send: bool, recv: bool, limit: u64) -> PartnerCapability {
        PartnerCapability { partner_id: "partner-bank-1".into(), send_enabled: send,
                            receive_enabled: recv, per_transaction_limit_minor: limit }
    }
    #[test]
    fn capability_no_partner_is_partner_required_not_available() {
        assert_eq!(evaluate_capability(None, Direction::Send, 100), CapabilityOutcome::PartnerRequired);
        assert_eq!(evaluate_capability(None, Direction::Receive, 100), CapabilityOutcome::PartnerRequired);
    }
    #[test]
    fn capability_direction_and_limit() {
        let c = cap(true, false, 1_000_00);
        assert_eq!(evaluate_capability(Some(&c), Direction::Receive, 100), CapabilityOutcome::DirectionNotEnabled);
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 100), CapabilityOutcome::Available);
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 1_000_01),
                   CapabilityOutcome::LimitExceeded { limit_minor: 1_000_00 });
        assert_eq!(evaluate_capability(Some(&c), Direction::Send, 1_000_00), CapabilityOutcome::Available);
    }
    #[test]
    fn access_class_stamp_matches_wallet_core() {
        assert_eq!(ACCESS_CLASS, "BANK-PARTNER");
        assert_eq!(ACCESS_CLASS_WITH_ROW, "BANK-PARTNER (W-13)");
    }
}
