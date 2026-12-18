//! `il-iso20022` — canonical ISO 20022 message model for Interstitium Wallet.
//! Spec W-10: *"ISO 20022 canonical message core (owner extension, order
//! 2026-10-22 00:36): every rail adapter — crypto and institutional —
//! translates to/from ONE internal ISO 20022 payments-message model, so a
//! new rail is a new adapter, not a new wallet."*
//!
//! # What this crate is (and is not)
//!
//! This is a **canonical internal model**, not a raw-XML binding and not a
//! full ISO 20022 implementation. Rail adapters translate between their
//! native formats and the typed structs here ([`CanonicalPayment`],
//! [`Pacs008`], [`Pacs002`], [`StatementEntry`]). Only the elements the
//! model actually carries are ever serialised — no optional ISO element is
//! emitted with a fabricated value.
//!
//! # Schema versions claimed (exactly these, no others)
//!
//! * `pacs.008.001.08` — FIToFICustomerCreditTransfer (namespace
//!   `urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08`)
//! * `pacs.002.001.10` — FIToFIPaymentStatusReport (namespace
//!   `urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10`)
//! * `camt.053.001.08` — BankToCustomerStatement, **statement-entry subset
//!   only** (see [`StatementEntry`]; this is honestly a statement-entry
//!   model subset, not a full camt.053 implementation).
//!
//! # XML serialisation
//!
//! Hand-rolled, deterministic emitter (fixed element order, sorted party
//! identifiers) plus a matching hand-rolled parser for **exactly the
//! emitted subset**. The parser is element-scoped, tolerant of
//! insignificant whitespace, and returns typed errors on unexpected
//! structure. It is **not** a general XML parser: no DTDs, entities beyond
//! the five predefined ones, namespaces beyond the root declaration check,
//! comments, or CDATA. No XML library is used, by design.
//!
//! # Dependency direction (why the wallet mapping takes plain data)
//!
//! `il-wallet-core` already depends on `il-iso20022`, so this crate cannot
//! depend back on it (that would be a dependency cycle). The wallet mapping
//! ([`from_journal_transfer`]) therefore takes a plain-data mirror of the
//! journal-transfer facts ([`WalletTransferInput`], [`WalletRail`]) that a
//! wallet-service adapter fills from `il-wallet-core`'s `JournalEntry` /
//! `Asset` / `Rail`. The mirror names match the wallet core exactly.
//!
//! # Rail mapping decisions (from `il-wallet-core`'s access classes)
//!
//! `il-wallet-core::Rail::access_class`:
//! * `FedNow` — "FI-PARTNER (W-12)", asset `USD-FEDNOW` (FiatRail, 2 dp).
//!   **Maps**: ISO 20022 is the native language of FedNow. Currency USD.
//! * `Swift` — "BANK-PARTNER (W-13)", asset `USD-SWIFT` (FiatRail, 2 dp).
//!   **Maps**: SWIFT gpi / MX is ISO 20022. Currency USD.
//! * `Circle` — "PUBLIC API (W-11)", asset `USDC` (kind Crypto in the
//!   wallet registry, 6 dp). **Maps as USD, conditionally**: USDC is a
//!   fully-reserved USD stablecoin and Circle is the fiat on/off-ramp, so
//!   the fiat value genuinely corresponds to USD — but only when the
//!   6-dp scaled amount converts *exactly* to ISO 2-dp cents. A sub-cent
//!   remainder is a typed [`IsoError::AmountNotExactlyRepresentable`],
//!   never silent rounding.
//! * Every other rail (BTC, XRP, XLM, XDC, ALGO, ADA, HBAR, IOTA, EVM,
//!   XMR) is a self-custodial chain adapter (W-7/W-9) — or, for XMR,
//!   explicitly "NOT ISO 20022 (W-8)". A crypto asset has no ISO 4217
//!   currency correspondence in this model, so mapping it is refused with
//!   the typed [`IsoError::UnsupportedRailForIso`] rather than forced.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Schema versions
// ---------------------------------------------------------------------------

pub const PACS008_VERSION: &str = "pacs.008.001.08";
pub const PACS008_NS: &str = "urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08";
pub const PACS002_VERSION: &str = "pacs.002.001.10";
pub const PACS002_NS: &str = "urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10";
pub const CAMT053_VERSION: &str = "camt.053.001.08";
pub const CAMT053_NS: &str = "urn:iso:std:iso:20022:tech:xsd:camt.053.001.08";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IsoError {
    #[error("invalid IBAN {iban:?}: {reason}")]
    InvalidIban { iban: String, reason: String },
    #[error("invalid party identifier {key}={value:?}: {reason}")]
    InvalidIdentifier {
        key: String,
        value: String,
        reason: String,
    },
    #[error("party name must not be empty")]
    EmptyPartyName,
    #[error("invalid UETR {0:?}: expected UUID shape xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")]
    InvalidUetr(String),
    #[error("invalid currency code {0:?}: expected 3 uppercase ASCII letters (ISO 4217)")]
    InvalidCurrency(String),
    #[error("invalid amount: {0}")]
    InvalidAmount(String),
    #[error("amount {scaled} at {from_decimals}dp does not convert exactly to {to_decimals}dp; refusing to round")]
    AmountNotExactlyRepresentable {
        scaled: i128,
        from_decimals: u32,
        to_decimals: u32,
    },
    #[error("rail {rail} / asset {asset} has no ISO 20022 fiat correspondence; mapping refused")]
    UnsupportedRailForIso { rail: String, asset: String },
    #[error("XML parse error: {0}")]
    XmlParse(String),
    #[error("unexpected XML element <{0}> in {1}")]
    UnexpectedElement(String, String),
    #[error("missing required XML element <{0}> in {1}")]
    MissingElement(String, String),
    #[error("unexpected XML root or namespace: {0}")]
    UnexpectedRoot(String),
    #[error("invalid payment status code {0:?}")]
    InvalidStatusCode(String),
    #[error("empty required field: {0}")]
    EmptyField(&'static str),
}

pub type Result<T> = std::result::Result<T, IsoError>;

// ---------------------------------------------------------------------------
// Amount — (currency, scaled value, decimals), integer only, no floats.
// Mirrors il-wallet-core's scaled-integer convention exactly.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amount {
    pub currency_code: String,
    pub scaled_value: i128,
    pub decimals: u32,
}

impl Amount {
    pub fn new(currency_code: &str, scaled_value: i128, decimals: u32) -> Result<Self> {
        if currency_code.len() != 3
            || !currency_code.chars().all(|c| c.is_ascii_uppercase())
        {
            return Err(IsoError::InvalidCurrency(currency_code.to_string()));
        }
        Ok(Amount {
            currency_code: currency_code.to_string(),
            scaled_value,
            decimals,
        })
    }

    fn scale(decimals: u32) -> Result<i128> {
        10i128
            .checked_pow(decimals)
            .ok_or_else(|| IsoError::InvalidAmount("decimals overflow i128 scale".into()))
    }

    /// Exact rescale; errors instead of rounding when it would lose value.
    pub fn rescale_exact(&self, to_decimals: u32) -> Result<Amount> {
        if to_decimals == self.decimals {
            return Ok(self.clone());
        }
        let v = if to_decimals > self.decimals {
            let f = Self::scale(to_decimals - self.decimals)?;
            self.scaled_value
                .checked_mul(f)
                .ok_or_else(|| IsoError::InvalidAmount("amount overflow on rescale".into()))?
        } else {
            let f = Self::scale(self.decimals - to_decimals)?;
            if self.scaled_value % f != 0 {
                return Err(IsoError::AmountNotExactlyRepresentable {
                    scaled: self.scaled_value,
                    from_decimals: self.decimals,
                    to_decimals,
                });
            }
            self.scaled_value / f
        };
        Ok(Amount {
            currency_code: self.currency_code.clone(),
            scaled_value: v,
            decimals: to_decimals,
        })
    }

    /// Canonical decimal string with exactly `decimals` fractional digits.
    pub fn to_decimal_string(&self) -> String {
        if self.decimals == 0 {
            return self.scaled_value.to_string();
        }
        let scale = Self::scale(self.decimals).expect("decimals bounded by construction");
        let sign = if self.scaled_value < 0 { "-" } else { "" };
        let abs = self.scaled_value.unsigned_abs();
        format!(
            "{}{}.{:0width$}",
            sign,
            abs / scale as u128,
            abs % scale as u128,
            width = self.decimals as usize
        )
    }

    /// Parse a decimal string at `decimals` exactly (no rounding).
    pub fn parse_decimal(currency_code: &str, text: &str, decimals: u32) -> Result<Self> {
        let s = text.trim();
        let (neg, s) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s.strip_prefix('+').unwrap_or(s)),
        };
        if s.is_empty()
            || !s.chars().all(|c| c.is_ascii_digit() || c == '.')
            || s.matches('.').count() > 1
        {
            return Err(IsoError::InvalidAmount(format!("bad decimal {text:?}")));
        }
        let (int_part, frac_part) = match s.split_once('.') {
            Some((i, f)) => (i, f),
            None => (s, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(IsoError::InvalidAmount("no digits".into()));
        }
        if frac_part.len() > decimals as usize {
            return Err(IsoError::AmountNotExactlyRepresentable {
                scaled: 0,
                from_decimals: frac_part.len() as u32,
                to_decimals: decimals,
            });
        }
        let scale = Self::scale(decimals)?;
        let int_val: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse()
                .map_err(|_| IsoError::InvalidAmount("integer part overflow".into()))?
        };
        let mut padded = frac_part.to_string();
        while padded.len() < decimals as usize {
            padded.push('0');
        }
        let frac_val: i128 = if padded.is_empty() {
            0
        } else {
            padded
                .parse()
                .map_err(|_| IsoError::InvalidAmount("fraction overflow".into()))?
        };
        let v = int_val
            .checked_mul(scale)
            .and_then(|x| x.checked_add(frac_val))
            .ok_or_else(|| IsoError::InvalidAmount("amount overflow".into()))?;
        Amount::new(currency_code, if neg { -v } else { v }, decimals)
    }
}

// ---------------------------------------------------------------------------
// IBAN — shape + ISO 13616 mod-97 checksum (pure math, deterministic).
// ---------------------------------------------------------------------------

/// Validate an IBAN: 15–34 chars, 2-letter country, 2 check digits,
/// alphanumeric BBAN, and the mod-97 checksum must equal 1. Spaces are
/// ignored and lowercase is normalised, as is customary for IBAN entry.
pub fn validate_iban(raw: &str) -> Result<String> {
    let iban: String = raw.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_uppercase();
    let bad = |reason: &str| IsoError::InvalidIban {
        iban: raw.to_string(),
        reason: reason.to_string(),
    };
    if !(15..=34).contains(&iban.len()) {
        return Err(bad("length must be 15–34 characters"));
    }
    let b = iban.as_bytes();
    if !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return Err(bad("first two characters must be the country code (letters)"));
    }
    if !b[2].is_ascii_digit() || !b[3].is_ascii_digit() {
        return Err(bad("characters 3–4 must be check digits"));
    }
    if !iban.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return Err(bad("IBAN must be alphanumeric"));
    }
    // mod-97: move the first 4 chars to the end, expand letters A=10..Z=35,
    // the resulting integer mod 97 must be 1. Computed in chunks so no
    // bignum is needed.
    let rearranged = format!("{}{}", &iban[4..], &iban[..4]);
    let mut remainder: u64 = 0;
    let mut digits = String::new();
    for c in rearranged.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else {
            digits.push_str(&(c as u32 - 'A' as u32 + 10).to_string());
        }
        while digits.len() >= 9 {
            let (chunk, rest) = digits.split_at(9);
            remainder = (remainder * 1_000_000_000 + chunk.parse::<u64>().unwrap()) % 97;
            digits = rest.to_string();
        }
    }
    if !digits.is_empty() {
        remainder = (remainder * 10u64.pow(digits.len() as u32) + digits.parse::<u64>().unwrap()) % 97;
    }
    if remainder != 1 {
        return Err(bad("mod-97 checksum failed"));
    }
    Ok(iban)
}

// ---------------------------------------------------------------------------
// Party / AccountRef
// ---------------------------------------------------------------------------

/// Identifier keys understood for shape validation. Unknown keys are kept
/// as `OTHER`-style identifiers and only checked non-empty.
pub fn validate_identifier(key: &str, value: &str) -> Result<()> {
    let bad = |reason: &str| IsoError::InvalidIdentifier {
        key: key.to_string(),
        value: value.to_string(),
        reason: reason.to_string(),
    };
    if value.is_empty() {
        return Err(bad("identifier value must not be empty"));
    }
    match key {
        "BIC" => {
            // ISO 9362: 8 or 11 chars; first 6 letters, rest alphanumeric.
            if !(value.len() == 8 || value.len() == 11)
                || !value.chars().take(6).all(|c| c.is_ascii_uppercase())
                || !value.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                Err(bad("BIC must be 8 or 11 chars, first 6 uppercase letters"))
            } else {
                Ok(())
            }
        }
        "LEI" => {
            // ISO 17442: exactly 20 alphanumeric chars, last two digits.
            if value.len() != 20
                || !value.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                || !value.chars().skip(18).all(|c| c.is_ascii_digit())
            {
                Err(bad("LEI must be 20 alphanumeric chars ending in 2 digits"))
            } else {
                Ok(())
            }
        }
        _ => Ok(()), // TAX_ID / OTHER etc.: shape-only = non-empty.
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Party {
    pub name: String,
    /// Key-value identifiers, e.g. `BIC`, `LEI`, `TAX_ID`. BTreeMap keeps
    /// serialisation deterministic. Shape-validated on construction via
    /// [`Party::new`]; deserialised values should be re-checked with
    /// [`Party::validate`].
    pub identifiers: BTreeMap<String, String>,
}

impl Party {
    pub fn new(name: &str, identifiers: BTreeMap<String, String>) -> Result<Self> {
        let p = Party {
            name: name.to_string(),
            identifiers,
        };
        p.validate()?;
        Ok(p)
    }
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(IsoError::EmptyPartyName);
        }
        for (k, v) in &self.identifiers {
            validate_identifier(k, v)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountRef {
    Iban(String),
    Other { id: String, scheme: String },
}

impl AccountRef {
    pub fn iban(raw: &str) -> Result<Self> {
        Ok(AccountRef::Iban(validate_iban(raw)?))
    }
    pub fn validate(&self) -> Result<()> {
        match self {
            AccountRef::Iban(s) => validate_iban(s).map(|_| ()),
            AccountRef::Other { id, scheme } => {
                if id.is_empty() {
                    Err(IsoError::EmptyField("account id"))
                } else if scheme.is_empty() {
                    Err(IsoError::EmptyField("account scheme"))
                } else {
                    Ok(())
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Canonical payment model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RailHint {
    FedNow,
    Swift,
    Circle,
    Sepa,
    Ach,
}

impl fmt::Display for RailHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", match self {
            RailHint::FedNow => "FEDNOW",
            RailHint::Swift => "SWIFT",
            RailHint::Circle => "CIRCLE",
            RailHint::Sepa => "SEPA",
            RailHint::Ach => "ACH",
        })
    }
}

pub fn validate_uetr(s: &str) -> Result<()> {
    let parts: Vec<&str> = s.split('-').collect();
    let ok = parts.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(parts.iter())
            .all(|(len, p)| p.len() == *len && p.chars().all(|c| c.is_ascii_hexdigit()));
    if ok {
        Ok(())
    } else {
        Err(IsoError::InvalidUetr(s.to_string()))
    }
}

/// The canonical internal payment — the ONE model every rail adapter
/// translates to/from (W-10). `created_at` is an ISO 8601 date-time string
/// supplied by the caller (this crate does no wall-clock I/O).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPayment {
    pub message_id: String,
    pub created_at: String,
    pub instruction_id: Option<String>,
    pub end_to_end_id: String,
    pub uetr: Option<String>,
    pub debtor: Party,
    pub debtor_account: AccountRef,
    pub creditor: Party,
    pub creditor_account: AccountRef,
    pub amount: Amount,
    pub purpose: Option<String>,
    pub remittance_info: Option<String>,
    pub rail_hint: Option<RailHint>,
}

impl CanonicalPayment {
    pub fn validate(&self) -> Result<()> {
        if self.message_id.is_empty() {
            return Err(IsoError::EmptyField("message_id"));
        }
        if self.created_at.is_empty() {
            return Err(IsoError::EmptyField("created_at"));
        }
        if self.end_to_end_id.is_empty() {
            return Err(IsoError::EmptyField("end_to_end_id"));
        }
        if let Some(u) = &self.uetr {
            validate_uetr(u)?;
        }
        self.debtor.validate()?;
        self.creditor.validate()?;
        self.debtor_account.validate()?;
        self.creditor_account.validate()?;
        if self.amount.scaled_value == 0 {
            return Err(IsoError::InvalidAmount("payment amount must be non-zero".into()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Message families — typed structs over the canonical model
// ---------------------------------------------------------------------------

/// pacs.008.001.08 FIToFICustomerCreditTransfer — the payment instruction.
/// Carries exactly one credit-transfer transaction (the canonical payment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pacs008 {
    pub payment: CanonicalPayment,
}

impl Pacs008 {
    pub fn new(payment: CanonicalPayment) -> Result<Self> {
        payment.validate()?;
        Ok(Pacs008 { payment })
    }
    pub fn to_xml(&self) -> String {
        let p = &self.payment;
        let mut x = String::new();
        x.push_str(&format!(
            "<Document xmlns=\"{PACS008_NS}\"><FIToFICstmrCdtTrf>"
        ));
        x.push_str(&format!(
            "<GrpHdr><MsgId>{}</MsgId><CreDtTm>{}</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>",
            esc(&p.message_id),
            esc(&p.created_at)
        ));
        x.push_str("<CdtTrfTxInf><PmtId>");
        if let Some(i) = &p.instruction_id {
            x.push_str(&format!("<InstrId>{}</InstrId>", esc(i)));
        }
        x.push_str(&format!("<EndToEndId>{}</EndToEndId>", esc(&p.end_to_end_id)));
        if let Some(u) = &p.uetr {
            x.push_str(&format!("<UETR>{}</UETR>", esc(u)));
        }
        x.push_str("</PmtId>");
        x.push_str(&format!(
            "<IntrBkSttlmAmt Ccy=\"{}\">{}</IntrBkSttlmAmt>",
            esc(&p.amount.currency_code),
            p.amount.to_decimal_string()
        ));
        x.push_str(&party_xml("Dbtr", &p.debtor));
        x.push_str(&account_xml("DbtrAcct", &p.debtor_account));
        x.push_str(&party_xml("Cdtr", &p.creditor));
        x.push_str(&account_xml("CdtrAcct", &p.creditor_account));
        if let Some(purp) = &p.purpose {
            x.push_str(&format!("<Purp><Cd>{}</Cd></Purp>", esc(purp)));
        }
        if let Some(rmt) = &p.remittance_info {
            x.push_str(&format!("<RmtInf><Ustrd>{}</Ustrd></RmtInf>", esc(rmt)));
        }
        x.push_str("</CdtTrfTxInf></FIToFICstmrCdtTrf></Document>");
        x
    }

    pub fn from_xml(xml: &str) -> Result<Self> {
        let doc = parse_document(xml, PACS008_NS)?;
        enforce_closed_subset(
            &doc,
            &[
                "Document", "FIToFICstmrCdtTrf", "GrpHdr", "MsgId", "CreDtTm", "NbOfTxs",
                "CdtTrfTxInf", "PmtId", "InstrId", "EndToEndId", "UETR", "IntrBkSttlmAmt",
                "Dbtr", "Cdtr", "Nm", "Id", "OrgId", "BICOrBEI", "LEI", "Othr", "SchmeNm",
                "Cd", "DbtrAcct", "CdtrAcct", "IBAN", "Purp", "RmtInf", "Ustrd",
            ],
        )?;
        let root = doc.child("FIToFICstmrCdtTrf")?;
        let hdr = root.child("GrpHdr")?;
        let message_id = hdr.text_of("MsgId")?.to_string();
        let created_at = hdr.text_of("CreDtTm")?.to_string();
        let nb = hdr.text_of("NbOfTxs")?;
        if nb != "1" {
            return Err(IsoError::XmlParse(format!(
                "subset supports exactly 1 transaction, got NbOfTxs={nb}"
            )));
        }
        let tx = root.child("CdtTrfTxInf")?;
        let pmt_id = tx.child("PmtId")?;
        let amt_el = tx.child("IntrBkSttlmAmt")?;
        let ccy = amt_el
            .attr("Ccy")
            .ok_or_else(|| IsoError::XmlParse("IntrBkSttlmAmt missing Ccy attribute".into()))?;
        // Amount decimals: pacs.008 amounts for the currencies modelled here
        // use 2dp in the emitted subset; parse at 2 and keep scaled exact.
        let amount = Amount::parse_decimal(ccy, amt_el.text.trim(), 2)?;
        let payment = CanonicalPayment {
            message_id,
            created_at,
            instruction_id: pmt_id.opt_text_of("InstrId")?.map(str::to_string),
            end_to_end_id: pmt_id.text_of("EndToEndId")?.to_string(),
            uetr: pmt_id.opt_text_of("UETR")?.map(str::to_string),
            debtor: parse_party(tx.child("Dbtr")?)?,
            debtor_account: parse_account(tx.child("DbtrAcct")?)?,
            creditor: parse_party(tx.child("Cdtr")?)?,
            creditor_account: parse_account(tx.child("CdtrAcct")?)?,
            amount,
            purpose: tx
                .opt_child("Purp")?
                .map(|n| n.text_of("Cd").map(str::to_string))
                .transpose()?,
            remittance_info: tx
                .opt_child("RmtInf")?
                .map(|n| n.text_of("Ustrd").map(str::to_string))
                .transpose()?,
            rail_hint: None, // rail hint is internal metadata, not emitted.
        };
        payment.validate()?;
        Ok(Pacs008 { payment })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaymentStatus {
    Accepted,
    Rejected { reason_code: String },
    Pending,
}

impl PaymentStatus {
    pub fn code(&self) -> &'static str {
        match self {
            PaymentStatus::Accepted => "ACCP",
            PaymentStatus::Rejected { .. } => "RJCT",
            PaymentStatus::Pending => "PDNG",
        }
    }
    pub fn from_code(code: &str, reason_code: Option<String>) -> Result<Self> {
        match code {
            "ACCP" | "ACSC" => Ok(PaymentStatus::Accepted),
            "PDNG" => Ok(PaymentStatus::Pending),
            "RJCT" => Ok(PaymentStatus::Rejected {
                reason_code: reason_code
                    .ok_or_else(|| IsoError::XmlParse("RJCT without reason code".into()))?,
            }),
            other => Err(IsoError::InvalidStatusCode(other.to_string())),
        }
    }
}

/// pacs.002.001.10 FIToFIPaymentStatusReport — group-level status for one
/// original pacs.008 message, with an optional transaction-level echo of
/// the end-to-end id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pacs002 {
    pub message_id: String,
    pub created_at: String,
    pub original_message_id: String,
    pub original_end_to_end_id: Option<String>,
    pub status: PaymentStatus,
}

impl Pacs002 {
    pub fn for_payment(
        message_id: &str,
        created_at: &str,
        payment: &CanonicalPayment,
        status: PaymentStatus,
    ) -> Self {
        Pacs002 {
            message_id: message_id.to_string(),
            created_at: created_at.to_string(),
            original_message_id: payment.message_id.clone(),
            original_end_to_end_id: Some(payment.end_to_end_id.clone()),
            status,
        }
    }

    pub fn to_xml(&self) -> String {
        let mut x = String::new();
        x.push_str(&format!("<Document xmlns=\"{PACS002_NS}\"><FIToFIPmtStsRpt>"));
        x.push_str(&format!(
            "<GrpHdr><MsgId>{}</MsgId><CreDtTm>{}</CreDtTm></GrpHdr>",
            esc(&self.message_id),
            esc(&self.created_at)
        ));
        x.push_str("<OrgnlGrpInfAndSts>");
        x.push_str(&format!(
            "<OrgnlMsgId>{}</OrgnlMsgId><OrgnlMsgNmId>{PACS008_VERSION}</OrgnlMsgNmId>",
            esc(&self.original_message_id)
        ));
        x.push_str(&format!("<GrpSts>{}</GrpSts>", self.status.code()));
        if let PaymentStatus::Rejected { reason_code } = &self.status {
            x.push_str(&format!(
                "<StsRsnInf><Rsn><Cd>{}</Cd></Rsn></StsRsnInf>",
                esc(reason_code)
            ));
        }
        x.push_str("</OrgnlGrpInfAndSts>");
        if let Some(e2e) = &self.original_end_to_end_id {
            x.push_str(&format!(
                "<TxInfAndSts><OrgnlEndToEndId>{}</OrgnlEndToEndId><TxSts>{}</TxSts></TxInfAndSts>",
                esc(e2e),
                self.status.code()
            ));
        }
        x.push_str("</FIToFIPmtStsRpt></Document>");
        x
    }

    pub fn from_xml(xml: &str) -> Result<Self> {
        let doc = parse_document(xml, PACS002_NS)?;
        enforce_closed_subset(
            &doc,
            &[
                "Document", "FIToFIPmtStsRpt", "GrpHdr", "MsgId", "CreDtTm",
                "OrgnlGrpInfAndSts", "OrgnlMsgId", "OrgnlMsgNmId", "GrpSts", "StsRsnInf",
                "Rsn", "Cd", "TxInfAndSts", "OrgnlEndToEndId", "TxSts",
            ],
        )?;
        let root = doc.child("FIToFIPmtStsRpt")?;
        let hdr = root.child("GrpHdr")?;
        let grp = root.child("OrgnlGrpInfAndSts")?;
        let reason = grp
            .opt_child("StsRsnInf")?
            .map(|n| {
                n.child("Rsn")
                    .and_then(|r| r.text_of("Cd"))
                    .map(str::to_string)
            })
            .transpose()?;
        let status = PaymentStatus::from_code(grp.text_of("GrpSts")?, reason)?;
        let e2e = root
            .opt_child("TxInfAndSts")?
            .map(|n| n.text_of("OrgnlEndToEndId").map(str::to_string))
            .transpose()?;
        Ok(Pacs002 {
            message_id: hdr.text_of("MsgId")?.to_string(),
            created_at: hdr.text_of("CreDtTm")?.to_string(),
            original_message_id: grp.text_of("OrgnlMsgId")?.to_string(),
            original_end_to_end_id: e2e,
            status,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreditDebit {
    Credit,
    Debit,
}

/// camt.053.001.08 **statement-entry subset**: one account statement line.
/// Honestly scoped — booking date, amount, credit/debit indicator,
/// counterparty and references only; balances, statement pagination and
/// the full entry-details tree of real camt.053 are NOT modelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementEntry {
    pub statement_id: String,
    pub entry_id: Option<String>,
    pub account: AccountRef,
    pub booking_date: String,
    pub amount: Amount,
    pub credit_debit: CreditDebit,
    pub counterparty: Option<Party>,
    pub counterparty_account: Option<AccountRef>,
    pub end_to_end_id: Option<String>,
    pub remittance_info: Option<String>,
}

impl StatementEntry {
    pub fn validate(&self) -> Result<()> {
        if self.statement_id.is_empty() {
            return Err(IsoError::EmptyField("statement_id"));
        }
        if self.booking_date.is_empty() {
            return Err(IsoError::EmptyField("booking_date"));
        }
        self.account.validate()?;
        if let Some(p) = &self.counterparty {
            p.validate()?;
        }
        if let Some(a) = &self.counterparty_account {
            a.validate()?;
        }
        Ok(())
    }

    pub fn to_xml(&self) -> String {
        let mut x = String::new();
        x.push_str(&format!("<Document xmlns=\"{CAMT053_NS}\"><BkToCstmrStmt><Stmt>"));
        x.push_str(&format!("<Id>{}</Id>", esc(&self.statement_id)));
        x.push_str(&account_xml("Acct", &self.account));
        x.push_str("<Ntry>");
        if let Some(id) = &self.entry_id {
            x.push_str(&format!("<NtryRef>{}</NtryRef>", esc(id)));
        }
        x.push_str(&format!(
            "<Amt Ccy=\"{}\">{}</Amt>",
            esc(&self.amount.currency_code),
            self.amount.to_decimal_string()
        ));
        x.push_str(match self.credit_debit {
            CreditDebit::Credit => "<CdtDbtInd>CRDT</CdtDbtInd>",
            CreditDebit::Debit => "<CdtDbtInd>DBIT</CdtDbtInd>",
        });
        x.push_str(&format!(
            "<BookgDt><Dt>{}</Dt></BookgDt>",
            esc(&self.booking_date)
        ));
        if self.counterparty.is_some() || self.end_to_end_id.is_some() || self.remittance_info.is_some() {
            x.push_str("<NtryDtls><TxDtls>");
            if let Some(e2e) = &self.end_to_end_id {
                x.push_str(&format!("<Refs><EndToEndId>{}</EndToEndId></Refs>", esc(e2e)));
            }
            if let Some(cp) = &self.counterparty {
                // Counterparty role follows the entry direction: money in
                // (CRDT) came from a debtor, money out (DBIT) went to a creditor.
                let tag = match self.credit_debit {
                    CreditDebit::Credit => "Dbtr",
                    CreditDebit::Debit => "Cdtr",
                };
                x.push_str("<RltdPties>");
                x.push_str(&party_xml(tag, cp));
                if let Some(ca) = &self.counterparty_account {
                    x.push_str(&account_xml(&format!("{tag}Acct"), ca));
                }
                x.push_str("</RltdPties>");
            }
            if let Some(r) = &self.remittance_info {
                x.push_str(&format!("<RmtInf><Ustrd>{}</Ustrd></RmtInf>", esc(r)));
            }
            x.push_str("</TxDtls></NtryDtls>");
        }
        x.push_str("</Ntry></Stmt></BkToCstmrStmt></Document>");
        x
    }

    pub fn from_xml(xml: &str) -> Result<Self> {
        let doc = parse_document(xml, CAMT053_NS)?;
        enforce_closed_subset(
            &doc,
            &[
                "Document", "BkToCstmrStmt", "Stmt", "Id", "Acct", "IBAN", "Othr",
                "SchmeNm", "Cd", "Ntry", "NtryRef", "Amt", "CdtDbtInd", "BookgDt", "Dt",
                "NtryDtls", "TxDtls", "Refs", "EndToEndId", "RltdPties", "Dbtr", "Cdtr",
                "Nm", "OrgId", "BICOrBEI", "LEI", "DbtrAcct", "CdtrAcct", "RmtInf",
                "Ustrd",
            ],
        )?;
        let stmt = doc.child("BkToCstmrStmt")?.child("Stmt")?;
        let ntry = stmt.child("Ntry")?;
        let amt_el = ntry.child("Amt")?;
        let ccy = amt_el
            .attr("Ccy")
            .ok_or_else(|| IsoError::XmlParse("Amt missing Ccy attribute".into()))?;
        let amount = Amount::parse_decimal(ccy, amt_el.text.trim(), 2)?;
        let credit_debit = match ntry.text_of("CdtDbtInd")? {
            "CRDT" => CreditDebit::Credit,
            "DBIT" => CreditDebit::Debit,
            other => {
                return Err(IsoError::XmlParse(format!(
                    "unknown CdtDbtInd {other:?}"
                )))
            }
        };
        let (counterparty, counterparty_account, end_to_end_id, remittance_info) =
            match ntry.opt_child("NtryDtls")? {
                None => (None, None, None, None),
                Some(dtls) => {
                    let tx = dtls.child("TxDtls")?;
                    let e2e = tx
                        .opt_child("Refs")?
                        .map(|n| n.text_of("EndToEndId").map(str::to_string))
                        .transpose()?;
                    let (cp, ca) = match tx.opt_child("RltdPties")? {
                        None => (None, None),
                        Some(rp) => {
                            let tag = match credit_debit {
                                CreditDebit::Credit => "Dbtr",
                                CreditDebit::Debit => "Cdtr",
                            };
                            (
                                Some(parse_party(rp.child(tag)?)?),
                                rp.opt_child(&format!("{tag}Acct"))?
                                    .map(parse_account)
                                    .transpose()?,
                            )
                        }
                    };
                    let rmt = tx
                        .opt_child("RmtInf")?
                        .map(|n| n.text_of("Ustrd").map(str::to_string))
                        .transpose()?;
                    (cp, ca, e2e, rmt)
                }
            };
        let entry = StatementEntry {
            statement_id: stmt.text_of("Id")?.to_string(),
            entry_id: ntry.opt_text_of("NtryRef")?.map(str::to_string),
            account: parse_account(stmt.child("Acct")?)?,
            booking_date: ntry.child("BookgDt")?.text_of("Dt")?.to_string(),
            amount,
            credit_debit,
            counterparty,
            counterparty_account,
            end_to_end_id,
            remittance_info,
        };
        entry.validate()?;
        Ok(entry)
    }
}

// ---------------------------------------------------------------------------
// XML helpers — emitter fragments shared by the message families
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn unesc(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn party_xml(tag: &str, p: &Party) -> String {
    let mut x = format!("<{tag}><Nm>{}</Nm>", esc(&p.name));
    if !p.identifiers.is_empty() {
        x.push_str("<Id><OrgId>");
        for (k, v) in &p.identifiers {
            match k.as_str() {
                "BIC" => x.push_str(&format!("<BICOrBEI>{}</BICOrBEI>", esc(v))),
                "LEI" => x.push_str(&format!("<LEI>{}</LEI>", esc(v))),
                other => x.push_str(&format!(
                    "<Othr><Id>{}</Id><SchmeNm><Cd>{}</Cd></SchmeNm></Othr>",
                    esc(v),
                    esc(other)
                )),
            }
        }
        x.push_str("</OrgId></Id>");
    }
    x.push_str(&format!("</{tag}>"));
    x
}

fn account_xml(tag: &str, a: &AccountRef) -> String {
    match a {
        AccountRef::Iban(iban) => {
            format!("<{tag}><Id><IBAN>{}</IBAN></Id></{tag}>", esc(iban))
        }
        AccountRef::Other { id, scheme } => format!(
            "<{tag}><Id><Othr><Id>{}</Id><SchmeNm><Cd>{}</Cd></SchmeNm></Othr></Id></{tag}>",
            esc(id),
            esc(scheme)
        ),
    }
}

fn parse_party(node: &Node) -> Result<Party> {
    let mut identifiers = BTreeMap::new();
    if let Some(id_node) = node.opt_child("Id")? {
        let org = id_node.child("OrgId")?;
        for child in &org.children {
            match child.name.as_str() {
                "BICOrBEI" => {
                    identifiers.insert("BIC".to_string(), child.text.trim().to_string());
                }
                "LEI" => {
                    identifiers.insert("LEI".to_string(), child.text.trim().to_string());
                }
                "Othr" => {
                    let v = child.text_of("Id")?.to_string();
                    let k = child
                        .child("SchmeNm")
                        .and_then(|s| s.text_of("Cd"))
                        .map(str::to_string)?;
                    identifiers.insert(k, v);
                }
                other => {
                    return Err(IsoError::UnexpectedElement(
                        other.to_string(),
                        "OrgId".to_string(),
                    ))
                }
            }
        }
    }
    Party::new(node.text_of("Nm")?, identifiers)
}

fn parse_account(node: &Node) -> Result<AccountRef> {
    let id_node = node.child("Id")?;
    if let Some(iban) = id_node.opt_text_of("IBAN")? {
        return AccountRef::iban(iban);
    }
    if let Some(othr) = id_node.opt_child("Othr")? {
        let id = othr.text_of("Id")?.to_string();
        let scheme = othr
            .child("SchmeNm")
            .and_then(|s| s.text_of("Cd"))
            .map(str::to_string)?;
        let a = AccountRef::Other { id, scheme };
        a.validate()?;
        return Ok(a);
    }
    Err(IsoError::XmlParse(format!(
        "account <{}> has neither IBAN nor Othr id",
        node.name
    )))
}

// ---------------------------------------------------------------------------
// Minimal element-scoped XML parser for exactly the emitted subset.
// NOT a general XML parser (see crate docs).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Node {
    name: String,
    attrs: BTreeMap<String, String>,
    children: Vec<Node>,
    text: String,
}

impl Node {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.get(name).map(String::as_str)
    }
    fn child(&self, name: &str) -> Result<&Node> {
        self.children
            .iter()
            .find(|c| c.name == name)
            .ok_or_else(|| IsoError::MissingElement(name.to_string(), self.name.clone()))
    }
    fn opt_child(&self, name: &str) -> Result<Option<&Node>> {
        let found: Vec<&Node> = self.children.iter().filter(|c| c.name == name).collect();
        match found.len() {
            0 => Ok(None),
            1 => Ok(Some(found[0])),
            _ => Err(IsoError::XmlParse(format!(
                "duplicate <{name}> in <{}>",
                self.name
            ))),
        }
    }
    fn text_of(&self, name: &str) -> Result<&str> {
        Ok(self.child(name)?.text.trim())
    }
    fn opt_text_of(&self, name: &str) -> Result<Option<&str>> {
        Ok(self.opt_child(name)?.map(|n| n.text.trim()))
    }
}

fn parse_document(xml: &str, expected_ns: &str) -> Result<Node> {
    let mut p = Parser {
        b: xml.as_bytes(),
        pos: 0,
    };
    p.skip_misc()?;
    let doc = p.parse_element()?;
    p.skip_misc()?;
    if p.pos != p.b.len() {
        return Err(IsoError::XmlParse("trailing content after document".into()));
    }
    if doc.name != "Document" {
        return Err(IsoError::UnexpectedRoot(format!(
            "expected <Document>, got <{}>",
            doc.name
        )));
    }
    match doc.attr("xmlns") {
        Some(ns) if ns == expected_ns => {}
        other => {
            return Err(IsoError::UnexpectedRoot(format!(
                "expected xmlns={expected_ns}, got {other:?}"
            )))
        }
    }
    Ok(doc)
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }
    fn starts_with(&self, s: &str) -> bool {
        self.b[self.pos..].starts_with(s.as_bytes())
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }
    fn skip_misc(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            if self.starts_with("<?") {
                match self.b[self.pos..]
                    .windows(2)
                    .position(|w| w == b"?>")
                {
                    Some(off) => self.pos += off + 2,
                    None => return Err(IsoError::XmlParse("unterminated <? … ?>".into())),
                }
            } else {
                return Ok(());
            }
        }
    }
    fn expect(&mut self, s: &str) -> Result<()> {
        if self.starts_with(s) {
            self.pos += s.len();
            Ok(())
        } else {
            Err(IsoError::XmlParse(format!(
                "expected {s:?} at byte {}",
                self.pos
            )))
        }
    }
    fn read_name(&mut self) -> Result<String> {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.' || c == b':') {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(IsoError::XmlParse(format!(
                "expected element/attribute name at byte {start}"
            )));
        }
        Ok(String::from_utf8_lossy(&self.b[start..self.pos]).into_owned())
    }
    fn parse_element(&mut self) -> Result<Node> {
        self.expect("<")?;
        if self.starts_with("/") || self.starts_with("!") || self.starts_with("?") {
            return Err(IsoError::XmlParse(format!(
                "unexpected markup at byte {}",
                self.pos
            )));
        }
        let name = self.read_name()?;
        let mut attrs = BTreeMap::new();
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'>') => {
                    self.pos += 1;
                    break;
                }
                Some(b'/') => {
                    self.pos += 1;
                    self.expect(">")?;
                    return Ok(Node {
                        name,
                        attrs,
                        children: vec![],
                        text: String::new(),
                    });
                }
                Some(_) => {
                    let aname = self.read_name()?;
                    self.skip_ws();
                    self.expect("=")?;
                    self.skip_ws();
                    self.expect("\"")?;
                    let start = self.pos;
                    while matches!(self.peek(), Some(c) if c != b'"') {
                        self.pos += 1;
                    }
                    let val = unesc(&String::from_utf8_lossy(&self.b[start..self.pos]));
                    self.expect("\"")?;
                    attrs.insert(aname, val);
                }
                None => return Err(IsoError::XmlParse("EOF inside tag".into())),
            }
        }
        let mut children = Vec::new();
        let mut text = String::new();
        loop {
            if self.pos >= self.b.len() {
                return Err(IsoError::XmlParse(format!("EOF inside <{name}>")));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let close = self.read_name()?;
                if close != name {
                    return Err(IsoError::XmlParse(format!(
                        "mismatched close </{close}> for <{name}>"
                    )));
                }
                self.skip_ws();
                self.expect(">")?;
                return Ok(Node {
                    name,
                    attrs,
                    children,
                    text: unesc(&text),
                });
            } else if self.peek() == Some(b'<') {
                children.push(self.parse_element()?);
            } else {
                let start = self.pos;
                while matches!(self.peek(), Some(c) if c != b'<') {
                    self.pos += 1;
                }
                text.push_str(&String::from_utf8_lossy(&self.b[start..self.pos]));
            }
        }
    }
}

/// Closed-subset check applied after parsing the known message roots:
/// every element in the tree must be one the corresponding emitter can
/// produce. Called by the `from_xml` impls via [`enforce_closed_subset`].
fn enforce_closed_subset(node: &Node, allowed: &[&str]) -> Result<()> {
    if !allowed.contains(&node.name.as_str()) {
        return Err(IsoError::UnexpectedElement(
            node.name.clone(),
            "document".to_string(),
        ));
    }
    for c in &node.children {
        enforce_closed_subset(c, allowed)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Wallet mapping — il-wallet-core concepts <-> canonical model.
// Plain-data mirrors (see crate docs on dependency direction). Names and
// scales match il-wallet-core exactly: Rail has 13 variants; Asset carries
// id / rail / decimals / kind (Crypto | FiatRail); JournalEntry postings
// are scaled i128 amounts summing to zero per asset.
// ---------------------------------------------------------------------------

/// Mirror of `il_wallet_core::Rail` (same variant names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletRail {
    Btc,
    Xrp,
    Xlm,
    Xdc,
    Algo,
    Ada,
    Hbar,
    Iota,
    Evm,
    Xmr,
    Circle,
    FedNow,
    Swift,
}

impl WalletRail {
    pub fn name(&self) -> &'static str {
        match self {
            WalletRail::Btc => "BTC",
            WalletRail::Xrp => "XRP",
            WalletRail::Xlm => "XLM",
            WalletRail::Xdc => "XDC",
            WalletRail::Algo => "ALGO",
            WalletRail::Ada => "ADA",
            WalletRail::Hbar => "HBAR",
            WalletRail::Iota => "IOTA",
            WalletRail::Evm => "EVM",
            WalletRail::Xmr => "XMR",
            WalletRail::Circle => "CIRCLE",
            WalletRail::FedNow => "FEDNOW",
            WalletRail::Swift => "SWIFT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletAssetKind {
    Crypto,
    FiatRail,
}

/// Plain-data view of one wallet journal transfer, as an adapter in the
/// wallet service would build it from `il-wallet-core` data: the two
/// postings of a `Transfer` journal entry (debtor = negative posting's
/// account, creditor = positive posting's account), the asset registry
/// row, and the parties that own the accounts. Wallet account ids are
/// internal, so they map to `AccountRef::Other { scheme: "WALLET" }` —
/// they are never dressed up as IBANs they are not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletTransferInput {
    pub journal_entry_id: u64,
    pub created_at: String,
    pub asset_id: String,
    pub rail: WalletRail,
    pub asset_kind: WalletAssetKind,
    pub asset_decimals: u32,
    /// Positive scaled amount, in the asset's own scale.
    pub scaled_amount: i128,
    pub debtor_name: String,
    pub debtor_account_id: String,
    pub creditor_name: String,
    pub creditor_account_id: String,
    pub memo: Option<String>,
}

/// Map a wallet journal transfer to the canonical payment.
///
/// * FedNow / Swift fiat assets (`USD-FEDNOW` / `USD-SWIFT`, 2 dp) map
///   directly to a USD amount at 2 dp.
/// * Circle `USDC` (6 dp) maps to USD at 2 dp only on exact conversion
///   (see crate docs for the justification).
/// * Any other asset/rail is refused with
///   [`IsoError::UnsupportedRailForIso`].
pub fn from_journal_transfer(input: &WalletTransferInput) -> Result<CanonicalPayment> {
    if input.scaled_amount <= 0 {
        return Err(IsoError::InvalidAmount(format!(
            "wallet transfer amount must be positive, got {}",
            input.scaled_amount
        )));
    }
    let (rail_hint, amount) = match (input.rail, input.asset_id.as_str()) {
        (WalletRail::FedNow, "USD-FEDNOW") | (WalletRail::Swift, "USD-SWIFT") => {
            let hint = if input.rail == WalletRail::FedNow {
                RailHint::FedNow
            } else {
                RailHint::Swift
            };
            let a = Amount::new("USD", input.scaled_amount, input.asset_decimals)?
                .rescale_exact(2)?;
            (hint, a)
        }
        (WalletRail::Circle, "USDC") => {
            let a = Amount::new("USD", input.scaled_amount, input.asset_decimals)?
                .rescale_exact(2)?;
            (RailHint::Circle, a)
        }
        _ => {
            return Err(IsoError::UnsupportedRailForIso {
                rail: input.rail.name().to_string(),
                asset: input.asset_id.clone(),
            })
        }
    };
    let wallet_acct = |id: &str| AccountRef::Other {
        id: id.to_string(),
        scheme: "WALLET".to_string(),
    };
    let payment = CanonicalPayment {
        message_id: format!("wallet-entry-{}", input.journal_entry_id),
        created_at: input.created_at.clone(),
        instruction_id: None,
        end_to_end_id: format!("wallet-entry-{}", input.journal_entry_id),
        uetr: None,
        debtor: Party::new(&input.debtor_name, BTreeMap::new())?,
        debtor_account: wallet_acct(&input.debtor_account_id),
        creditor: Party::new(&input.creditor_name, BTreeMap::new())?,
        creditor_account: wallet_acct(&input.creditor_account_id),
        amount,
        purpose: None,
        remittance_info: input.memo.clone(),
        rail_hint: Some(rail_hint),
    };
    payment.validate()?;
    Ok(payment)
}

/// Mirror of the wallet states that genuinely correspond to a payment
/// status: a posted journal transfer, a withdrawal stopped at the rail
/// seam, and a withdrawal confirmed by a rail callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletStatusInput {
    /// Journal entry posted (transfer/withdrawal legs are in the ledger).
    JournalPosted,
    /// `il_wallet_core::WithdrawalState::SeamBlocked` — funds in escrow,
    /// no rail confirmation yet.
    WithdrawalSeamBlocked,
    /// `il_wallet_core::WithdrawalState::Confirmed`.
    WithdrawalConfirmed,
    /// Rejected by validation before any posting (funds moved: no).
    RejectedBeforePosting { reason_code: String },
}

/// Map a wallet state to an ISO payment status. SeamBlocked is honestly
/// `Pending`, never `Accepted`: the ledger moved funds to escrow, but no
/// external settlement has happened.
pub fn to_status(input: &WalletStatusInput) -> PaymentStatus {
    match input {
        WalletStatusInput::JournalPosted | WalletStatusInput::WithdrawalConfirmed => {
            PaymentStatus::Accepted
        }
        WalletStatusInput::WithdrawalSeamBlocked => PaymentStatus::Pending,
        WalletStatusInput::RejectedBeforePosting { reason_code } => PaymentStatus::Rejected {
            reason_code: reason_code.clone(),
        },
    }
}

/// Convenience: the pacs.002 report for a canonical payment in a wallet state.
pub fn pacs002_for_wallet_state(
    message_id: &str,
    created_at: &str,
    payment: &CanonicalPayment,
    state: &WalletStatusInput,
) -> Pacs002 {
    Pacs002::for_payment(message_id, created_at, payment, to_status(state))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Known-valid IBANs (standard published examples) and invalid ones.
    const GB_IBAN: &str = "GB29NWBK60161331926819";
    const DE_IBAN: &str = "DE89370400440532013000";
    const FR_IBAN: &str = "FR1420041010050500013M02606";

    fn party(name: &str) -> Party {
        let mut ids = BTreeMap::new();
        ids.insert("BIC".to_string(), "DEUTDEFF".to_string());
        Party::new(name, ids).unwrap()
    }

    fn sample_payment() -> CanonicalPayment {
        CanonicalPayment {
            message_id: "MSG-2026-001".to_string(),
            created_at: "2026-11-17T10:00:00Z".to_string(),
            instruction_id: Some("INSTR-1".to_string()),
            end_to_end_id: "E2E-12345".to_string(),
            uetr: Some("eb6305c9-1f2a-4b3c-9d4e-5f6a7b8c9d0e".to_string()),
            debtor: party("Alice Example"),
            debtor_account: AccountRef::iban(DE_IBAN).unwrap(),
            creditor: party("Bob Example & Sons <Retail>"),
            creditor_account: AccountRef::iban(GB_IBAN).unwrap(),
            amount: Amount::new("USD", 12_345, 2).unwrap(), // $123.45
            purpose: Some("SUPP".to_string()),
            remittance_info: Some("Invoice 42 & thanks".to_string()),
            rail_hint: None, // not emitted in XML; round-trip compares None.
        }
    }

    #[test]
    fn iban_mod97_valid_and_invalid() {
        for good in [GB_IBAN, DE_IBAN, FR_IBAN] {
            assert_eq!(validate_iban(good).unwrap(), good);
        }
        // Spaced / lowercase presentation forms normalise to the same IBAN.
        assert_eq!(
            validate_iban("gb29 nwbk 6016 1331 9268 19").unwrap(),
            GB_IBAN
        );
        assert_eq!(AccountRef::iban(DE_IBAN).unwrap(), AccountRef::Iban(DE_IBAN.to_string()));
        for bad in [
            "GB29NWBK60161331926818", // check digits off by one
            "DE89370400440532013001", // last digit changed -> mod-97 fails
            "GB29NWBK6016133192681",  // too short for GB (21) but len ok? 21 chars: BBAN truncated -> checksum fails
            "XX29NWBK60161331926819", // checksum computed for GB, not XX
            "GB29NWBK6016133192681!", // non-alphanumeric
            "DE89",                   // far too short
            "",
        ] {
            assert!(validate_iban(bad).is_err(), "should reject {bad:?}");
        }
        // Identifier shape validation rides along with parties.
        assert!(validate_identifier("BIC", "DEUTDEFF").is_ok());
        assert!(validate_identifier("BIC", "DEUTDEFF500").is_ok());
        assert!(validate_identifier("BIC", "deutdeff").is_err());
        assert!(validate_identifier("LEI", "5493006KJTI84DYLSK07").is_ok());
        assert!(validate_identifier("LEI", "5493006KJTI84DYLSK0").is_err());
        assert!(validate_identifier("TAX_ID", "12-3456789").is_ok());
        assert!(validate_identifier("TAX_ID", "").is_err());
    }

    #[test]
    fn pacs008_xml_round_trip() {
        let msg = Pacs008::new(sample_payment()).unwrap();
        let xml = msg.to_xml();
        assert!(xml.contains("urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"));
        assert!(xml.contains("<IntrBkSttlmAmt Ccy=\"USD\">123.45</IntrBkSttlmAmt>"));
        let back = Pacs008::from_xml(&xml).unwrap();
        assert_eq!(back, msg);
        // Whitespace-tolerant: pretty-printed variant parses identically.
        let pretty = xml.replace("><", ">\n  <");
        assert_eq!(Pacs008::from_xml(&pretty).unwrap(), msg);
        // Minimal variant: no optional elements at all.
        let mut minimal = sample_payment();
        minimal.instruction_id = None;
        minimal.uetr = None;
        minimal.purpose = None;
        minimal.remittance_info = None;
        minimal.debtor = Party::new("Alice Example", BTreeMap::new()).unwrap();
        minimal.creditor_account = AccountRef::Other {
            id: "acct-9".to_string(),
            scheme: "WALLET".to_string(),
        };
        let m2 = Pacs008::new(minimal).unwrap();
        assert_eq!(Pacs008::from_xml(&m2.to_xml()).unwrap(), m2);
    }

    #[test]
    fn pacs002_status_round_trip_and_reject_reason() {
        let payment = sample_payment();
        for status in [
            PaymentStatus::Accepted,
            PaymentStatus::Pending,
            PaymentStatus::Rejected {
                reason_code: "AC04".to_string(), // closed account
            },
        ] {
            let report = Pacs002::for_payment(
                "STS-1",
                "2026-11-17T10:05:00Z",
                &payment,
                status.clone(),
            );
            let xml = report.to_xml();
            assert!(xml.contains("urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10"));
            let back = Pacs002::from_xml(&xml).unwrap();
            assert_eq!(back, report);
            assert_eq!(back.status, status);
        }
        let rejected = Pacs002::for_payment(
            "STS-2",
            "2026-11-17T10:06:00Z",
            &payment,
            PaymentStatus::Rejected {
                reason_code: "AM04".to_string(), // insufficient funds
            },
        );
        let xml = rejected.to_xml();
        assert!(xml.contains("<GrpSts>RJCT</GrpSts>"));
        assert!(xml.contains("<Cd>AM04</Cd>"));
        assert_eq!(
            Pacs002::from_xml(&xml).unwrap().status,
            PaymentStatus::Rejected {
                reason_code: "AM04".to_string()
            }
        );
        // RJCT without a reason is a typed error, not a silent default.
        let bare = xml.replace("<StsRsnInf><Rsn><Cd>AM04</Cd></Rsn></StsRsnInf>", "");
        assert!(Pacs002::from_xml(&bare).is_err());
    }

    #[test]
    fn statement_entry_model_round_trip() {
        // Round trip is via the camt.053 statement-entry XML subset
        // implemented by StatementEntry::to_xml / from_xml.
        let entry = StatementEntry {
            statement_id: "STMT-2026-11-17".to_string(),
            entry_id: Some("NTRY-7".to_string()),
            account: AccountRef::iban(DE_IBAN).unwrap(),
            booking_date: "2026-11-17".to_string(),
            amount: Amount::new("USD", 12_345, 2).unwrap(),
            credit_debit: CreditDebit::Credit,
            counterparty: Some(party("Alice Example")),
            counterparty_account: Some(AccountRef::iban(FR_IBAN).unwrap()),
            end_to_end_id: Some("E2E-12345".to_string()),
            remittance_info: Some("Invoice 42 & thanks".to_string()),
        };
        entry.validate().unwrap();
        let xml = entry.to_xml();
        assert!(xml.contains("urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"));
        assert!(xml.contains("<CdtDbtInd>CRDT</CdtDbtInd>"));
        assert_eq!(StatementEntry::from_xml(&xml).unwrap(), entry);
        // Debit with no counterparty details at all.
        let bare = StatementEntry {
            counterparty: None,
            counterparty_account: None,
            end_to_end_id: None,
            remittance_info: None,
            entry_id: None,
            credit_debit: CreditDebit::Debit,
            ..entry.clone()
        };
        assert_eq!(StatementEntry::from_xml(&bare.to_xml()).unwrap(), bare);
    }

    fn wallet_input(rail: WalletRail, asset: &str, kind: WalletAssetKind, decimals: u32, scaled: i128) -> WalletTransferInput {
        WalletTransferInput {
            journal_entry_id: 17,
            created_at: "2026-11-17T10:00:00Z".to_string(),
            asset_id: asset.to_string(),
            rail,
            asset_kind: kind,
            asset_decimals: decimals,
            scaled_amount: scaled,
            debtor_name: "Alice".to_string(),
            debtor_account_id: "alice-main".to_string(),
            creditor_name: "Bob".to_string(),
            creditor_account_id: "bob-main".to_string(),
            memo: Some("rent".to_string()),
        }
    }

    #[test]
    fn wallet_fiat_transfer_maps_to_canonical() {
        for (rail, asset, hint) in [
            (WalletRail::FedNow, "USD-FEDNOW", RailHint::FedNow),
            (WalletRail::Swift, "USD-SWIFT", RailHint::Swift),
        ] {
            let input = wallet_input(rail, asset, WalletAssetKind::FiatRail, 2, 50_000);
            let p = from_journal_transfer(&input).unwrap();
            assert_eq!(p.amount, Amount::new("USD", 50_000, 2).unwrap());
            assert_eq!(p.amount.to_decimal_string(), "500.00");
            assert_eq!(p.rail_hint, Some(hint));
            assert_eq!(p.message_id, "wallet-entry-17");
            assert_eq!(p.end_to_end_id, "wallet-entry-17");
            assert_eq!(
                p.debtor_account,
                AccountRef::Other {
                    id: "alice-main".to_string(),
                    scheme: "WALLET".to_string()
                }
            );
            assert_eq!(p.remittance_info.as_deref(), Some("rent"));
            // And the mapped payment serialises through pacs.008. The rail
            // hint is internal metadata and is not emitted in the XML, so
            // the round-tripped payment carries rail_hint: None.
            let msg = Pacs008::new(p.clone()).unwrap();
            let mut expected = p.clone();
            expected.rail_hint = None;
            assert_eq!(Pacs008::from_xml(&msg.to_xml()).unwrap().payment, expected);
        }
        // Circle USDC maps as USD only when the 6dp -> 2dp step is exact.
        let usdc = wallet_input(WalletRail::Circle, "USDC", WalletAssetKind::Crypto, 6, 1_230_000);
        let p = from_journal_transfer(&usdc).unwrap();
        assert_eq!(p.amount, Amount::new("USD", 123, 2).unwrap());
        assert_eq!(p.rail_hint, Some(RailHint::Circle));
        let sub_cent = wallet_input(WalletRail::Circle, "USDC", WalletAssetKind::Crypto, 6, 1_230_001);
        assert!(matches!(
            from_journal_transfer(&sub_cent),
            Err(IsoError::AmountNotExactlyRepresentable { .. })
        ));
        // Status mapping: seam-blocked is Pending, never Accepted.
        let payment = from_journal_transfer(&wallet_input(
            WalletRail::FedNow,
            "USD-FEDNOW",
            WalletAssetKind::FiatRail,
            2,
            100,
        ))
        .unwrap();
        assert_eq!(to_status(&WalletStatusInput::JournalPosted), PaymentStatus::Accepted);
        assert_eq!(to_status(&WalletStatusInput::WithdrawalSeamBlocked), PaymentStatus::Pending);
        assert_eq!(to_status(&WalletStatusInput::WithdrawalConfirmed), PaymentStatus::Accepted);
        let report = pacs002_for_wallet_state(
            "STS-W",
            "2026-11-17T11:00:00Z",
            &payment,
            &WalletStatusInput::WithdrawalSeamBlocked,
        );
        assert_eq!(report.status, PaymentStatus::Pending);
        assert_eq!(Pacs002::from_xml(&report.to_xml()).unwrap(), report);
    }

    #[test]
    fn crypto_asset_iso_mapping_refused_typed() {
        for (rail, asset, decimals) in [
            (WalletRail::Btc, "BTC", 8),
            (WalletRail::Evm, "ETH", 18),
            (WalletRail::Xmr, "XMR", 12),
            (WalletRail::Xrp, "XRP", 6),
        ] {
            let input = wallet_input(rail, asset, WalletAssetKind::Crypto, decimals, 100_000);
            let err = from_journal_transfer(&input).unwrap_err();
            assert_eq!(
                err,
                IsoError::UnsupportedRailForIso {
                    rail: rail.name().to_string(),
                    asset: asset.to_string()
                }
            );
        }
        // A fiat-named asset on the wrong rail is also refused, not guessed.
        let mismatched = wallet_input(WalletRail::Btc, "USD-FEDNOW", WalletAssetKind::FiatRail, 2, 100);
        assert!(matches!(
            from_journal_transfer(&mismatched),
            Err(IsoError::UnsupportedRailForIso { .. })
        ));
    }

    #[test]
    fn xml_parser_rejects_unexpected_structure() {
        let xml = Pacs008::new(sample_payment()).unwrap().to_xml();
        // Unknown element injected into the transaction.
        let injected = xml.replace(
            "</CdtTrfTxInf>",
            "<HackerEl>boom</HackerEl></CdtTrfTxInf>",
        );
        assert!(matches!(
            Pacs008::from_xml(&injected),
            Err(IsoError::UnexpectedElement(_, _))
        ));
        // Wrong namespace / wrong message family.
        let wrong_ns = xml.replace(PACS008_NS, PACS002_NS);
        assert!(Pacs008::from_xml(&wrong_ns).is_err());
        assert!(Pacs002::from_xml(&xml).is_err());
        // Missing required element.
        let missing = xml.replace("<EndToEndId>E2E-12345</EndToEndId>", "");
        assert!(matches!(
            Pacs008::from_xml(&missing),
            Err(IsoError::MissingElement(_, _))
        ));
        // Mismatched tags and truncated input are typed parse errors.
        let mismatched = xml.replace("</GrpHdr>", "</GrpHdx>");
        assert!(Pacs008::from_xml(&mismatched).is_err());
        assert!(Pacs008::from_xml(&xml[..xml.len() / 2]).is_err());
        assert!(Pacs008::from_xml("not xml at all").is_err());
        assert!(Pacs008::from_xml("").is_err());
    }

    #[test]
    fn amount_scale_conversion_exact() {
        // 2dp USD through the whole model without drift.
        let a = Amount::new("USD", 1_234, 2).unwrap();
        assert_eq!(a.to_decimal_string(), "12.34");
        assert_eq!(Amount::parse_decimal("USD", "12.34", 2).unwrap(), a);
        assert_eq!(Amount::parse_decimal("USD", &a.to_decimal_string(), 2).unwrap(), a);
        // Through pacs.008 XML and back, the scaled value is bit-identical.
        let mut p = sample_payment();
        p.amount = a.clone();
        let back = Pacs008::from_xml(&Pacs008::new(p).unwrap().to_xml()).unwrap();
        assert_eq!(back.payment.amount.scaled_value, 1_234);
        assert_eq!(back.payment.amount.decimals, 2);
        // Rescaling: exact up and down, inexact down refused.
        let up = a.rescale_exact(6).unwrap();
        assert_eq!(up.scaled_value, 12_340_000);
        assert_eq!(up.rescale_exact(2).unwrap(), a);
        let cents_odd = Amount::new("USD", 1_235, 2).unwrap();
        assert!(cents_odd.rescale_exact(0).is_err());
        assert_eq!(
            Amount::new("USD", 1_200, 2).unwrap().rescale_exact(0).unwrap().scaled_value,
            12
        );
        // Large values stay exact in i128 (no float anywhere).
        let big = Amount::new("USD", 123_456_789_012_345_678, 2).unwrap();
        assert_eq!(
            Amount::parse_decimal("USD", &big.to_decimal_string(), 2).unwrap(),
            big
        );
        // Over-precision input is refused, never rounded.
        assert!(Amount::parse_decimal("USD", "1.001", 2).is_err());
        assert!(Amount::new("usd", 1, 2).is_err());
        assert!(Amount::new("USDD", 1, 2).is_err());
    }
}
