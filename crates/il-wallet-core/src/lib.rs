//! `il-wallet-core` — multi-asset account / double-entry ledger core for
//! Interstitium Wallet. Spec §2.10 W-1..W-43 (G-W1); this crate claims only
//! the ledger-core slice (see the per-row accounting in the lane report).
//!
//! # Honesty pattern (hard money rules)
//!
//! No real funds, no network, no chain/RPC calls, no purchases. Everything
//! here is ledger mathematics over this workspace's own types. A transfer is
//! a ledger state transition, never a broadcast. Anything that would leave
//! the ledger (a withdrawal to an external address) stops at a typed seam
//! state ([`WithdrawalState::SeamBlocked`]) — exactly like the carrier
//! adapters in `il-carrier-core` — and can only move on through a
//! rail-confirmation callback that no production code in this workspace
//! calls, because no rail client exists. Deposits likewise enter only via
//! the [`Ledger::confirm_deposit`] seam function; no chain watching exists
//! or is claimed.
//!
//! # Rail reality
//!
//! 7 of the 13 crates under `crates/wallet-rails/` are 3-line placeholder
//! scaffolds: they declare **no types, no decimal scales, and no address
//! formats** (verified by reading every `rail-*/src/lib.rs` in this tree).
//! `il-iso20022` is likewise a 3-line stub. Therefore every asset and scale
//! in this crate is modelled **in the core** (documented per rail in
//! [`Rail`]), not imported from the rail crates. The exceptions are
//! `rail-btc`, which now carries a complete Bitcoin address codec: BTC
//! address validation in [`validate_address_for_rail`] is delegated to
//! `rail_btc::classify` (full checksum / version / program validation)
//! plus a mainnet-only policy layer documented at the `Rail::Btc` arm;
//! `rail-evm`, which now carries a complete EVM address codec: EVM
//! address validation in [`validate_address_for_rail`] is delegated to
//! `rail_evm::classify` (full EIP-55 checksum validation) plus a
//! checksum-state policy layer documented at the `Rail::Evm` arm (Circle
//! shares that arm, so Circle addresses get full validation too); and
//! `rail-xlm`, which now carries a complete Stellar StrKey codec: XLM
//! address validation in [`validate_address_for_rail`] is delegated to
//! `rail_xlm::classify` (full StrKey validation: Base32 charset, version
//! byte, and CRC16-XModem checksum) with no extra core policy layer —
//! StrKey has no network dimension and no checksum-state gradation, as
//! documented at the `Rail::Xlm` arm; and `rail-xrp`, which now carries
//! a complete XRP classic / X-address codec: XRP address validation in
//! [`validate_address_for_rail`] is delegated to `rail_xrp::classify`
//! (full Ripple-alphabet Base58Check validation: charset, decoded
//! length, version / prefix bytes, and double-SHA256 checksum) plus a
//! classic-only / mainnet-only policy layer documented at the
//! `Rail::Xrp` arm; and `rail-algo`, which now carries a complete
//! Algorand address codec: ALGO address validation in
//! [`validate_address_for_rail`] is delegated to `rail_algo::classify`
//! (full Base32 / SHA-512/256 checksum validation: charset, decoded
//! length, and checksum) with no extra core policy layer — Algorand
//! addresses carry no network marker (single form), as documented at
//! the `Rail::Algo` arm; and `rail-ada`, which now carries a complete
//! Cardano Shelley address codec: ADA address validation in
//! [`validate_address_for_rail`] is delegated to `rail_ada::classify`
//! (full Bech32 checksum, header, payload-length, and HRP consistency
//! validation) plus a mainnet-only / payment-only policy layer
//! documented at the `Rail::Ada` arm; and `rail-xdc`, which now carries
//! a complete XDC address codec: XDC address validation in
//! [`validate_address_for_rail`] is delegated to `rail_xdc::classify`
//! (full EIP-55 checksum validation over the bare hex, with the
//! presented form and checksum state typed) plus a native-form-only
//! policy layer and a checksum-state policy layer documented at the
//! `Rail::Xdc` arm; and `rail-hbar`, which now carries a complete
//! Hedera account-ID codec: HBAR address validation in
//! [`validate_address_for_rail`] is delegated to `rail_hbar::classify`
//! (full dotted-form, HIP-15 checksum, and solidified-form validation)
//! plus a mainnet-default / solidified-accept / alias-reject policy
//! layer documented at the `Rail::Hbar` arm; and `rail-iota`, which
//! now carries a complete IOTA address codec: IOTA address
//! validation in [`validate_address_for_rail`] is delegated to
//! `rail_iota::classify` (full Bech32 checksum, HRP, payload-length,
//! and address-type validation, plus the hex form) plus a
//! mainnet-only / alias-and-NFT-accept / hex-accept policy layer
//! documented at the `Rail::Iota` arm; and `rail-xmr`, which now
//! carries a complete Monero address codec: XMR address
//! validation in [`validate_address_for_rail`] is delegated to
//! `rail_xmr::classify` (full block-Base58, decoded-length,
//! network-byte, and Keccak-256 checksum validation) plus a
//! mainnet-only / integrated-reject / subaddress-accept policy
//! layer documented at the `Rail::Xmr` arm; and `rail-fednow`, which
//! now carries a complete FedNow destination codec: FedNow
//! destination validation in [`validate_address_for_rail`] is
//! delegated to `rail_fednow::classify_destination_colon_form`
//! (full ABA routing-number validation — 9-digit length, digit
//! charset, prefix classes, and the 3-7-1 checksum — plus the
//! account shape rules) plus the policy layers documented at the
//! `Rail::FedNow` arm (all codec-Valid prefix classes accepted as
//! destinations, including 00 government; address validation
//! independent of partner capability); and `rail-swift`, which
//! now carries a complete SWIFT destination codec: Swift
//! destination validation in [`validate_address_for_rail`] is
//! delegated to `rail_swift::classify_destination_colon_form`
//! (the `<BIC>:<IBAN>` pair) and
//! `rail_swift::classify_destination_iban_only` (the IBAN-only
//! form) — full BIC (ISO 9362) validation with per-position
//! typed reasons, and full IBAN (ISO 13616) validation:
//! structure, the codec's 31-country length table, and the
//! ISO 7064 MOD 97-10 checksum — plus the policy layers
//! documented at the `Rail::Swift` arm (pair form ACCEPTED as an
//! expansion; BIC-only REJECTED as not-a-destination, a change
//! to the pre-wiring shape rule's accepted set; address
//! validation independent of partner capability). BTC, EVM,
//! Circle, XLM, XRP, ALGO, ADA, XDC, HBAR, IOTA, XMR, FedNow,
//! and Swift now get full validation; validation is fully
//! codec-backed for every rail — no rail remains a shape-only
//! check modelled in the core.
//!
//! # Integer scaling (no floats for money)
//!
//! Amounts are signed `i128` **scaled integers**: the stored integer is the
//! human amount multiplied by `10^decimals`, where `decimals` is per-asset
//! (BTC 8 = satoshis, USD fiat rails 2 = cents, ETH 18, XMR 12, …). No
//! floating point is used anywhere for money. [`Ledger::parse_amount`] /
//! [`Ledger::format_amount`] convert decimal strings ↔ scaled integers
//! exactly; input with more fractional digits than the asset supports is a
//! typed [`WalletError::OverPrecision`] error, never silent rounding.
//! `i128` is chosen so even 18-decimal assets have ~20 integer digits of
//! headroom before overflow; all arithmetic is checked.

use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Rails
// ---------------------------------------------------------------------------

/// One of the 13 wallet rails (the `rail-*` crates). The rail crates are
/// scaffolds (the rail-btc, rail-evm, rail-xlm, rail-xrp, rail-algo,
/// rail-ada, rail-xdc, rail-hbar, rail-iota, and rail-xmr address codecs and the rail-fednow and rail-swift destination codecs excepted), so the descriptive
/// data below is modelled here in the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rail {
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

impl Rail {
    pub fn all() -> [Rail; 13] {
        [
            Rail::Btc,
            Rail::Xrp,
            Rail::Xlm,
            Rail::Xdc,
            Rail::Algo,
            Rail::Ada,
            Rail::Hbar,
            Rail::Iota,
            Rail::Evm,
            Rail::Xmr,
            Rail::Circle,
            Rail::FedNow,
            Rail::Swift,
        ]
    }
    /// The scaffold crate that will one day own this rail's adapter.
    pub fn crate_name(self) -> &'static str {
        match self {
            Rail::Btc => "rail-btc",
            Rail::Xrp => "rail-xrp",
            Rail::Xlm => "rail-xlm",
            Rail::Xdc => "rail-xdc",
            Rail::Algo => "rail-algo",
            Rail::Ada => "rail-ada",
            Rail::Hbar => "rail-hbar",
            Rail::Iota => "rail-iota",
            Rail::Evm => "rail-evm",
            Rail::Xmr => "rail-xmr",
            Rail::Circle => "rail-circle",
            Rail::FedNow => "rail-fednow",
            Rail::Swift => "rail-swift",
        }
    }
    /// Spec access class, from §2.10 / the rail crate doc comments.
    pub fn access_class(self) -> &'static str {
        match self {
            Rail::Circle => "PUBLIC API (W-11)",
            Rail::FedNow => "FI-PARTNER (W-12)",
            Rail::Swift => "BANK-PARTNER (W-13)",
            Rail::Xmr => "owner-named privacy rail, NOT ISO 20022 (W-8)",
            _ => "self-custodial chain adapter (W-7/W-9)",
        }
    }
}

impl fmt::Display for Rail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            self.crate_name().trim_start_matches("rail-").to_uppercase()
        )
    }
}

// ---------------------------------------------------------------------------
// Assets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssetKind {
    Crypto,
    FiatRail,
}

/// An asset in the registry. `decimals` is the asset's own scale (the number
/// of fractional decimal digits in one whole unit), taken from the chain /
/// rail's native smallest-unit definition — modelled here because the rail
/// crates declare none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub rail: Rail,
    pub decimals: u32,
    pub kind: AssetKind,
}

impl Asset {
    fn new(id: &str, rail: Rail, decimals: u32, kind: AssetKind) -> Self {
        Asset {
            id: id.to_string(),
            rail,
            decimals,
            kind,
        }
    }
}

/// The default asset registry, built from the rails' native scales:
/// BTC 8 (satoshi), XRP 6 (drops), XLM 7 (stroops), XDC 18, ALGO 6
/// (microAlgo), ADA 6 (lovelace), HBAR 8 (tinybar), IOTA 6, ETH 18 (wei),
/// XMR 12 (piconero), USDC 6 (Circle), USD fiat rails 2 (cents).
pub fn default_assets() -> Vec<Asset> {
    use AssetKind::{Crypto, FiatRail};
    vec![
        Asset::new("BTC", Rail::Btc, 8, Crypto),
        Asset::new("XRP", Rail::Xrp, 6, Crypto),
        Asset::new("XLM", Rail::Xlm, 7, Crypto),
        Asset::new("XDC", Rail::Xdc, 18, Crypto),
        Asset::new("ALGO", Rail::Algo, 6, Crypto),
        Asset::new("ADA", Rail::Ada, 6, Crypto),
        Asset::new("HBAR", Rail::Hbar, 8, Crypto),
        Asset::new("IOTA", Rail::Iota, 6, Crypto),
        Asset::new("ETH", Rail::Evm, 18, Crypto),
        Asset::new("XMR", Rail::Xmr, 12, Crypto),
        Asset::new("USDC", Rail::Circle, 6, Crypto),
        Asset::new("USD-FEDNOW", Rail::FedNow, 2, FiatRail),
        Asset::new("USD-SWIFT", Rail::Swift, 2, FiatRail),
    ]
}

// ---------------------------------------------------------------------------
// Accounts, journal, withdrawals
// ---------------------------------------------------------------------------

pub const EXTERNAL_ACCOUNT: &str = "system:external";
pub const FEE_ACCOUNT: &str = "system:fees";
pub const SYSTEM_OWNER: &str = "system";

/// Per-rail escrow account id used by the withdrawal seam.
pub fn escrow_account(rail: Rail) -> String {
    format!(
        "system:escrow:{}",
        rail.crate_name().trim_start_matches("rail-")
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub owner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Deposit,
    WithdrawalRequested,
    Transfer,
    Fee,
    Adjustment,
}

/// One signed leg of a journal entry. `amount` is a scaled integer (see the
/// crate docs); negative = funds leave `account`, positive = funds arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posting {
    pub account: String,
    pub asset: String,
    pub amount: i128,
}

impl Posting {
    pub fn new(account: &str, asset: &str, amount: i128) -> Self {
        Posting {
            account: account.to_string(),
            asset: asset.to_string(),
            amount,
        }
    }
}

/// A double-entry journal entry. Invariant, enforced on append: for every
/// asset, the postings sum to exactly zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub id: u64,
    /// Caller-supplied logical timestamp (no wall-clock / network time here).
    pub at: u64,
    pub postings: Vec<Posting>,
    pub memo: String,
    pub kind: EntryKind,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WithdrawalState {
    Requested,
    SeamBlocked,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub id: String,
    pub account: String,
    pub asset: String,
    /// Scaled integer amount.
    pub amount: i128,
    pub destination: String,
    pub state: WithdrawalState,
    /// Why the withdrawal is stopped at the seam (set while SeamBlocked).
    pub seam_reason: Option<String>,
    /// Journal entry that moved funds into escrow.
    pub entry_id: u64,
    /// Rail reference supplied by the confirmation callback, once confirmed.
    pub rail_reference: Option<String>,
}

/// The rail-confirmation callback seam. In production a rail adapter would
/// implement this after a real external settlement; no such adapter exists
/// in this workspace, so production withdrawals never get one. Tests drive
/// the seam with a double implementing this trait.
pub trait RailConfirmation {
    fn confirm(&self, withdrawal: &Withdrawal) -> std::result::Result<String, String>;
}

// ---------------------------------------------------------------------------
// Errors — typed, and (per W-43's spirit at core level) each states whether
// funds moved: every error here is raised *before* any journal mutation, so
// funds_moved is always `No` for a returned error.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    UnbalancedEntry {
        asset: String,
        sum: i128,
    },
    EmptyPostings,
    ZeroPosting {
        account: String,
        asset: String,
    },
    UnknownAsset {
        asset: String,
    },
    UnknownAccount {
        account: String,
    },
    DuplicateAccount {
        account: String,
    },
    DuplicateAsset {
        asset: String,
    },
    SameAccountTransfer,
    InvalidAmount {
        input: String,
        reason: String,
    },
    OverPrecision {
        asset: String,
        decimals: u32,
        input: String,
    },
    NonPositiveAmount {
        amount: i128,
    },
    InsufficientFunds {
        account: String,
        asset: String,
        available: i128,
        requested: i128,
    },
    InvalidAddress {
        asset: String,
        reason: String,
    },
    UnknownWithdrawal {
        id: String,
    },
    WithdrawalNotBlocked {
        id: String,
        state: WithdrawalState,
    },
    AmountOverflow,
}

impl WalletError {
    /// W-43 core-level field: did funds move? Errors are pre-append, so no.
    pub fn funds_moved(&self) -> &'static str {
        "no"
    }
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalletError::UnbalancedEntry { asset, sum } =>
                write!(f, "journal entry unbalanced for {asset}: postings sum to {sum}, not 0 (funds moved: no)"),
            WalletError::EmptyPostings => write!(f, "journal entry has no postings (funds moved: no)"),
            WalletError::ZeroPosting { account, asset } =>
                write!(f, "zero posting for {account}/{asset} (funds moved: no)"),
            WalletError::UnknownAsset { asset } => write!(f, "unknown asset {asset} (funds moved: no)"),
            WalletError::UnknownAccount { account } => write!(f, "unknown account {account} (funds moved: no)"),
            WalletError::DuplicateAccount { account } => write!(f, "account {account} already exists"),
            WalletError::DuplicateAsset { asset } => write!(f, "asset {asset} already registered"),
            WalletError::SameAccountTransfer => write!(f, "transfer source and destination are the same account (funds moved: no)"),
            WalletError::InvalidAmount { input, reason } =>
                write!(f, "invalid amount {input:?}: {reason} (funds moved: no)"),
            WalletError::OverPrecision { asset, decimals, input } =>
                write!(f, "amount {input:?} has more than {decimals} fractional digits for {asset}; refusing to round (funds moved: no)"),
            WalletError::NonPositiveAmount { amount } =>
                write!(f, "amount must be positive, got {amount} (funds moved: no)"),
            WalletError::InsufficientFunds { account, asset, available, requested } =>
                write!(f, "insufficient funds in {account} for {asset}: available {available}, requested {requested} (funds moved: no)"),
            WalletError::InvalidAddress { asset, reason } =>
                write!(f, "invalid address for {asset}: {reason} (funds moved: no)"),
            WalletError::UnknownWithdrawal { id } => write!(f, "unknown withdrawal {id}"),
            WalletError::WithdrawalNotBlocked { id, state } =>
                write!(f, "withdrawal {id} is in state {state:?}, not SeamBlocked/Requested"),
            WalletError::AmountOverflow => write!(f, "amount arithmetic overflowed i128 scaled range (funds moved: no)"),
        }
    }
}
impl std::error::Error for WalletError {}

pub type Result<T> = std::result::Result<T, WalletError>;

// ---------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Ledger {
    assets: BTreeMap<String, Asset>,
    accounts: BTreeMap<String, Account>,
    journal: Vec<JournalEntry>,
    /// Cached balances derived from the journal; cross-checked against
    /// [`Ledger::replay_balances`] by tests and [`Ledger::snapshot_matches_replay`].
    snapshot: BTreeMap<(String, String), i128>,
    idempotency: BTreeMap<String, u64>,
    withdrawals: BTreeMap<String, Withdrawal>,
    next_entry_id: u64,
    next_withdrawal_seq: u64,
}

impl Ledger {
    /// A ledger with the default asset registry and the system accounts
    /// (external, fees, and one escrow account per rail).
    pub fn new() -> Self {
        let mut l = Ledger::default();
        for a in default_assets() {
            l.assets.insert(a.id.clone(), a);
        }
        for id in [EXTERNAL_ACCOUNT.to_string(), FEE_ACCOUNT.to_string()]
            .into_iter()
            .chain(Rail::all().iter().map(|r| escrow_account(*r)))
        {
            l.accounts.insert(
                id.clone(),
                Account {
                    id,
                    owner: SYSTEM_OWNER.to_string(),
                },
            );
        }
        l
    }

    // -- registry / accounts ------------------------------------------------

    pub fn register_asset(&mut self, asset: Asset) -> Result<()> {
        if self.assets.contains_key(&asset.id) {
            return Err(WalletError::DuplicateAsset { asset: asset.id });
        }
        self.assets.insert(asset.id.clone(), asset);
        Ok(())
    }

    pub fn asset(&self, id: &str) -> Result<&Asset> {
        self.assets
            .get(id)
            .ok_or_else(|| WalletError::UnknownAsset {
                asset: id.to_string(),
            })
    }
    pub fn assets(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    pub fn create_account(&mut self, id: &str, owner: &str) -> Result<Account> {
        if self.accounts.contains_key(id) {
            return Err(WalletError::DuplicateAccount {
                account: id.to_string(),
            });
        }
        let acct = Account {
            id: id.to_string(),
            owner: owner.to_string(),
        };
        self.accounts.insert(id.to_string(), acct.clone());
        Ok(acct)
    }

    pub fn account(&self, id: &str) -> Result<&Account> {
        self.accounts
            .get(id)
            .ok_or_else(|| WalletError::UnknownAccount {
                account: id.to_string(),
            })
    }

    /// `Account { id, owner, asset_balances }` view: balances are the cached
    /// snapshot for this account (derived from the journal; see replay).
    pub fn asset_balances(&self, account: &str) -> BTreeMap<String, i128> {
        self.snapshot
            .iter()
            .filter(|((a, _), _)| a == account)
            .map(|((_, asset), amt)| (asset.clone(), *amt))
            .collect()
    }

    // -- amount parse / format ----------------------------------------------

    fn scale(decimals: u32) -> Result<i128> {
        10i128
            .checked_pow(decimals)
            .ok_or(WalletError::AmountOverflow)
    }

    /// Exact decimal-string → scaled-integer conversion for `asset`.
    /// Accepts an optional leading `-`, digits, and at most one `.`.
    /// More fractional digits than the asset's decimals → OverPrecision.
    pub fn parse_amount(&self, asset: &str, input: &str) -> Result<i128> {
        let a = self.asset(asset)?;
        let s = input.trim();
        let invalid = |reason: &str| WalletError::InvalidAmount {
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
        if frac_part.len() > a.decimals as usize {
            return Err(WalletError::OverPrecision {
                asset: a.id.clone(),
                decimals: a.decimals,
                input: input.to_string(),
            });
        }
        let scale = Self::scale(a.decimals)?;
        let int_val: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse::<i128>()
                .map_err(|_| WalletError::AmountOverflow)?
        };
        let mut frac_padded = frac_part.to_string();
        while frac_padded.len() < a.decimals as usize {
            frac_padded.push('0');
        }
        let frac_val: i128 = if frac_padded.is_empty() {
            0
        } else {
            frac_padded
                .parse::<i128>()
                .map_err(|_| WalletError::AmountOverflow)?
        };
        let v = int_val
            .checked_mul(scale)
            .and_then(|x| x.checked_add(frac_val))
            .ok_or(WalletError::AmountOverflow)?;
        Ok(if neg { -v } else { v })
    }

    /// Scaled-integer → canonical decimal string with exactly `decimals`
    /// fractional digits (trailing zeros preserved, so the round trip
    /// parse∘format is the identity on scaled integers).
    pub fn format_amount(&self, asset: &str, scaled: i128) -> Result<String> {
        let a = self.asset(asset)?;
        if a.decimals == 0 {
            return Ok(scaled.to_string());
        }
        let scale = Self::scale(a.decimals)?;
        let sign = if scaled < 0 { "-" } else { "" };
        let abs = scaled.checked_abs().ok_or(WalletError::AmountOverflow)?;
        Ok(format!(
            "{}{}.{:0width$}",
            sign,
            abs / scale,
            abs % scale,
            width = a.decimals as usize
        ))
    }

    // -- journal --------------------------------------------------------------

    pub fn journal(&self) -> &[JournalEntry] {
        &self.journal
    }
    pub fn entry(&self, id: u64) -> Option<&JournalEntry> {
        self.journal.iter().find(|e| e.id == id)
    }

    /// Append a journal entry, enforcing the double-entry invariant
    /// (Σ postings per asset == 0), known accounts/assets, and no zero
    /// postings. On any error the journal and snapshot are untouched.
    /// A repeated `idempotency_key` returns the original entry unchanged.
    pub fn append_entry(
        &mut self,
        at: u64,
        kind: EntryKind,
        postings: Vec<Posting>,
        memo: impl Into<String>,
        idempotency_key: Option<String>,
    ) -> Result<JournalEntry> {
        if let Some(key) = &idempotency_key {
            if let Some(prev_id) = self.idempotency.get(key) {
                return Ok(self
                    .entry(*prev_id)
                    .expect("idempotency index points at a journal entry")
                    .clone());
            }
        }
        if postings.is_empty() {
            return Err(WalletError::EmptyPostings);
        }
        let mut sums: BTreeMap<String, i128> = BTreeMap::new();
        for p in &postings {
            self.account(&p.account)?;
            self.asset(&p.asset)?;
            if p.amount == 0 {
                return Err(WalletError::ZeroPosting {
                    account: p.account.clone(),
                    asset: p.asset.clone(),
                });
            }
            let s = sums.entry(p.asset.clone()).or_insert(0);
            *s = s.checked_add(p.amount).ok_or(WalletError::AmountOverflow)?;
        }
        for (asset, sum) in sums {
            if sum != 0 {
                return Err(WalletError::UnbalancedEntry { asset, sum });
            }
        }
        // All validation passed; only now mutate.
        self.next_entry_id += 1;
        let entry = JournalEntry {
            id: self.next_entry_id,
            at,
            postings,
            memo: memo.into(),
            kind,
            idempotency_key,
        };
        for p in &entry.postings {
            let v = self
                .snapshot
                .entry((p.account.clone(), p.asset.clone()))
                .or_insert(0);
            *v = v.checked_add(p.amount).ok_or(WalletError::AmountOverflow)?;
        }
        if let Some(key) = &entry.idempotency_key {
            self.idempotency.insert(key.clone(), entry.id);
        }
        self.journal.push(entry.clone());
        Ok(entry)
    }

    /// Balances recomputed by replaying the whole journal from scratch.
    pub fn replay_balances(&self) -> BTreeMap<(String, String), i128> {
        let mut out: BTreeMap<(String, String), i128> = BTreeMap::new();
        for e in &self.journal {
            for p in &e.postings {
                *out.entry((p.account.clone(), p.asset.clone())).or_insert(0) += p.amount;
            }
        }
        out
    }

    pub fn snapshot_matches_replay(&self) -> bool {
        let drop_zeros = |m: &BTreeMap<(String, String), i128>| {
            m.iter()
                .filter(|(_, v)| **v != 0)
                .map(|(k, v)| (k.clone(), *v))
                .collect::<BTreeMap<_, _>>()
        };
        drop_zeros(&self.snapshot) == drop_zeros(&self.replay_balances())
    }

    pub fn balance(&self, account: &str, asset: &str) -> i128 {
        self.snapshot
            .get(&(account.to_string(), asset.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn require_positive(amount: i128) -> Result<()> {
        if amount <= 0 {
            return Err(WalletError::NonPositiveAmount { amount });
        }
        Ok(())
    }

    fn require_funds(&self, account: &str, asset: &str, amount: i128) -> Result<()> {
        let available = self.balance(account, asset);
        if available < amount {
            return Err(WalletError::InsufficientFunds {
                account: account.to_string(),
                asset: asset.to_string(),
                available,
                requested: amount,
            });
        }
        Ok(())
    }

    // -- movements ------------------------------------------------------------

    /// Internal transfer between two accounts (same or different owners).
    /// Atomic: every validation runs before the single append, so a failure
    /// leaves the journal untouched.
    pub fn transfer(
        &mut self,
        at: u64,
        from: &str,
        to: &str,
        asset: &str,
        amount: i128,
        memo: impl Into<String>,
        idempotency_key: Option<String>,
    ) -> Result<JournalEntry> {
        if let Some(key) = &idempotency_key {
            if let Some(prev_id) = self.idempotency.get(key) {
                return Ok(self.entry(*prev_id).expect("idempotency index").clone());
            }
        }
        Self::require_positive(amount)?;
        if from == to {
            return Err(WalletError::SameAccountTransfer);
        }
        self.account(from)?;
        self.account(to)?;
        self.asset(asset)?;
        self.require_funds(from, asset, amount)?;
        self.append_entry(
            at,
            EntryKind::Transfer,
            vec![
                Posting::new(from, asset, -amount),
                Posting::new(to, asset, amount),
            ],
            memo,
            idempotency_key,
        )
    }

    /// Transfer plus an explicit fee posting to [`FEE_ACCOUNT`]: the sender
    /// pays `amount + fee`, the receiver gets `amount`, fees get `fee`.
    /// A zero fee degrades to a plain transfer.
    pub fn transfer_with_fee(
        &mut self,
        at: u64,
        from: &str,
        to: &str,
        asset: &str,
        amount: i128,
        fee: i128,
        memo: impl Into<String>,
        idempotency_key: Option<String>,
    ) -> Result<JournalEntry> {
        if fee < 0 {
            return Err(WalletError::NonPositiveAmount { amount: fee });
        }
        if fee == 0 {
            return self.transfer(at, from, to, asset, amount, memo, idempotency_key);
        }
        if let Some(key) = &idempotency_key {
            if let Some(prev_id) = self.idempotency.get(key) {
                return Ok(self.entry(*prev_id).expect("idempotency index").clone());
            }
        }
        Self::require_positive(amount)?;
        if from == to {
            return Err(WalletError::SameAccountTransfer);
        }
        self.account(from)?;
        self.account(to)?;
        self.asset(asset)?;
        let total = amount.checked_add(fee).ok_or(WalletError::AmountOverflow)?;
        self.require_funds(from, asset, total)?;
        self.append_entry(
            at,
            EntryKind::Fee,
            vec![
                Posting::new(from, asset, -total),
                Posting::new(to, asset, amount),
                Posting::new(FEE_ACCOUNT, asset, fee),
            ],
            memo,
            idempotency_key,
        )
    }

    /// Deposit seam: the *only* way external funds enter the ledger. In
    /// production a rail adapter would call this after observing a real
    /// deposit; no chain watcher exists in this workspace, so tests drive
    /// this function directly. Funds come from [`EXTERNAL_ACCOUNT`], which
    /// represents the outside world and may go negative.
    pub fn confirm_deposit(
        &mut self,
        at: u64,
        account: &str,
        asset: &str,
        amount: i128,
        memo: impl Into<String>,
        idempotency_key: Option<String>,
    ) -> Result<JournalEntry> {
        Self::require_positive(amount)?;
        self.account(account)?;
        self.asset(asset)?;
        self.append_entry(
            at,
            EntryKind::Deposit,
            vec![
                Posting::new(EXTERNAL_ACCOUNT, asset, -amount),
                Posting::new(account, asset, amount),
            ],
            memo,
            idempotency_key,
        )
    }

    /// Withdrawal seam, step 1: validate the destination address (full
    /// validation for BTC via rail-btc, for EVM/Circle via rail-evm, for
    /// XLM via rail-xlm, for XRP via rail-xrp, for ALGO via rail-algo,
    /// for ADA via rail-ada, for XDC via rail-xdc, for HBAR via
    /// rail-hbar, for IOTA via rail-iota, for XMR via rail-xmr, and
    /// for FedNow via rail-fednow, and for Swift via rail-swift),
    /// check funds, move `amount` into the per-rail escrow account, and
    /// record the withdrawal as [`WithdrawalState::SeamBlocked`] — there is
    /// no rail client in this crate, so nothing is broadcast and nothing is
    /// confirmed. The funds stay in escrow, visible in the ledger.
    pub fn request_withdrawal(
        &mut self,
        at: u64,
        account: &str,
        asset: &str,
        amount: i128,
        destination: &str,
        idempotency_key: Option<String>,
    ) -> Result<Withdrawal> {
        if let Some(key) = &idempotency_key {
            if let Some(w) = self.withdrawals.values().find(|w| {
                self.entry(w.entry_id)
                    .and_then(|e| e.idempotency_key.as_deref())
                    == Some(key.as_str())
            }) {
                return Ok(w.clone());
            }
        }
        Self::require_positive(amount)?;
        self.account(account)?;
        let a = self.asset(asset)?.clone();
        validate_address_for_rail(a.rail, asset, destination)?;
        self.require_funds(account, asset, amount)?;
        let escrow = escrow_account(a.rail);
        let entry = self.append_entry(
            at,
            EntryKind::WithdrawalRequested,
            vec![
                Posting::new(account, asset, -amount),
                Posting::new(&escrow, asset, amount),
            ],
            format!("withdrawal to {destination}"),
            idempotency_key,
        )?;
        self.next_withdrawal_seq += 1;
        let w = Withdrawal {
            id: format!("wd-{}", self.next_withdrawal_seq),
            account: account.to_string(),
            asset: asset.to_string(),
            amount,
            destination: destination.to_string(),
            state: WithdrawalState::SeamBlocked,
            seam_reason: Some(format!(
                "no {} rail client exists in il-wallet-core ({} is a scaffold); \
                 withdrawal stops at the seam, funds held in escrow account {escrow}",
                a.rail,
                a.rail.crate_name()
            )),
            entry_id: entry.id,
            rail_reference: None,
        };
        self.withdrawals.insert(w.id.clone(), w.clone());
        Ok(w)
    }

    pub fn withdrawal(&self, id: &str) -> Result<&Withdrawal> {
        self.withdrawals
            .get(id)
            .ok_or_else(|| WalletError::UnknownWithdrawal { id: id.to_string() })
    }

    /// Withdrawal seam, step 2 — the rail-confirmation callback. This is the
    /// *only* path to [`WithdrawalState::Confirmed`]. It settles escrow →
    /// external in the journal. Production code has no caller for it (no
    /// rail client exists); tests drive it with a [`RailConfirmation`]
    /// double via [`Ledger::confirm_withdrawal_via`], or directly.
    pub fn confirm_withdrawal(
        &mut self,
        at: u64,
        id: &str,
        rail_reference: &str,
    ) -> Result<Withdrawal> {
        let w = self.withdrawal(id)?.clone();
        if w.state == WithdrawalState::Confirmed {
            return Err(WalletError::WithdrawalNotBlocked {
                id: id.to_string(),
                state: w.state,
            });
        }
        if rail_reference.trim().is_empty() {
            return Err(WalletError::InvalidAmount {
                input: rail_reference.to_string(),
                reason: "rail confirmation reference must not be empty".to_string(),
            });
        }
        let escrow = escrow_account(self.asset(&w.asset)?.rail);
        self.append_entry(
            at,
            EntryKind::Adjustment,
            vec![
                Posting::new(&escrow, &w.asset, -w.amount),
                Posting::new(EXTERNAL_ACCOUNT, &w.asset, w.amount),
            ],
            format!("withdrawal {id} confirmed by rail reference {rail_reference}"),
            None,
        )?;
        let w_mut = self
            .withdrawals
            .get_mut(id)
            .expect("withdrawal checked above");
        w_mut.state = WithdrawalState::Confirmed;
        w_mut.seam_reason = None;
        w_mut.rail_reference = Some(rail_reference.to_string());
        Ok(w_mut.clone())
    }

    /// Drive [`Ledger::confirm_withdrawal`] through a [`RailConfirmation`]
    /// implementation (a test double, or one day a real rail adapter). If
    /// the confirmer errors, the withdrawal stays SeamBlocked and untouched.
    pub fn confirm_withdrawal_via(
        &mut self,
        at: u64,
        id: &str,
        confirmer: &dyn RailConfirmation,
    ) -> Result<Withdrawal> {
        let w = self.withdrawal(id)?.clone();
        let reference = confirmer
            .confirm(&w)
            .map_err(|reason| WalletError::InvalidAddress {
                asset: w.asset.clone(),
                reason: format!("rail confirmation refused: {reason}"),
            })?;
        self.confirm_withdrawal(at, id, &reference)
    }

    /// Validate `addr` as a destination for `asset` (looks the asset's rail
    /// up in this ledger's registry).
    pub fn validate_address(&self, asset: &str, addr: &str) -> Result<()> {
        let a = self.asset(asset)?;
        validate_address_for_rail(a.rail, asset, addr)
    }
}

// ---------------------------------------------------------------------------
// Address validation.
//
// BTC: FULL validation via the rail-btc codec — Base58Check / Bech32 /
// Bech32m checksums verified, version bytes and witness-program rules
// enforced — plus the core policy layer documented at the `Rail::Btc`
// arm (mainnet-only, supported kinds only).
//
// EVM (and Circle, which shares the arm): FULL validation via the
// rail-evm codec — `0x` + 40 hex shape checked and, for mixed-case
// addresses, the EIP-55 checksum capitalisation verified against
// Keccak-256 — plus the core checksum-state policy documented at the
// `Rail::Evm | Rail::Circle` arm (unchecksummed all-lower / all-upper
// accepted; a bad mixed-case checksum rejected).
//
// XLM: FULL StrKey validation via the rail-xlm codec — Base32 charset
// (uppercase only), exactly 35 decoded bytes, the ed25519 public-key
// version byte, and the CRC16-XModem checksum all verified. No extra
// core policy layer: StrKey has no network dimension and no
// checksum-state gradation (the CRC either verifies or not), so the
// BTC arm's mainnet-only policy is deliberately NOT replicated here,
// as documented at the `Rail::Xlm` arm.
//
// XRP: FULL validation via the rail-xrp codec — Ripple-alphabet
// Base58Check charset, decoded length (25 bytes classic / 35 bytes
// X-address), version / prefix bytes, and the double-SHA256 checksum
// all verified — plus the core policy layer documented at the
// `Rail::Xrp` arm (classic-only and mainnet-only: X-addresses are
// rejected as an unsupported destination kind, and testnet forms are
// rejected even where the codec classifies them Valid).
//
// ALGO: FULL validation via the rail-algo codec — Base32 charset
// (uppercase only, no padding), exactly 36 decoded bytes (32-byte
// public key + 4-byte checksum), and the checksum verified as the
// last 4 bytes of the SHA-512/256 hash of the public key. No extra
// core policy layer: Algorand addresses carry no network marker
// (single form) and no checksum-state gradation (the checksum either
// verifies or not), so the BTC arm's mainnet-only policy is
// deliberately NOT replicated here, as documented at the
// `Rail::Algo` arm.
//
// ADA: FULL validation via the rail-ada codec — Bech32 (BIP-173)
// checksum, Shelley header byte, exact payload length per class,
// and HRP <-> header network / class consistency all verified —
// plus the core policy layer documented at the `Rail::Ada` arm
// (mainnet-only and payment-only: testnet forms are rejected even
// where the codec classifies them Valid, and reward (stake)
// addresses are rejected as an unsupported destination kind;
// all-uppercase Bech32 forms are accepted, as the codec classifies
// them Valid).
//
// XDC: FULL validation via the rail-xdc codec — literal lowercase
// prefix, exactly 40 hex chars, and, for mixed-case addresses, the
// plain EIP-55 checksum capitalisation over the bare hex verified —
// plus the core policy layers documented at the `Rail::Xdc` arm
// (native-form-only: the codec's `0x` / Evm form is rejected, a bare
// `0x` string being owned by the `Rail::Evm` arm; and the EVM arm's
// checksum-state policy mirrored: unchecksummed all-lower / all-upper
// accepted, a bad mixed-case checksum rejected).
//
// HBAR: FULL validation via the rail-hbar codec — dotted
// shard.realm.num canonical rules (exactly three components, no
// leading zeros, wire-width ranges, num > 0), HIP-15 checksum
// verification when a suffix is present, and the solidified
// (40-hex) form decoded — plus the core policy layers documented
// at the `Rail::Hbar` arm (mainnet-default: the codec's default
// `classify` verifies checksums against the mainnet ledger, so a
// testnet- / previewnet-checksummed address is rejected as
// BadChecksum; solidified ACCEPTED: it is the full account ID and
// loses nothing; alias forms are REJECTED via the codec's
// Unsupported class; plain dotted without a checksum ACCEPTED —
// the HIP-15 checksum is optional).
//
// IOTA: FULL validation via the rail-iota codec — Bech32 (BIP-173)
// checksum, known HRP (`iota` mainnet / `atoi` testnet), exact
// 33-byte payload (1 type byte + 32-byte hash), and supported
// address-type byte (0 Ed25519 / 8 Alias / 16 NFT) all verified,
// and the hex form (`0x` + 64 hex chars) decoded — plus the core
// policy layers documented at the `Rail::Iota` arm (mainnet-only
// for Bech32: testnet `atoi` forms are rejected even where the
// codec classifies them Valid; Alias and NFT classes ACCEPTED:
// they own outputs and can receive, unlike an ADA reward address,
// which carries no payment credential; hex form ACCEPTED: it is
// the canonical Rebased/Move form and its 66-char length is
// claimed by no other rail in this core — EVM addresses are
// `0x` + 40 hex chars — so the XDC arm's cross-rail ambiguity
// rationale does not hold here; legacy pre-Chrysalis tryte
// addresses are REJECTED via the codec's UnsupportedLegacy
// reason).
//
// XMR: FULL validation via the rail-xmr codec — Monero block
// Base58 decoding (8-byte blocks at fixed widths, NOT Bitcoin's
// single-number Base58), exact decoded length (69 bytes
// standard/subaddress, 77 bytes integrated), the network byte
// (one of the nine standard/integrated/subaddress ×
// mainnet/testnet/stagenet bytes), and the Keccak-256 checksum
// all verified — plus the core policy layers documented at the
// `Rail::Xmr` arm (mainnet-only: testnet and stagenet forms are
// rejected even where the codec classifies them Valid;
// integrated addresses REJECTED with a distinct reason: they pack
// an 8-byte payment ID this core does not model, the XRP
// X-address precedent; subaddresses ACCEPTED: they are ordinary
// receive destinations carrying no extra payload).
//
// FEDNOW: FULL destination validation via the rail-fednow codec —
// the `<routing>:<account>` colon form is classified by
// `classify_destination_colon_form`, which verifies the ABA routing
// number in full (exactly 9 digits, ASCII digits only, first-two-
// digits prefix in an assigned class — 00 government, 01–12 Federal
// Reserve district, 21–32 thrift, 61–72 electronic, 80 traveller's
// cheques — and the ABA 3-7-1 checksum) and the account by its
// shape rules (ASCII digits, length 4..=17; US account numbers have
// no national checksum, so shape is all any validator can check) —
// plus the core policy layers documented at the `Rail::FedNow` arm
// (all codec-Valid prefix classes ACCEPTED as withdrawal
// destinations, including 00 government: prefix class is a
// destination-validity fact, not a capability fact; and address
// validation NEVER depends on partner capability — the rail's
// access class is PARTNER-GATED per Q-33 and the codec's
// capability evaluator rests at PartnerRequired with no partner,
// but no partner is configured anywhere in this core and a
// destination is valid or not regardless of which FI partner, if
// any, could later move funds to it).
//
// SWIFT: FULL destination validation via the rail-swift codec —
// a destination containing `:` is classified by
// `classify_destination_colon_form` (the `<BIC>:<IBAN>` pair:
// BIC verified in full — ISO 9362 length 8/11, per-position
// character classes, typed location semantics — checked first,
// then the IBAN), and a destination without `:` is classified
// by `classify_destination_iban_only` (the IBAN alone, legitimate
// in SEPA), which verifies the IBAN in full: structure (country
// shape, check-digit shape, BBAN charset), the per-country total
// length for the 31 countries in the codec's SWIFT IBAN Registry
// table, and the ISO 7064 MOD 97-10 checksum — plus the core
// policy layers documented at the `Rail::Swift` arm (pair form
// ACCEPTED, expanding the pre-wiring accepted set: a pair names
// both the institution and the account, strictly more
// identifying than either single; BIC-only REJECTED, changing
// the pre-wiring accepted set: a BIC identifies an institution,
// not an account, so it is not a payment destination — the ADA
// reward-address precedent; and address validation NEVER
// depends on partner capability — the rail's access class is
// BANK-PARTNER (W-13), the codec's capability evaluator rests
// at PartnerRequired with no partner, but no partner is
// configured anywhere in this core and a destination is valid
// or not regardless of which bank partner, if any, could later
// move funds to it).
//
// EVERY rail is now FULLY codec-backed: the shape-only section
// that once covered the remaining rails covers ZERO rails. No
// check below is a core-modelled shape rule; every arm delegates
// to its rail codec and carries the codec's typed reasons.
// ---------------------------------------------------------------------------

pub fn validate_address_for_rail(rail: Rail, asset: &str, addr: &str) -> Result<()> {
    let bad = |reason: &str| WalletError::InvalidAddress {
        asset: asset.to_string(),
        reason: reason.to_string(),
    };
    let a = addr.trim();
    if a.is_empty() {
        return Err(bad("empty address"));
    }
    match rail {
        Rail::Btc => {
            // FULL validation via the rail-btc codec: `classify` verifies
            // the Base58Check / Bech32 / Bech32m checksum, the version
            // byte / witness version, the checksum variant, and the
            // witness-program length/padding rules. A codec `Invalid`
            // maps to this core's InvalidAddress carrying the codec's
            // reason verbatim.
            //
            // CORE POLICY on top of codec validity (deliberate rule, not
            // an accident of the codec): this core serves the owner's
            // real wallet, so BTC destinations are MAINNET-ONLY and
            // limited to the kinds the core supports as destinations
            // (P2PKH, P2SH, segwit v0, taproot). Consequences, each
            // pinned by `btc_mainnet_only_strictness_pinned`:
            //  - all-uppercase bech32 (BIP-173: the same mainnet address)
            //    is ACCEPTED — the old shape rule rejected it;
            //  - testnet / regtest addresses are REJECTED even though
            //    the codec classifies them Valid — a mainnet wallet
            //    sending to one would strand real funds;
            //  - unknown-HRP segwit (codec Valid, network None) is
            //    REJECTED — mainnet cannot be established;
            //  - future witness versions (v2..=16, codec Valid as
            //    OtherSegwit) are REJECTED as unsupported destination
            //    kinds until the core can actually spend to them.
            match rail_btc::classify(a) {
                rail_btc::Classification::Valid { kind, network } => {
                    match network {
                        Some(rail_btc::Network::Mainnet) => {}
                        Some(other) => {
                            return Err(WalletError::InvalidAddress {
                                asset: asset.to_string(),
                                reason: format!(
                                    "non-mainnet bitcoin address rejected ({other:?}): \
                                     il-wallet-core is mainnet-only"
                                ),
                            });
                        }
                        None => {
                            return Err(WalletError::InvalidAddress {
                                asset: asset.to_string(),
                                reason: "bitcoin address with unrecognised network \
                                         (unknown HRP) rejected: il-wallet-core is mainnet-only"
                                    .to_string(),
                            });
                        }
                    }
                    match kind {
                        rail_btc::AddressKind::P2pkh
                        | rail_btc::AddressKind::P2sh
                        | rail_btc::AddressKind::SegwitV0
                        | rail_btc::AddressKind::Taproot => Ok(()),
                        rail_btc::AddressKind::OtherSegwit { version } => {
                            Err(WalletError::InvalidAddress {
                                asset: asset.to_string(),
                                reason: format!(
                                    "unsupported future witness version {version}: \
                                     il-wallet-core supports P2PKH, P2SH, segwit v0 \
                                     and taproot destinations only"
                                ),
                            })
                        }
                    }
                }
                rail_btc::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "bitcoin address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Xrp => {
            // FULL validation via the rail-xrp codec: `classify` verifies
            // the Ripple-alphabet Base58Check charset, the decoded length
            // (25 bytes classic / 35 bytes X-address), the version byte
            // (classic `0x00`) / X-address prefix bytes, the exact
            // X-address tag-flag layout, and the double-SHA256 checksum.
            // A codec `Invalid` maps to this core's InvalidAddress
            // carrying the codec's reason verbatim (same mapping style
            // as the BTC/EVM/XLM arms).
            //
            // CORE POLICY on top of codec validity (deliberate rule, not
            // an accident of the codec): this core serves the owner's
            // real wallet, so XRP destinations are CLASSIC-ONLY and
            // MAINNET-ONLY, in the same spirit as the BTC arm (codec
            // validity is necessary but not sufficient; unsupported
            // destination kinds and non-mainnet forms are rejected).
            // Consequences, each pinned by
            // `xrp_xaddress_policy_pinned` and
            // `xrp_testnet_policy_pinned`:
            //  - classic mainnet addresses (`r…`, version `0x00`) are
            //    ACCEPTED — the only XRP destination form this core
            //    supports;
            //  - mainnet X-addresses (`X…`, codec Valid) are REJECTED
            //    as an unsupported destination kind: an X-address packs
            //    a destination tag into the string, an XRPL payment is
            //    submitted as a classic AccountID plus a separate
            //    DestinationTag field, and this core has no
            //    destination-tag field and no tag extraction — accepting
            //    an X-address opaquely would risk the packed tag being
            //    dropped or misread by a classic-only submitter. This
            //    is the BTC arm's future-witness rule applied here:
            //    rejected until the core can actually spend to the kind
            //    correctly (here: until it models the tag explicitly).
            //    This also preserves the core's pre-wiring behaviour,
            //    which rejected every X-address;
            //  - testnet X-addresses (`T…`, prefix `[0x04, 0x93]`,
            //    codec Valid) are REJECTED as non-mainnet — a mainnet
            //    wallet sending to one would strand real funds. The
            //    testnet rejection is reported distinctly (below, it is
            //    matched before the general X-address rejection) so the
            //    mainnet-only rule is pinned in its own right, not only
            //    as a side effect of the classic-only rule;
            //  - classic addresses carry NO network marker (per the
            //    codec's `Network` documentation, the network dimension
            //    exists only in the X-address prefix), so — as with
            //    XLM — mainnet-only cannot be and is not applied to the
            //    classic form itself; the only classic version byte
            //    accepted is `0x00`, and any other version byte
            //    (including any putative classic testnet version) is
            //    rejected by the codec as `BadVersion`.
            match rail_xrp::classify(a) {
                rail_xrp::Classification::Valid {
                    kind: rail_xrp::AddressKind::Classic,
                } => Ok(()),
                rail_xrp::Classification::Valid {
                    kind:
                        rail_xrp::AddressKind::XAddress {
                            network: rail_xrp::Network::Testnet,
                            ..
                        },
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "testnet X-address rejected: \
                             il-wallet-core is mainnet-only"
                        .to_string(),
                }),
                rail_xrp::Classification::Valid {
                    kind: rail_xrp::AddressKind::XAddress { .. },
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "X-address rejected: il-wallet-core is classic-only \
                             (X-addresses pack a destination tag this core does \
                             not model; only classic r… addresses are supported \
                             destinations)"
                        .to_string(),
                }),
                rail_xrp::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "XRP address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Xlm => {
            // FULL StrKey validation via the rail-xlm codec: `classify`
            // verifies the Base32 charset (uppercase only, no padding),
            // exactly 35 decoded bytes (1 version + 32 payload + 2
            // checksum), the CRC16-XModem checksum over version +
            // payload, and the ed25519 public-key version byte (0x30,
            // `G…`) — any other StrKey class (above all an `S…` secret
            // seed) is rejected by class. A codec `Invalid` maps to
            // this core's InvalidAddress carrying the codec's reason
            // verbatim (same mapping style as the BTC/EVM arms).
            //
            // CORE POLICY: none — deliberately. StrKey has no network
            // dimension (there is no mainnet/testnet distinction in the
            // address itself) and no checksum-state gradation (the CRC
            // either verifies or not; there is no unchecksummed form
            // analogous to EIP-55 all-lower/all-upper). The BTC arm's
            // mainnet-only policy layer is therefore deliberately NOT
            // replicated here, and no EVM-style checksum-state policy
            // applies either: codec validity is the whole rule.
            match rail_xlm::classify(a) {
                rail_xlm::Classification::Valid => Ok(()),
                rail_xlm::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Stellar address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Xdc => {
            // FULL validation via the rail-xdc codec: `classify`
            // verifies the literal lowercase prefix (`xdc` or `0x`),
            // exactly 40 hex chars after it, and, for mixed-case
            // addresses, the plain EIP-55 checksum capitalisation
            // over the bare lowercase hex (the prefix is NOT hashed;
            // the checksummed hex part is identical under both
            // prefixes). A codec `Invalid` maps to this core's
            // InvalidAddress carrying the codec's reason verbatim
            // (same mapping style as the BTC/EVM/XLM/XRP/ALGO/ADA
            // arms).
            //
            // CORE POLICY 1 — form (deliberate rule, not an accident
            // of the codec): XDC destinations are NATIVE-FORM-ONLY.
            // The codec classifies the `0x` spelling as Valid in its
            // distinct `AddressForm::Evm` class — the same 20 bytes
            // and the same checksummed hex, under the EVM prefix —
            // but this core REJECTS it for `Rail::Xdc`, with a reason
            // naming the canonical form (`xdc` + 40 hex chars).
            // Rationale: a bare `0x` string is OWNED by the
            // `Rail::Evm | Rail::Circle` arm — that arm accepts the
            // identical string as an Ethereum / USDC destination — so
            // accepting it for XDC too would make one string a valid
            // destination on two different rails, and the withdrawal
            // seam would have no signal for which chain the user
            // intended. The native `xdc` spelling is unambiguous:
            // no other rail accepts it. This is the XRP arm's
            // classic-only rule and the ADA arm's payment-only rule
            // applied here: a codec-valid form the core cannot use
            // unambiguously is rejected until it can be modelled
            // explicitly. It also preserves this core's pre-wiring
            // behaviour, which rejected every `0x` string for XDC
            // (the shape test's XDC invalid fixture is the `0x` zero
            // address). A user holding an XDC account who pastes its
            // `0x` spelling gets a typed rejection naming the
            // canonical form, not a silent cross-rail acceptance.
            // Pinned by `xdc_evm_form_policy_pinned`.
            //
            // CORE POLICY 2 — checksum state: MIRRORS the
            // `Rail::Evm | Rail::Circle` arm's documented policy, for
            // consistency — the codec flags the same states here
            // (plain EIP-55 over the bare hex, exactly as rail-evm).
            // DECISION: ACCEPT unchecksummed all-lower / all-upper
            // hex parts (`AllLower` / `AllUpper`, codec Valid, no
            // checksum protection — many tools emit lowercase-only
            // addresses, and this core's pre-existing XDC shape
            // fixture, `"xdc" + "a1" * 20`, is all-lower); a
            // mixed-case hex part whose capitalisation does not
            // match EIP-55 is REJECTED by the codec as `BadChecksum`
            // — precisely the typo/corruption case the checksum
            // exists to catch. Pinned by
            // `xdc_unchecksummed_policy_pinned` and
            // `xdc_bad_checksum_rejected_by_core`.
            match rail_xdc::classify(a) {
                rail_xdc::Classification::Valid {
                    form: rail_xdc::AddressForm::Xdc,
                    ..
                } => Ok(()),
                rail_xdc::Classification::Valid {
                    form: rail_xdc::AddressForm::Evm,
                    ..
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "0x (EVM) form rejected for XDC: \
                             il-wallet-core accepts XDC destinations in the \
                             canonical xdc-native form only (literal lowercase \
                             \"xdc\" + 40 hex chars); a bare 0x string belongs \
                             to the EVM rail — re-enter this account in its \
                             xdc form"
                        .to_string(),
                }),
                rail_xdc::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "XDC address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Algo => {
            // FULL validation via the rail-algo codec: `classify`
            // verifies the Base32 charset (uppercase only, no
            // padding), exactly 36 decoded bytes (32-byte public key
            // + 4-byte checksum), and the checksum as the last 4
            // bytes of the SHA-512/256 hash of the public key. A codec
            // `Invalid` maps to this core's InvalidAddress carrying
            // the codec's reason verbatim (same mapping style as the
            // BTC/EVM/XLM/XRP arms).
            //
            // CORE POLICY: none — deliberately. Algorand addresses
            // carry no network marker (there is a single address form,
            // with no mainnet/testnet distinction in the address
            // itself) and no checksum-state gradation (the checksum
            // either verifies or not; there is no unchecksummed form
            // analogous to EIP-55 all-lower/all-upper). The BTC arm's
            // mainnet-only policy layer is therefore deliberately NOT
            // replicated here, and no EVM-style checksum-state policy
            // applies either: codec validity is the whole rule, as
            // with XLM.
            match rail_algo::classify(a) {
                rail_algo::Classification::Valid => Ok(()),
                rail_algo::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Algorand address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Ada => {
            // FULL validation via the rail-ada codec: `classify`
            // verifies the Bech32 (BIP-173) checksum, the Shelley
            // header byte (address type + network id), the exact
            // payload length per class (57 bytes base / 29 bytes
            // enterprise / reward), and HRP <-> header network /
            // class consistency. A codec `Invalid` maps to this
            // core's InvalidAddress carrying the codec's reason
            // verbatim (same mapping style as the BTC/EVM/XLM/XRP/
            // ALGO arms) — including Byron-era addresses, which the
            // codec rejects as the typed `UnsupportedByron` reason
            // and the core surfaces unchanged.
            //
            // CORE POLICY on top of codec validity (deliberate rules,
            // not accidents of the codec): this core serves the
            // owner's real wallet, so ADA destinations are
            // MAINNET-ONLY and PAYMENT-ONLY, in the same spirit as
            // the BTC arm (mainnet-only) and the XRP arm (codec-valid
            // kinds the core cannot use correctly are rejected).
            // Consequences, each pinned by
            // `ada_testnet_policy_pinned`,
            // `ada_reward_class_policy_pinned`, and
            // `ada_uppercase_policy_pinned`:
            //  - mainnet base (`addr1…`, payment + stake credentials)
            //    and mainnet enterprise (`addr1v…`, payment credential
            //    only) addresses are ACCEPTED — the payment classes
            //    this core supports as withdrawal destinations;
            //  - testnet addresses (`addr_test…` / `stake_test…`,
            //    header network 0, codec Valid) are REJECTED as
            //    non-mainnet — a mainnet wallet sending to one would
            //    strand real funds. Following the BTC precedent and
            //    matched distinctly before the class rule below (as
            //    the XRP arm matches testnet X-addresses before the
            //    general X-address rejection), so the mainnet-only
            //    rule is pinned in its own right;
            //  - mainnet reward (stake) addresses (`stake1…`, codec
            //    Valid) are REJECTED as an unsupported destination
            //    kind: a reward address carries a stake credential
            //    only, with no payment credential — a withdrawal to
            //    one is not a spendable payment destination. This is
            //    the XRP arm's X-address rule applied here: rejected
            //    until the core can actually use the kind correctly
            //    (here: it never can as a payment destination). This
            //    also preserves the core's pre-wiring behaviour,
            //    which rejected every `stake…` address;
            //  - all-uppercase Bech32 forms (BIP-173: the same
            //    address, codec Valid) are ACCEPTED — codec validity
            //    is the rule, as with the BTC arm's all-uppercase
            //    acceptance; there is no checksum-state gradation to
            //    restrict (the checksum either verifies or not).
            match rail_ada::classify(a) {
                rail_ada::Classification::Valid {
                    network: rail_ada::Network::Testnet,
                    ..
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "testnet Cardano address rejected: \
                             il-wallet-core is mainnet-only"
                        .to_string(),
                }),
                rail_ada::Classification::Valid {
                    class: rail_ada::AddressClass::Reward,
                    network: rail_ada::Network::Mainnet,
                    ..
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "reward (stake) address rejected: \
                             il-wallet-core supports payment destinations only \
                             (reward addresses carry a stake credential only, \
                             not a payment credential; only base and enterprise \
                             addresses are supported destinations)"
                        .to_string(),
                }),
                rail_ada::Classification::Valid {
                    class:
                        rail_ada::AddressClass::Base
                        | rail_ada::AddressClass::Enterprise,
                    network: rail_ada::Network::Mainnet,
                    ..
                } => Ok(()),
                rail_ada::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Cardano address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Hbar => {
            // FULL validation via the rail-hbar codec: `classify`
            // verifies the dotted form's canonical rules (exactly
            // three dot-separated components, digits only, no leading
            // zeros, shard / realm / num within their wire widths,
            // and num > 0), verifies the HIP-15 checksum when a
            // suffix is present (format and value), and decodes the
            // solidified (40-hex) form. A codec `Invalid` maps to
            // this core's InvalidAddress carrying the codec's reason
            // verbatim (same mapping style as the BTC/EVM/XLM/XRP/
            // ALGO/ADA/XDC arms).
            //
            // CORE POLICY 1 — network (deliberate rule, not an
            // accident of the codec): this core uses the codec's
            // MAINNET-DEFAULT entry point (`rail_hbar::classify`,
            // not `classify_for_network`), consistent with the BTC
            // and ADA arms' mainnet-only precedents — this core
            // serves the owner's real wallet, and mainnet is the
            // only network whose addresses carry real HBAR. The
            // dotted and solidified forms are network-independent,
            // so the only consequence is for checksummed forms: a
            // checksum is network-bound, so a testnet- or
            // previewnet-checksummed address (e.g. `0.0.123-esxsf`,
            // the testnet checksum of 0.0.123) is REJECTED here as
            // `BadChecksum`, exactly as the codec's own tests pin
            // for its default classifier. Pinned by
            // `hbar_mainnet_only_network_policy_pinned`.
            //
            // CORE POLICY 2 — solidified form (deliberate rule):
            // ACCEPTED. The codec classifies the 40-hex solidified
            // spelling (bare, or with a literal lowercase `0x`
            // prefix) as Valid in its distinct `Solidified` class,
            // and this core accepts it as a destination. Rationale:
            // a solidified address IS the full account ID — the
            // 4-byte shard + 8-byte realm + 8-byte num, big-endian —
            // so nothing is packed, truncated, or lost in the
            // spelling. That distinguishes it from the XRP arm's
            // rejected kind: an X-address packs a destination tag
            // this core does not model, so accepting it could drop
            // data; a solidified HBAR address carries no such extra
            // data. The bare form is also unambiguous in this core:
            // no other rail accepts a bare 40-hex string as a
            // destination (the EVM form requires its `0x` prefix
            // and the XDC form its `xdc` prefix). Accepting it is a
            // deliberate divergence from the pre-wiring shape rule,
            // which rejected every solidified address (it has no
            // dots). Pinned by `hbar_solidified_form_policy_pinned`.
            //
            // CORE POLICY 3 — alias forms (deliberate rule): the
            // codec's `Unsupported` class is surfaced as a
            // REJECTION, never an acceptance. An alias (the dotted
            // form whose third component is a 20-byte EVM address,
            // `0.0.<40 hex>`) is not an account number — resolving
            // it requires ledger state a pure codec (and this core)
            // does not have — so the core rejects it with a reason
            // naming the alias class and carrying the codec's
            // reason. Pinned by `hbar_alias_rejected_by_core`.
            //
            // CORE POLICY 4 — plain dotted without a checksum
            // (deliberate rule): ACCEPTED. The HIP-15 checksum is
            // optional — the plain dotted form is the canonical
            // no-checksum spelling, the codec classifies it Valid,
            // and codec validity is the rule here (as with XLM /
            // ALGO, there is no checksum-state gradation to
            // restrict: a present checksum either verifies or the
            // address is rejected). This preserves the core's
            // pre-wiring behaviour, whose valid HBAR fixture
            // (`0.0.123456`, in the agreement zone) is a plain
            // dotted address. Pinned by
            // `hbar_valid_plain_dotted_accepted`.
            match rail_hbar::classify(a) {
                rail_hbar::Classification::Valid { .. } => Ok(()),
                rail_hbar::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Hedera address failed full validation: {reason}"
                        ),
                    })
                }
                rail_hbar::Classification::Unsupported { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Hedera alias address rejected: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Iota => {
            // FULL validation via the rail-iota codec: `classify`
            // verifies the Bech32 (BIP-173) checksum, the HRP, the
            // exact 33-byte payload (1 address-type byte + 32-byte
            // hash), and the address-type byte (0 Ed25519 / 8 Alias /
            // 16 NFT), and decodes the hex form (`0x` + 64 hex
            // chars). A codec `Invalid` maps to this core's
            // InvalidAddress carrying the codec's reason verbatim
            // (same mapping style as the BTC/EVM/XLM/XRP/ALGO/ADA/
            // XDC/HBAR arms) — including legacy pre-Chrysalis
            // addresses, which the codec rejects as the typed
            // `UnsupportedLegacy` reason (see policy 4 below).
            //
            // This wiring FIXES the pre-wiring shape rule's recorded
            // defect: that rule demanded exactly 62 chars, but a
            // real Bech32 IOTA address is 64 chars (33-byte payload
            // under a 4-char HRP), so it rejected every real address
            // and accepted only checksum-invalid 62-char strings —
            // including its own shape fixture, which the codec
            // rejects as BadChecksum (pinned in
            // `iota_bad_checksum_rejected_by_core`; the shape test's
            // valid fixture was swapped for the IOTA docs'
            // published example, pinned in rail-iota's tests).
            //
            // CORE POLICY 1 — network (deliberate rule, not an
            // accident of the codec): IOTA Bech32 destinations are
            // MAINNET-ONLY, following the BTC / ADA / HBAR
            // precedents where a network marker exists. The HRP is
            // a real network marker here — `iota` is mainnet and
            // `atoi` is testnet/devnet, and it is the only network
            // signal an IOTA address carries — so a testnet (`atoi`)
            // address (codec Valid) is REJECTED with a distinct
            // mainnet-only reason, matched before the class rule
            // below so the rule is pinned in its own right: a
            // mainnet wallet sending to a testnet address would
            // strand real funds. Pinned by
            // `iota_testnet_policy_pinned`. The hex form carries
            // NO network signal (codec network None), so — as with
            // XLM / ALGO, and with HBAR's network-independent
            // solidified form — mainnet-only cannot be and is not
            // applied to it; see policy 3.
            //
            // CORE POLICY 2 — classes (deliberate rule): mainnet
            // Bech32 Ed25519 (type 0), Alias (type 8), and NFT
            // (type 16) addresses are ALL ACCEPTED as destinations.
            // Ed25519 is the standard payment address. Alias and
            // NFT addresses are accepted because they DO control
            // receive-able outputs: an Alias/NFT address is the
            // hash of an Alias/NFT Output ID, it owns outputs on
            // the ledger, and outputs can be addressed to it. That
            // distinguishes them from the ADA arm's rejected kind:
            // a Cardano reward (stake) address carries a stake
            // credential ONLY, with no payment credential, so a
            // withdrawal to one is not a spendable payment at all;
            // an Alias/NFT address has no such missing credential —
            // receiving is exactly what it does. This is therefore
            // not the XRP X-address case either (a packed tag this
            // core does not model): nothing is packed into an
            // Alias/NFT address beyond the output hash that IS the
            // address. Any other type byte is rejected by the codec
            // as `UnsupportedType(t)` and surfaces unchanged.
            // Pinned by `iota_alias_nft_classes_policy_pinned` (and
            // `iota_valid_mainnet_bech32_accepted` for Ed25519).
            //
            // CORE POLICY 3 — hex form (deliberate rule): the
            // codec's Hex class (`0x` + 64 hex chars, any case, no
            // checksum in this form) is ACCEPTED. Analysis, not
            // just the XDC precedent: the XDC arm is
            // native-form-only because its `0x` spelling is
            // `0x` + 40 hex chars (42 chars total) — the identical
            // string space the `Rail::Evm | Rail::Circle` arm owns,
            // so one string would be a valid destination on two
            // rails. That ambiguity does NOT hold here: an IOTA hex
            // address is 66 chars total, and NO other rail in this
            // core accepts a `0x` + 64-hex string — EVM/Circle
            // require exactly 40 hex chars, XDC's EVM form likewise,
            // and HBAR's `0x`-prefixed solidified form is also 40
            // hex chars — so a 66-char `0x` string is unambiguous
            // for IOTA in this core (pinned in
            // `iota_hex_form_policy_pinned` by the EVM arm's
            // rejection of the same string). The hex form is also
            // the canonical form in the current Rebased/Move
            // tooling — the Rebased docs retain hex and deprecate
            // Bech32 — so rejecting it would reject the chain's
            // current canonical spelling. The form carries no
            // network signal and no address-type byte, and the core
            // invents neither: it is accepted as the bare 32-byte
            // hash destination it is, on the same basis as HBAR's
            // solidified form (the full identifier, nothing packed
            // or dropped that a destination needs).
            //
            // CORE POLICY 4 — legacy tryte (deliberate rule): a
            // legacy pre-Chrysalis address (81 trytes, WOTS) is a
            // REJECTION, surfaced via the codec's typed
            // `UnsupportedLegacy` reason in the generic Invalid
            // mapping below — a named class, never generic garbage
            // and never an acceptance (the rail-ada Byron precedent
            // applied here). Pinned by
            // `iota_legacy_tryte_rejected_by_core`.
            match rail_iota::classify(a) {
                rail_iota::Classification::Valid {
                    network: Some(rail_iota::Network::Testnet),
                    ..
                } => Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "testnet IOTA address rejected: \
                             il-wallet-core is mainnet-only"
                        .to_string(),
                }),
                rail_iota::Classification::Valid {
                    class:
                        rail_iota::AddressClass::Ed25519
                        | rail_iota::AddressClass::Alias
                        | rail_iota::AddressClass::Nft,
                    network: Some(rail_iota::Network::Mainnet),
                    form: rail_iota::AddressForm::Bech32,
                } => Ok(()),
                rail_iota::Classification::Valid {
                    class: rail_iota::AddressClass::Hex,
                    network: None,
                    form: rail_iota::AddressForm::Hex,
                } => Ok(()),
                rail_iota::Classification::Valid { .. } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: "unsupported IOTA address combination rejected: \
                                 il-wallet-core supports mainnet Bech32 \
                                 (Ed25519 / Alias / NFT) and hex destinations only"
                            .to_string(),
                    })
                }
                rail_iota::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "IOTA address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Evm | Rail::Circle => {
            // FULL validation via the rail-evm codec: `classify` checks
            // the `0x` + 40-hex shape and, for mixed-case addresses,
            // verifies the EIP-55 checksum capitalisation against the
            // Keccak-256 hash of the lowercase hex. A codec `Invalid`
            // maps to this core's InvalidAddress carrying the codec's
            // reason verbatim (same mapping style as the BTC arm).
            //
            // SHARED-ARM DECISION (deliberate): this arm stays shared
            // with `Rail::Circle`. Circle/USDC addresses ARE EVM
            // addresses — USDC destinations on EVM chains are ordinary
            // `0x…` addresses with the same EIP-55 checksum semantics —
            // so full EIP-55 validation is correct for Circle too, not
            // a side effect. No other rail shares this arm, so no other
            // rail's semantics change. Pinned by
            // `circle_addresses_get_full_eip55_validation`.
            //
            // CORE POLICY on top of codec validity — checksum state:
            // EIP-55 carries no network dimension in the address itself
            // (chain context lives elsewhere), so the BTC arm's
            // mainnet question does not transfer here. The real policy
            // question is the unchecksummed forms: `AllLower` /
            // `AllUpper` are valid format with no checksum protection.
            // DECISION: ACCEPT them. Rationale: EIP-55 itself treats
            // all-lower / all-upper as valid (unchecksummed) addresses,
            // the codec classifies them `Valid`, and rejecting them
            // would break common lowercase-only flows (many tools emit
            // lowercase-only addresses, and this core's own pre-existing
            // shape tests use them as valid examples). The codec's core
            // value is still enforced: a mixed-case address whose
            // capitalisation does not match EIP-55
            // (`ChecksummedInvalid` / `BadChecksum`) is REJECTED —
            // that is precisely the typo/corruption case the checksum
            // exists to catch. Pinned by
            // `evm_unchecksummed_policy_pinned` and
            // `evm_bad_checksum_rejected_by_core`.
            match rail_evm::classify(a) {
                rail_evm::Classification::Valid { .. } => Ok(()),
                rail_evm::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "EVM address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::Xmr => {
            // FULL validation via the rail-xmr codec: `classify`
            // verifies the Monero block-Base58 encoding (8-byte
            // blocks at fixed widths per Monero's
            // `encoded_block_sizes` table, with block-length and
            // block-overflow rules — NOT Bitcoin's single-number
            // Base58, despite the shared alphabet), the exact
            // decoded length (69 bytes standard/subaddress, 77
            // bytes integrated), the network byte, and the
            // Keccak-256 checksum over the payload. A codec
            // `Invalid` maps to this core's InvalidAddress carrying
            // the codec's reason verbatim (same mapping style as
            // the BTC/EVM/XLM/XRP/ALGO/ADA/XDC/HBAR/IOTA arms).
            //
            // This wiring FIXES the pre-wiring shape rule's
            // recorded defect: that rule (prefix `4`/`8`, length
            // 95/106, Base58 charset) verified no checksum at all,
            // so it accepted any checksummed-invalid string of the
            // right shape — including its own shape fixture
            // `4` + `A`×94, which the codec rejects as BadChecksum
            // (pinned in `xmr_bad_checksum_rejected_by_core`; the
            // shape test's valid fixture was swapped for a
            // codec-pinned mainnet standard vector from rail-xmr's
            // tests).
            //
            // CORE POLICY 1 — network (deliberate rule, not an
            // accident of the codec): XMR destinations are
            // MAINNET-ONLY, following the BTC / ADA / IOTA
            // precedents where a real network marker exists. The
            // network byte IS a real marker here — it names
            // mainnet, testnet, or stagenet for every class — so a
            // testnet or stagenet address (codec Valid) is
            // REJECTED with a distinct mainnet-only reason naming
            // its network, matched BEFORE the class rule below so
            // the rule is pinned in its own right (a testnet
            // integrated address reports the network rejection,
            // as a testnet XRP X-address does): a mainnet wallet
            // sending to a test-network address would strand real
            // funds. Pinned by `xmr_nonmainnet_policy_pinned`.
            //
            // CORE POLICY 2 — integrated addresses (deliberate
            // rule): a mainnet INTEGRATED address is REJECTED,
            // with a distinct reason naming the class and the
            // payment ID — never the generic codec-invalid mapping
            // (the address IS codec-valid) and never an opaque
            // acceptance. Analysis, on the merits and by direct
            // analogy to the XRP X-address precedent: an
            // integrated address packs an 8-byte payment ID into
            // the address string alongside the spend/view keys. A
            // Monero payment is submitted as keys plus a payment
            // ID the sender must extract and carry explicitly;
            // this core has no payment-ID field on a withdrawal
            // and no payment-ID extraction, exactly as it has no
            // destination-tag field for XRP. Accepting an
            // integrated address opaquely would risk the packed
            // payment ID being dropped or misread by a submitter
            // that treats the string as a plain destination — and
            // on Monero the payment ID is often the ONLY thing
            // distinguishing one payer's deposit from another's
            // at an exchange-style receiver, so dropping it loses
            // attribution, not just metadata. Rejected until the
            // core models the payment ID explicitly, as with the
            // XRP tag. This also preserves the core's ability to
            // distinguish the case in its error surface. Pinned
            // by `xmr_integrated_policy_pinned`.
            //
            // CORE POLICY 3 — subaddresses (deliberate rule):
            // mainnet SUBADDRESSES are ACCEPTED as destinations.
            // A subaddress is an ordinary receive destination:
            // its layout is byte-for-byte the standard layout
            // (network byte + spend key + view key + checksum)
            // with a subaddress network byte, it carries NO extra
            // payload — no packed payment ID, no tag, nothing for
            // a submitter to extract or drop — and receiving is
            // exactly what subaddresses exist for (per-account
            // receive addresses under one wallet, per spec row
            // W-8's own description of the Monero adapter:
            // subaddresses are core Monero wallet protocol). That
            // distinguishes them from both the integrated class
            // above and an ADA reward address (which carries no
            // payment credential): a subaddress IS a full payment
            // destination. Pinned by
            // `xmr_subaddress_policy_pinned`.
            match rail_xmr::classify(a) {
                rail_xmr::Classification::Valid { kind } => {
                    let network = match kind {
                        rail_xmr::AddressKind::Standard { network }
                        | rail_xmr::AddressKind::Subaddress { network } => network,
                        rail_xmr::AddressKind::Integrated { network, .. } => network,
                    };
                    if network != rail_xmr::Network::Mainnet {
                        return Err(WalletError::InvalidAddress {
                            asset: asset.to_string(),
                            reason: format!(
                                "non-mainnet Monero address rejected ({network}): \
                                 il-wallet-core is mainnet-only"
                            ),
                        });
                    }
                    match kind {
                        rail_xmr::AddressKind::Standard { .. }
                        | rail_xmr::AddressKind::Subaddress { .. } => Ok(()),
                        rail_xmr::AddressKind::Integrated { .. } => {
                            Err(WalletError::InvalidAddress {
                                asset: asset.to_string(),
                                reason: "integrated Monero address rejected: \
                                         il-wallet-core does not model the 8-byte \
                                         payment ID packed into an integrated \
                                         address (only standard and subaddress \
                                         destinations are supported)"
                                    .to_string(),
                            })
                        }
                    }
                }
                rail_xmr::Classification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "Monero address failed full validation: {reason}"
                        ),
                    })
                }
            }
        }
        Rail::FedNow => {
            // FULL destination validation via the rail-fednow
            // codec: `classify_destination_colon_form` splits the
            // `<routing>:<account>` colon form and verifies the
            // ABA routing number in full — exactly 9 digits, ASCII
            // digits only, the first-two-digits prefix in an
            // assigned class, and the ABA 3-7-1 checksum
            // (`3*(d1+d4+d7) + 7*(d2+d5+d8) + (d3+d6+d9) == 0
            // (mod 10)`) — and the account by its shape rules
            // (ASCII digits, length 4..=17; US bank account
            // numbers have no national checksum, so shape is the
            // whole of what can be verified, in the codec as here).
            // A codec `Invalid` maps to this core's InvalidAddress
            // carrying the codec's typed reason verbatim (same
            // mapping style as the BTC/EVM/XLM/XRP/ALGO/ADA/XDC/
            // HBAR/IOTA/XMR arms; the codec's reason types carry
            // no Display impl, so the verbatim form is their Debug
            // representation, e.g. `Routing(BadChecksum)`).
            //
            // This wiring FIXES the pre-wiring shape rule's
            // recorded defect: that rule (9-digit routing, colon,
            // 4–17-digit account) verified no checksum and no
            // prefix class at all, so it accepted any shape-valid
            // string — including `021000022:123456789`, whose
            // routing number is checksum-invalid and which the
            // codec rejects as Routing(BadChecksum) (pinned in
            // `fednow_checksum_invalid_rejected_by_core`). The
            // shape test's valid fixture `021000021:123456789`
            // needed NO swap: 021000021 is a published routing
            // number the codec verifies as Valid, so it stays
            // valid, now for a typed reason.
            //
            // CORE POLICY 1 — prefix classes (deliberate rule):
            // ALL codec-Valid prefix classes are ACCEPTED as
            // withdrawal destinations, including 00 (United
            // States Government). Analysis, on the merits: the
            // prefix class is a DESTINATION-VALIDITY fact — it
            // states what kind of institution the ABA assigned
            // the routing number to — and every assigned class
            // (00 government, 01–12 Federal Reserve district,
            // 21–32 thrift, 61–72 electronic, 80 traveller's
            // cheques) denotes a real, routable ABA destination;
            // the codec already rejects every UNASSIGNED prefix
            // as BadPrefixClass, which is the validity line.
            // Government routing numbers in particular identify
            // genuine payees (federal agencies and Treasury
            // destinations receive funds by routing/account like
            // any other destination), and no class is structurally
            // incapable of receiving the way an ADA reward address
            // carries no payment credential: a FedNow destination
            // is just routing + account, and both parts are fully
            // verified for every class. Whether a GIVEN
            // destination in any class can actually be reached
            // over FedNow today is a different question — partner
            // capability, policy 2 below — and must not be
            // smuggled into validity. Pinned by
            // `fednow_prefix_classes_policy_pinned`.
            //
            // CORE POLICY 2 — capability independence (deliberate
            // rule): address validation in this core NEVER depends
            // on partner state. The FedNow access class is
            // PARTNER-GATED (spec W-12 / quirk Q-33): the codec's
            // capability evaluator rests at PartnerRequired when
            // no partner is configured, and no partner is
            // configured anywhere in this core — there is no
            // partner type, field, or configuration here at all.
            // That resting state governs whether a withdrawal can
            // ever be ACTIVATED through a partner; it says nothing
            // about whether a destination string is a valid
            // destination, and validation and capability are
            // separate concerns in this core (exactly as a BTC
            // address validates with no broadcaster existing).
            // A future reader must NOT "fix" this arm to consult
            // partner state: doing so would make the same address
            // valid on one day and invalid the next as partners
            // come and go (Q-33: capability is per-partner,
            // per-user reported data), and would break every
            // already-recorded withdrawal's destination. The
            // withdrawal seam already expresses the partner gate
            // honestly — a FedNow withdrawal to a valid
            // destination stops at SeamBlocked like every other
            // rail's. Pinned by
            // `fednow_capability_independence_pinned`.
            match rail_fednow::classify_destination_colon_form(a) {
                rail_fednow::DestinationClassification::Valid { .. } => Ok(()),
                rail_fednow::DestinationClassification::Invalid { reason } => {
                    Err(WalletError::InvalidAddress {
                        asset: asset.to_string(),
                        reason: format!(
                            "FedNow destination failed full validation: {reason:?}"
                        ),
                    })
                }
            }
        }
        Rail::Swift => {
            // FULL destination validation via the rail-swift
            // codec: a destination containing `:` is classified
            // by `classify_destination_colon_form` (the
            // `<BIC>:<IBAN>` pair; BIC checked first), and a
            // destination without `:` is classified by
            // `classify_destination_iban_only` (the IBAN alone).
            // Between them the codec verifies the BIC in full
            // (ISO 9362: length 8/11, institution / country /
            // location / branch character classes per position,
            // with location semantics typed) and the IBAN in
            // full (ISO 13616: structure, the per-country total
            // length for the 31 countries in its SWIFT IBAN
            // Registry table, and the ISO 7064 MOD 97-10
            // checksum; print-format IBANs — groups separated by
            // single ASCII spaces — are accepted by the codec and
            // therefore here, normalised by the codec for
            // validation). A codec `Invalid` maps to this core's
            // InvalidAddress carrying the codec's typed reason
            // verbatim (same mapping style as the other arms;
            // the codec's reason types carry no Display impl, so
            // the verbatim form is their Debug representation,
            // e.g. `Iban(BadMod97)`).
            //
            // This wiring FIXES the pre-wiring shape rule's
            // recorded defects: that rule (IBAN shape 15..=34, or
            // BIC shape 8/11) verified no checksum and no
            // per-country length at all, so it accepted any
            // shape-valid string — including a mod-97-corrupt
            // IBAN and a mod-97-valid IBAN of the wrong length
            // for its country, both of which the codec rejects
            // (BadMod97 / WrongCountryLength; rail-swift's own
            // tests pin this consistency delta, and
            // `swift_mod97_corrupt_rejected_by_core` /
            // `swift_wrong_country_length_rejected_by_core` pin
            // it here). The shape test's valid IBAN fixture and
            // its invalid fixture `XX` needed NO swap: both agree
            // with the codec (the IBAN is codec-Valid; `XX` is
            // Iban(BadLength)). The BIC fixture DID need a swap —
            // see policy 2.
            //
            // CORE POLICY 1 — pair form (deliberate rule, an
            // EXPANSION of the pre-wiring accepted set): the
            // `<BIC>:<IBAN>` pair is ACCEPTED. Analysis, on the
            // merits: the pair is the usual cross-border SWIFT
            // destination shape — the BIC routes to the
            // institution, the IBAN identifies the account at
            // it — so it names strictly MORE than either single:
            // everything an IBAN-only destination identifies,
            // plus the institution it is held at. Rejecting the
            // most-identifying form while accepting the
            // less-identifying IBAN-only form would be backwards,
            // and accepting it breaks nothing already recorded:
            // expansion only adds destinations, it invalidates
            // none. Both components must still fully validate
            // (the codec checks the BIC first). Pinned by
            // `swift_pair_form_policy_pinned`.
            //
            // CORE POLICY 2 — BIC-only (deliberate rule, a
            // *** CHANGE TO EXISTING BEHAVIOUR ***): a bare BIC
            // is REJECTED as a withdrawal destination, where the
            // pre-wiring shape rule ACCEPTED it (the shape test's
            // valid fixtures included a bare BIC). Analysis, on
            // the merits: a BIC identifies an INSTITUTION, not an
            // account — the codec's own docs state a BIC alone
            // is not a payment destination, and its destination
            // API pointedly offers no BIC-only entry point (only
            // IBAN-only and the pair). A withdrawal addressed to
            // a BIC alone has no account to credit; accepting it
            // records a destination no partner could ever settle
            // to as stated. This is the ADA reward-address
            // precedent in this same function: a form that
            // carries no payment credential / account is rejected
            // as not-a-destination, however well-formed it is as
            // an identifier. The cost is stated plainly: a
            // destination recorded under the old rule as a bare
            // BIC no longer validates, and must be re-recorded
            // with its IBAN (alone or as a pair) — that is the
            // correct outcome, because the bare form never named
            // a payable destination. Detection is exact, not a
            // shape guess: a no-colon string that the codec
            // classifies as a Valid BIC (via `classify_bic`,
            // identifier validation) is rejected with the
            // BIC-only reason below, never with a misleading IBAN
            // reason; any other no-colon string goes to the
            // IBAN-only classifier and carries its typed reason.
            // Pinned by `swift_bic_only_policy_pinned`.
            //
            // CORE POLICY 3 — capability independence (deliberate
            // rule, the FedNow precedent): address validation in
            // this core NEVER depends on partner state. The Swift
            // access class is BANK-PARTNER (spec W-13; the codec's
            // ACCESS_CLASS_WITH_ROW is exactly this core's
            // `Rail::Swift.access_class()` string): the codec's
            // capability evaluator rests at PartnerRequired when
            // no partner is configured, and no partner is
            // configured anywhere in this core — there is no
            // partner type, field, or configuration here at all.
            // That resting state governs whether a withdrawal can
            // ever be ACTIVATED through a partner; it says nothing
            // about whether a destination string is a valid
            // destination, and validation and capability are
            // separate concerns in this core. A future reader must
            // NOT "fix" this arm to consult partner state: doing
            // so would make the same destination valid on one day
            // and invalid the next as partners come and go, and
            // would break every already-recorded withdrawal's
            // destination. The withdrawal seam already expresses
            // the partner gate honestly — a Swift withdrawal to a
            // valid destination stops at SeamBlocked like every
            // other rail's. Pinned by
            // `swift_capability_independence_pinned`.
            if a.contains(':') {
                match rail_swift::classify_destination_colon_form(a) {
                    rail_swift::DestinationClassification::Valid { .. } => Ok(()),
                    rail_swift::DestinationClassification::Invalid { reason } => {
                        Err(WalletError::InvalidAddress {
                            asset: asset.to_string(),
                            reason: format!(
                                "SWIFT destination failed full validation: {reason:?}"
                            ),
                        })
                    }
                }
            } else if matches!(
                rail_swift::classify_bic(a),
                rail_swift::BicClassification::Valid { .. }
            ) {
                Err(WalletError::InvalidAddress {
                    asset: asset.to_string(),
                    reason: "SWIFT BIC-only destination rejected: a BIC \
                             identifies an institution, not an account, so a \
                             BIC alone is not a payment destination; supply \
                             the IBAN alone or as a <BIC>:<IBAN> pair"
                        .to_string(),
                })
            } else {
                match rail_swift::classify_destination_iban_only(a) {
                    rail_swift::DestinationClassification::Valid { .. } => Ok(()),
                    rail_swift::DestinationClassification::Invalid { reason } => {
                        Err(WalletError::InvalidAddress {
                            asset: asset.to_string(),
                            reason: format!(
                                "SWIFT destination failed full validation: {reason:?}"
                            ),
                        })
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger_with_two() -> Ledger {
        let mut l = Ledger::new();
        l.create_account("alice-main", "alice").unwrap();
        l.create_account("bob-main", "bob").unwrap();
        l
    }

    fn fund(l: &mut Ledger, account: &str, asset: &str, decimal: &str) {
        let amt = l.parse_amount(asset, decimal).unwrap();
        l.confirm_deposit(
            1,
            account,
            asset,
            amt,
            "test funding via deposit seam",
            None,
        )
        .unwrap();
    }

    #[test]
    fn journal_unbalanced_rejected() {
        let mut l = ledger_with_two();
        let before = l.journal().len();
        let err = l
            .append_entry(
                1,
                EntryKind::Adjustment,
                vec![
                    Posting::new("alice-main", "BTC", -100),
                    Posting::new("bob-main", "BTC", 99),
                ],
                "bad",
                None,
            )
            .unwrap_err();
        assert_eq!(
            err,
            WalletError::UnbalancedEntry {
                asset: "BTC".to_string(),
                sum: -1
            }
        );
        assert_eq!(
            l.journal().len(),
            before,
            "failed append must leave journal untouched"
        );
        assert!(matches!(
            l.append_entry(
                1,
                EntryKind::Adjustment,
                vec![
                    Posting::new("alice-main", "BTC", -100),
                    Posting::new("bob-main", "ETH", 100),
                ],
                "bad2",
                None
            ),
            Err(WalletError::UnbalancedEntry { .. })
        ));
        assert_eq!(l.journal().len(), before);
    }

    #[test]
    fn balances_replay_matches_snapshot() {
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "BTC", "2.5");
        fund(&mut l, "alice-main", "USD-FEDNOW", "100.00");
        let amt = l.parse_amount("BTC", "0.75").unwrap();
        l.transfer(2, "alice-main", "bob-main", "BTC", amt, "pay bob", None)
            .unwrap();
        assert!(l.snapshot_matches_replay());
        assert_eq!(
            l.balance("alice-main", "BTC"),
            l.parse_amount("BTC", "1.75").unwrap()
        );
        assert_eq!(l.balance("bob-main", "BTC"), amt);
        assert_eq!(
            l.asset_balances("alice-main").get("USD-FEDNOW"),
            Some(&10_000)
        );
        let replay = l.replay_balances();
        assert_eq!(
            replay.get(&("bob-main".to_string(), "BTC".to_string())),
            Some(&amt)
        );
    }

    #[test]
    fn decimal_parse_format_exact_per_asset() {
        let l = Ledger::new();
        assert_eq!(l.parse_amount("BTC", "1.5").unwrap(), 150_000_000);
        assert_eq!(l.parse_amount("BTC", "0.00000001").unwrap(), 1);
        assert_eq!(l.format_amount("BTC", 150_000_000).unwrap(), "1.50000000");
        assert_eq!(l.format_amount("BTC", 1).unwrap(), "0.00000001");
        assert_eq!(l.parse_amount("USD-FEDNOW", "12.34").unwrap(), 1_234);
        assert_eq!(l.format_amount("USD-FEDNOW", 1_234).unwrap(), "12.34");
        assert_eq!(l.parse_amount("USD-FEDNOW", "-3.05").unwrap(), -305);
        assert_eq!(l.format_amount("USD-FEDNOW", -305).unwrap(), "-3.05");
        for (asset, s) in [
            ("BTC", "123.45678901"),
            ("ETH", "1.000000000000000001"),
            ("XLM", "9.1234567"),
        ] {
            let v = l.parse_amount(asset, s).unwrap();
            assert_eq!(
                l.parse_amount(asset, &l.format_amount(asset, v).unwrap())
                    .unwrap(),
                v,
                "{asset}"
            );
        }
        assert_eq!(
            l.parse_amount("BTC", "0.000000001").unwrap_err(),
            WalletError::OverPrecision {
                asset: "BTC".to_string(),
                decimals: 8,
                input: "0.000000001".to_string()
            }
        );
        assert!(matches!(
            l.parse_amount("USD-FEDNOW", "1.001"),
            Err(WalletError::OverPrecision { .. })
        ));
        assert!(matches!(
            l.parse_amount("BTC", "1.2.3"),
            Err(WalletError::InvalidAmount { .. })
        ));
        assert!(matches!(
            l.parse_amount("BTC", "abc"),
            Err(WalletError::InvalidAmount { .. })
        ));
        assert!(matches!(
            l.parse_amount("BTC", ""),
            Err(WalletError::InvalidAmount { .. })
        ));
    }

    #[test]
    fn internal_transfer_atomic_and_insufficient_funds() {
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "BTC", "1.0");
        let journal_len = l.journal().len();
        let too_much = l.parse_amount("BTC", "1.00000001").unwrap();
        let err = l
            .transfer(
                2,
                "alice-main",
                "bob-main",
                "BTC",
                too_much,
                "too much",
                None,
            )
            .unwrap_err();
        assert_eq!(
            err,
            WalletError::InsufficientFunds {
                account: "alice-main".to_string(),
                asset: "BTC".to_string(),
                available: 100_000_000,
                requested: 100_000_001,
            }
        );
        assert_eq!(err.funds_moved(), "no");
        assert_eq!(
            l.journal().len(),
            journal_len,
            "failed transfer must be atomic"
        );
        assert_eq!(l.balance("bob-main", "BTC"), 0);
        assert!(matches!(
            l.transfer(2, "alice-main", "bob-main", "BTC", 0, "z", None),
            Err(WalletError::NonPositiveAmount { .. })
        ));
        assert!(matches!(
            l.transfer(2, "alice-main", "bob-main", "BTC", -5, "n", None),
            Err(WalletError::NonPositiveAmount { .. })
        ));
        assert_eq!(l.journal().len(), journal_len);
        let amt = l.parse_amount("BTC", "0.4").unwrap();
        l.transfer(3, "alice-main", "bob-main", "BTC", amt, "ok", None)
            .unwrap();
        assert_eq!(l.balance("alice-main", "BTC"), 60_000_000);
        assert_eq!(l.balance("bob-main", "BTC"), 40_000_000);
        assert!(l.snapshot_matches_replay());
    }

    #[test]
    fn idempotent_transfer_no_double_post() {
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "XLM", "100");
        let amt = l.parse_amount("XLM", "25").unwrap();
        let key = Some("pay-2026-001".to_string());
        let first = l
            .transfer(2, "alice-main", "bob-main", "XLM", amt, "rent", key.clone())
            .unwrap();
        let journal_len = l.journal().len();
        let second = l
            .transfer(3, "alice-main", "bob-main", "XLM", amt, "rent", key)
            .unwrap();
        assert_eq!(first.id, second.id, "same key returns the original entry");
        assert_eq!(l.journal().len(), journal_len, "no double post");
        assert_eq!(l.balance("bob-main", "XLM"), amt, "credited exactly once");
    }

    struct FakeRailConfirmer {
        reference: String,
    }
    impl RailConfirmation for FakeRailConfirmer {
        fn confirm(&self, w: &Withdrawal) -> std::result::Result<String, String> {
            if w.state == WithdrawalState::Confirmed {
                Err("already confirmed".into())
            } else {
                Ok(self.reference.clone())
            }
        }
    }
    struct RefusingConfirmer;
    impl RailConfirmation for RefusingConfirmer {
        fn confirm(&self, _w: &Withdrawal) -> std::result::Result<String, String> {
            Err("rail unreachable".into())
        }
    }

    #[test]
    fn withdrawal_seam_blocked_never_confirmed_without_callback() {
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "BTC", "1.0");
        let amt = l.parse_amount("BTC", "0.25").unwrap();
        let w = l
            .request_withdrawal(
                2,
                "alice-main",
                "BTC",
                amt,
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                None,
            )
            .unwrap();
        assert_eq!(w.state, WithdrawalState::SeamBlocked);
        assert!(w
            .seam_reason
            .as_deref()
            .unwrap()
            .contains("no BTC rail client"));
        assert_eq!(l.balance("alice-main", "BTC"), 75_000_000);
        assert_eq!(l.balance(&escrow_account(Rail::Btc), "BTC"), amt);
        let journal_len = l.journal().len();
        assert!(l
            .confirm_withdrawal_via(3, &w.id, &RefusingConfirmer)
            .is_err());
        assert_eq!(
            l.withdrawal(&w.id).unwrap().state,
            WithdrawalState::SeamBlocked
        );
        assert_eq!(l.journal().len(), journal_len);
        let done = l
            .confirm_withdrawal_via(
                4,
                &w.id,
                &FakeRailConfirmer {
                    reference: "test-double-ref-1".to_string(),
                },
            )
            .unwrap();
        assert_eq!(done.state, WithdrawalState::Confirmed);
        assert_eq!(done.rail_reference.as_deref(), Some("test-double-ref-1"));
        assert_eq!(l.balance(&escrow_account(Rail::Btc), "BTC"), 0);
        assert_eq!(l.balance(EXTERNAL_ACCOUNT, "BTC"), -75_000_000);
        assert!(l.snapshot_matches_replay());
        let before = l.balance("alice-main", "BTC");
        assert!(matches!(
            l.request_withdrawal(5, "alice-main", "BTC", amt, "not-an-address", None),
            Err(WalletError::InvalidAddress { .. })
        ));
        assert_eq!(l.balance("alice-main", "BTC"), before);
    }

    #[test]
    fn deposit_seam_confirm() {
        let mut l = ledger_with_two();
        let amt = l.parse_amount("USD-FEDNOW", "42.50").unwrap();
        let e = l
            .confirm_deposit(
                1,
                "bob-main",
                "USD-FEDNOW",
                amt,
                "fednow credit (seam)",
                None,
            )
            .unwrap();
        assert_eq!(e.kind, EntryKind::Deposit);
        assert_eq!(l.balance("bob-main", "USD-FEDNOW"), 4_250);
        assert_eq!(l.balance(EXTERNAL_ACCOUNT, "USD-FEDNOW"), -4_250);
        assert!(matches!(
            l.confirm_deposit(1, "bob-main", "USD-FEDNOW", 0, "zero", None),
            Err(WalletError::NonPositiveAmount { .. })
        ));
        assert!(l.snapshot_matches_replay());
    }

    #[test]
    fn address_validation_per_rail_shapes() {
        let l = Ledger::new();
        let valid: &[(&str, String)] = &[
            (
                "BTC",
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            ),
            ("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string()),
            ("XRP", "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59".to_string()),
            (
                "XLM",
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_string(),
            ),
            ("XDC", format!("xdc{}", "a1".repeat(20))),
            (
                "ALGO",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ".to_string(),
            ),
            (
                "ADA",
                "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7".to_string(),
            ),
            ("HBAR", "0.0.123456".to_string()),
            (
                "IOTA",
                "iota1qrhacyfwlcnzkvzteumekfkrrwks98mpdm37cj4xx3drvmjvnep6xqgyzyx".to_string(),
            ),
            ("ETH", format!("0x{}", "ab".repeat(20))),
            (
                "XMR",
                "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBUS".to_string(),
            ),
            ("USDC", format!("0x{}", "cd".repeat(20))),
            ("USD-FEDNOW", "021000021:123456789".to_string()),
            ("USD-SWIFT", "DE89370400440532013000".to_string()),
        ];
        for (asset, addr) in valid {
            assert!(
                l.validate_address(asset, addr).is_ok(),
                "{asset} should accept {addr}"
            );
        }
        let invalid: &[(&str, &str)] = &[
            ("BTC", "bc1qshort"),
            ("BTC", "2A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            ("XRP", "x9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"),
            ("XLM", "GABC"),
            ("XDC", "0x0000000000000000000000000000000000000000"),
            (
                "ADA",
                "addr2qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            ),
            ("HBAR", "0.0"),
            ("HBAR", "a.b.c"),
            ("IOTA", "iota1qqq"),
            ("ETH", "0xZZZZ000000000000000000000000000000000000"),
            ("ETH", "ab00000000000000000000000000000000000000ab"),
            ("XMR", "4ABC"),
            ("USD-FEDNOW", "12345:123456789"),
            ("USD-FEDNOW", "021000021"),
            ("USD-SWIFT", "XX"),
            // BIC-only was a VALID fixture under the pre-wiring
            // shape rule; under the rail-swift wiring it is
            // rejected as not-a-destination (core policy 2 at the
            // Rail::Swift arm, pinned by
            // `swift_bic_only_policy_pinned`).
            ("USD-SWIFT", "DEUTDEFF"),
            ("BTC", ""),
        ];
        for (asset, addr) in invalid {
            assert!(
                l.validate_address(asset, addr).is_err(),
                "{asset} should reject {addr:?}"
            );
        }
        assert!(l.validate_address("ALGO", &"A".repeat(57)).is_err());
        assert!(l.validate_address("ALGO", &"a".repeat(58)).is_err());
        assert_eq!(l.assets().count(), 13);
        assert_eq!(Rail::all().len(), 13);
    }

    #[test]
    fn fee_posting_balances() {
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "USD-FEDNOW", "100.00");
        let amount = l.parse_amount("USD-FEDNOW", "30.00").unwrap();
        let fee = l.parse_amount("USD-FEDNOW", "0.50").unwrap();
        let e = l
            .transfer_with_fee(
                2,
                "alice-main",
                "bob-main",
                "USD-FEDNOW",
                amount,
                fee,
                "pay + fee",
                None,
            )
            .unwrap();
        assert_eq!(e.kind, EntryKind::Fee);
        assert_eq!(
            e.postings.iter().map(|p| p.amount).sum::<i128>(),
            0,
            "fee entry still balances"
        );
        assert_eq!(l.balance("alice-main", "USD-FEDNOW"), 10_000 - 3_000 - 50);
        assert_eq!(l.balance("bob-main", "USD-FEDNOW"), 3_000);
        assert_eq!(l.balance(FEE_ACCOUNT, "USD-FEDNOW"), 50);
        let journal_len = l.journal().len();
        assert!(matches!(
            l.transfer_with_fee(
                3,
                "bob-main",
                "alice-main",
                "USD-FEDNOW",
                3_000,
                1,
                "cant cover fee",
                None
            ),
            Err(WalletError::InsufficientFunds {
                available: 3_000,
                requested: 3_001,
                ..
            })
        ));
        assert_eq!(l.journal().len(), journal_len);
        assert!(l.snapshot_matches_replay());
    }

    // -- BTC full validation via rail-btc (L-49) ---------------------------
    //
    // Vectors are the rail-btc lane's published BIP-173 / BIP-350 /
    // Base58Check examples, reused verbatim; constructed cases are built
    // with the codec's own public encoders exactly as rail-btc's tests
    // build them.

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The core's rejection reason for a BTC address (panics if accepted).
    fn btc_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Btc, "BTC", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn btc_valid_addresses_still_accepted() {
        // Genesis P2PKH, a mainnet P2SH, BIP-173 segwit v0, BIP-350
        // taproot — all mainnet, all must pass full validation.
        for addr in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        ] {
            assert!(
                validate_address_for_rail(Rail::Btc, "BTC", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
                .is_ok()
        );
    }

    #[test]
    fn btc_bad_checksum_rejected_by_core() {
        // Base58Check: genesis address with the last character altered —
        // shape-valid under the old rule, checksum-invalid in fact.
        let r = btc_err("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb");
        assert!(r.contains("checksum"), "{r}");
        // Bech32: BIP-173 published invalid-checksum segwit address.
        let r = btc_err("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty");
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn btc_wrong_variant_rejected_by_core() {
        // Taproot (v1) payload carrying a Bech32 checksum instead of
        // Bech32m: the checksum itself verifies, the variant is wrong
        // for the witness version (BIP-350). Built with the codec's own
        // encoder, mirroring rail-btc's taproot-variant test.
        let tap = rail_btc::decode_address(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        )
        .unwrap();
        let mut data = vec![1u8];
        data.extend(rail_btc::convertbits(&tap.program, 8, 5, true).unwrap());
        let wrong = rail_btc::bech32_encode("bc", &data, rail_btc::Variant::Bech32).unwrap();
        let r = btc_err(&wrong);
        assert!(r.contains("wrong checksum variant"), "{r}");
        // Symmetric: a v0 payload carrying a Bech32m checksum.
        let prog20 = hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6");
        let mut data0 = vec![0u8];
        data0.extend(rail_btc::convertbits(&prog20, 8, 5, true).unwrap());
        let wrong0 =
            rail_btc::bech32_encode("bc", &data0, rail_btc::Variant::Bech32m).unwrap();
        let r = btc_err(&wrong0);
        assert!(r.contains("wrong checksum variant"), "{r}");
    }

    #[test]
    fn btc_bad_program_length_rejected_by_core() {
        // Segwit v0 with a 16-byte program and a VALID checksum: v0
        // programs must be exactly 20 or 32 bytes. (The same codec rule
        // family rejects non-zero / excess convertbits padding.)
        let mut d = vec![0u8];
        d.extend(rail_btc::convertbits(&[1u8; 16], 8, 5, true).unwrap());
        let bad_len = rail_btc::bech32_encode("bc", &d, rail_btc::Variant::Bech32).unwrap();
        let r = btc_err(&bad_len);
        assert!(r.contains("program length"), "{r}");
    }

    #[test]
    fn btc_bad_version_byte_rejected_by_core() {
        // Valid Base58Check checksum but version byte 0x42, which is not
        // one of the four recognised address versions. Built on the
        // genesis hash160 via the codec's encoder, as in rail-btc.
        let hash = hex_bytes("62e907b15cbf27d5425399ebf6f0fb50ebb88f18");
        let weird = rail_btc::base58check_encode(0x42, &hash);
        let r = btc_err(&weird);
        assert!(r.contains("version byte"), "{r}");
    }

    #[test]
    fn btc_mainnet_only_strictness_pinned() {
        // Pins the core policy documented at the Rail::Btc arm: codec
        // validity is necessary but not sufficient — the core serves the
        // owner's real (mainnet) wallet.
        //
        // ACCEPTED divergence from the old shape rule: all-uppercase
        // bech32 is the same mainnet address (BIP-173) and now passes.
        assert!(validate_address_for_rail(
            Rail::Btc,
            "BTC",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
        )
        .is_ok());
        // REJECTED: testnet forms (codec-Valid) — published testnet
        // P2PKH and BIP-173 testnet segwit v0.
        for addr in [
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        ] {
            assert!(
                matches!(
                    rail_btc::classify(addr),
                    rail_btc::Classification::Valid { .. }
                ),
                "premise: codec accepts {addr}"
            );
            let r = btc_err(addr);
            assert!(r.contains("mainnet-only"), "{addr}: {r}");
        }
        // REJECTED: regtest segwit (codec-Valid), built by the codec.
        let reg = rail_btc::encode_address(
            "bcrt",
            0,
            &hex_bytes("751e76e8199196d454941c45d1b3a323f1433bd6"),
        )
        .unwrap();
        assert!(matches!(
            rail_btc::classify(&reg),
            rail_btc::Classification::Valid { .. }
        ));
        let r = btc_err(&reg);
        assert!(r.contains("mainnet-only"), "{r}");
        // REJECTED: unknown-HRP segwit (codec-Valid, network None) —
        // mainnet cannot be established.
        let r = btc_err("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty");
        assert!(r.contains("mainnet-only"), "{r}");
        // REJECTED: future witness version on mainnet (BIP-350 v2,
        // codec-Valid) — not a destination kind the core supports yet.
        assert!(matches!(
            rail_btc::classify("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"),
            rail_btc::Classification::Valid { .. }
        ));
        let r = btc_err("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs");
        assert!(r.contains("future witness version"), "{r}");
    }

    // -- EVM full validation via rail-evm (L-52) --------------------------
    //
    // Vectors are the official EIP-55 published examples, reused verbatim
    // from rail-evm's tests; the bad-checksum case is a checksummed
    // vector with one letter's case flipped, exactly as rail-evm builds
    // its invalid class.

    /// The core's rejection reason for an EVM-rail address (panics if accepted).
    fn evm_err(rail: Rail, asset: &str, addr: &str) -> String {
        match validate_address_for_rail(rail, asset, addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn evm_checksummed_valid_accepted() {
        // Official EIP-55 checksummed vectors: premise first (the codec
        // classifies each as ChecksummedValid), then the core accepts.
        for addr in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(
                rail_evm::classify(addr),
                rail_evm::Classification::Valid {
                    checksum: rail_evm::ChecksumState::ChecksummedValid
                },
                "premise: codec checksummed-valid {addr}"
            );
            assert!(
                validate_address_for_rail(Rail::Evm, "ETH", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address("ETH", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
                .is_ok()
        );
    }

    #[test]
    fn evm_bad_checksum_rejected_by_core() {
        // A checksummed vector with one letter's case flipped: shape-valid
        // under the old rule, checksum-invalid in fact. This is the
        // codec's core value and MUST be rejected.
        let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(
            rail_evm::classify(bad),
            rail_evm::Classification::Invalid {
                reason: rail_evm::InvalidReason::BadChecksum
            },
            "premise: codec rejects flipped-case vector as BadChecksum"
        );
        let r = evm_err(Rail::Evm, "ETH", bad);
        assert!(r.contains("checksum"), "{r}");
        // A second flipped vector, from another official checksummed form.
        let bad2 = "0xfb6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
        assert_eq!(
            rail_evm::classify(bad2),
            rail_evm::Classification::Invalid {
                reason: rail_evm::InvalidReason::BadChecksum
            },
            "premise: codec rejects second flipped vector as BadChecksum"
        );
        let r = evm_err(Rail::Evm, "ETH", bad2);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn evm_unchecksummed_policy_pinned() {
        // Pins the core policy documented at the Rail::Evm arm: ACCEPT
        // unchecksummed all-lower / all-upper addresses (valid EIP-55
        // format, no checksum protection). Premise first — the codec
        // classifies them Valid with the unchecksummed states — then
        // the core behaviour.
        let lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let upper = "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
        assert_eq!(
            rail_evm::classify(lower),
            rail_evm::Classification::Valid {
                checksum: rail_evm::ChecksumState::AllLower
            },
            "premise: codec flags all-lower as unchecksummed AllLower"
        );
        assert_eq!(
            rail_evm::classify(upper),
            rail_evm::Classification::Valid {
                checksum: rail_evm::ChecksumState::AllUpper
            },
            "premise: codec flags all-upper as unchecksummed AllUpper"
        );
        assert!(
            validate_address_for_rail(Rail::Evm, "ETH", lower).is_ok(),
            "policy: all-lower accepted"
        );
        assert!(
            validate_address_for_rail(Rail::Evm, "ETH", upper).is_ok(),
            "policy: all-upper accepted"
        );
    }

    #[test]
    fn evm_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum
        // (covered above): BadPrefix, BadLength, BadHex. Premise first
        // (codec reason), then the core rejects carrying that reason.
        for (addr, reason, needle) in [
            (
                "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
                rail_evm::InvalidReason::BadPrefix,
                "missing 0x prefix",
            ),
            (
                "0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
                rail_evm::InvalidReason::BadPrefix,
                "missing 0x prefix",
            ),
            (
                "0x5aaeb605",
                rail_evm::InvalidReason::BadLength,
                "40 hex chars",
            ),
            (
                "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00",
                rail_evm::InvalidReason::BadLength,
                "40 hex chars",
            ),
            (
                "0xZZZZeb6053f3e94c9b9a09f33669435e7ef1beae",
                rail_evm::InvalidReason::BadHex,
                "non-hex",
            ),
        ] {
            assert_eq!(
                rail_evm::classify(addr),
                rail_evm::Classification::Invalid { reason },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = evm_err(Rail::Evm, "ETH", addr);
            assert!(r.contains(needle), "{addr}: {r}");
        }
    }

    #[test]
    fn circle_addresses_get_full_eip55_validation() {
        // Pins the shared-arm decision documented at the
        // Rail::Evm | Rail::Circle arm: Circle/USDC addresses ARE EVM
        // addresses, so Circle gets the same full EIP-55 validation —
        // checksummed-valid accepted, bad checksum rejected, and the
        // same unchecksummed policy (all-lower / all-upper accepted).
        let checksummed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert!(
            validate_address_for_rail(Rail::Circle, "USDC", checksummed).is_ok(),
            "circle should accept checksummed-valid"
        );
        let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(
            rail_evm::classify(bad),
            rail_evm::Classification::Invalid {
                reason: rail_evm::InvalidReason::BadChecksum
            },
            "premise: codec rejects flipped-case vector as BadChecksum"
        );
        let r = evm_err(Rail::Circle, "USDC", bad);
        assert!(r.contains("checksum"), "{r}");
        assert!(
            validate_address_for_rail(
                Rail::Circle,
                "USDC",
                "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
            )
            .is_ok(),
            "circle policy: all-lower accepted"
        );
        assert!(
            validate_address_for_rail(
                Rail::Circle,
                "USDC",
                "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED"
            )
            .is_ok(),
            "circle policy: all-upper accepted"
        );
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("USDC", checksummed).is_ok());
        assert!(l.validate_address("USDC", bad).is_err());
    }

    // -- XLM full StrKey validation via rail-xlm (L-57) -------------------
    //
    // Vectors are rail-xlm's published vectors, reused verbatim: the
    // all-zero account (the network's well-known burn address) and the
    // payload 0x00..=0x1F account / secret-seed pair, each computed
    // independently from the StrKey spec in rail-xlm's lane.

    /// The core's rejection reason for an XLM address (panics if accepted).
    fn xlm_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Xlm, "XLM", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn xlm_valid_strkey_accepted() {
        // The CRC-valid zero address and one non-trivial CRC-valid
        // address from rail-xlm's vectors. Premise first (the codec
        // classifies each as Valid), then the core accepts.
        for addr in [
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX",
        ] {
            assert_eq!(
                rail_xlm::classify(addr),
                rail_xlm::Classification::Valid,
                "premise: codec accepts {addr}"
            );
            assert!(
                validate_address_for_rail(Rail::Xlm, "XLM", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "XLM",
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
            )
            .is_ok()
        );
    }

    #[test]
    fn xlm_bad_checksum_rejected_by_core() {
        // A one-char flip of a valid address: the zero address with its
        // last character flipped F -> E — shape-valid under the old
        // rule, CRC-invalid in fact.
        let bad = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHE";
        assert_eq!(
            rail_xlm::classify(bad),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::BadChecksum
            },
            "premise: codec rejects one-char flip as BadChecksum"
        );
        let r = xlm_err(bad);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn xlm_secret_seed_not_an_account_address() {
        // A valid-CRC S… secret seed from rail-xlm's test data (same
        // payload 0x00..=0x1F as the SEQ account, version 0x90): it is
        // a valid StrKey of a different, secret class and must be
        // rejected by the core's account validation, with the reason
        // naming the class.
        let seed = "SAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6NKI";
        assert_eq!(
            rail_xlm::decode_strkey(seed).unwrap().0,
            rail_xlm::StrKeyVersion::Ed25519SecretSeed,
            "premise: generic codec layer identifies the string as a secret seed"
        );
        assert_eq!(
            rail_xlm::classify(seed),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::BadVersion {
                    version: rail_xlm::StrKeyVersion::Ed25519SecretSeed
                }
            },
            "premise: codec rejects secret seed for account class as BadVersion"
        );
        let r = xlm_err(seed);
        assert!(r.contains("secret seed"), "{r}");
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("XLM", seed).is_err());
    }

    #[test]
    fn xlm_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum /
        // BadVersion (covered above): InvalidChar (lowercase and a
        // forbidden Base32 character) and BadLength. Premise first
        // (codec reason), then the core rejects carrying that reason.
        let zero = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let lower = zero.to_lowercase();
        assert_eq!(
            rail_xlm::classify(&lower),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::InvalidChar('g')
            },
            "premise: codec rejects lowercase as InvalidChar('g')"
        );
        let r = xlm_err(&lower);
        assert!(r.contains("invalid base32 character"), "{r}");

        let mut bad_char =
            "GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX".to_string();
        bad_char.replace_range(5..6, "0");
        assert_eq!(
            rail_xlm::classify(&bad_char),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::InvalidChar('0')
            },
            "premise: codec rejects '0' as InvalidChar('0')"
        );
        let r = xlm_err(&bad_char);
        assert!(r.contains("invalid base32 character"), "{r}");

        assert_eq!(
            rail_xlm::classify("GABC"),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::BadLength { decoded_bytes: 2 }
            },
            "premise: codec rejects short string as BadLength"
        );
        let r = xlm_err("GABC");
        assert!(r.contains("decoded to 2 bytes"), "{r}");

        let short55 = &zero[..55];
        assert_eq!(
            rail_xlm::classify(short55),
            rail_xlm::Classification::Invalid {
                reason: rail_xlm::InvalidReason::BadLength { decoded_bytes: 34 }
            },
            "premise: codec rejects 55-char string as BadLength"
        );
        let r = xlm_err(short55);
        assert!(r.contains("decoded to 34 bytes"), "{r}");
    }

    // -- XRP full validation via rail-xrp (L-68) --------------------------
    //
    // Vectors are rail-xrp's pinned vectors, reused verbatim: the genesis
    // classic address, the all-zero AccountID classic address, the second
    // published classic <-> X pair's classic form, and the published /
    // independently computed X-address examples (mainnet and testnet,
    // with and without tags) from rail-xrp's tests.

    /// The core's rejection reason for an XRP address (panics if accepted).
    fn xrp_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Xrp, "XRP", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn xrp_valid_classic_accepted() {
        // The genesis classic address (also this module's pre-existing
        // shape-test fixture — a real, checksum-valid classic address,
        // so it stays untouched), the all-zero AccountID classic
        // address, and a second published classic form. Premise first
        // (the codec classifies each as Valid Classic), then the core
        // accepts.
        for addr in [
            "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
            "rrrrrrrrrrrrrrrrrrrrrhoLvTp",
            "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf",
        ] {
            assert_eq!(
                rail_xrp::classify(addr),
                rail_xrp::Classification::Valid {
                    kind: rail_xrp::AddressKind::Classic
                },
                "premise: codec accepts {addr} as Classic"
            );
            assert!(
                validate_address_for_rail(Rail::Xrp, "XRP", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address("XRP", "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59")
                .is_ok()
        );
    }

    #[test]
    fn xrp_bad_checksum_rejected_by_core() {
        // The genesis classic address with its last character altered:
        // shape-valid under the old rule, checksum-invalid in fact.
        // The codec's typed reason must surface in the core's error.
        let bad = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk58";
        assert_eq!(
            rail_xrp::classify(bad),
            rail_xrp::Classification::Invalid {
                reason: rail_xrp::InvalidReason::BadChecksum
            },
            "premise: codec rejects altered genesis address as BadChecksum"
        );
        let r = xrp_err(bad);
        assert!(r.contains("checksum"), "{r}");
        assert!(r.contains("double-SHA256"), "{r}");
    }

    #[test]
    fn xrp_xaddress_policy_pinned() {
        // Pins the classic-only core policy documented at the
        // Rail::Xrp arm: mainnet X-addresses are codec-Valid but are
        // REJECTED by the core as an unsupported destination kind
        // (the core does not model the destination tag an X-address
        // packs), for both the no-tag and tagged forms. Premise first
        // — the codec classifies each as Valid XAddress on Mainnet —
        // then the core behaviour.
        for (addr, tag) in [
            ("X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ", None),
            ("X7AcgcsBL6XDcUb289X4mJ8djcdyKaHcqA3bkjhpzdaYpQr", Some(12345)),
        ] {
            assert_eq!(
                rail_xrp::classify(addr),
                rail_xrp::Classification::Valid {
                    kind: rail_xrp::AddressKind::XAddress {
                        network: rail_xrp::Network::Mainnet,
                        tag
                    }
                },
                "premise: codec accepts {addr} as mainnet X-address"
            );
            let r = xrp_err(addr);
            assert!(r.contains("classic-only"), "{addr}: {r}");
            assert!(r.contains("X-address"), "{addr}: {r}");
        }
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "XRP",
                "X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ"
            )
            .is_err()
        );
    }

    #[test]
    fn xrp_testnet_policy_pinned() {
        // Pins the mainnet-only core policy documented at the
        // Rail::Xrp arm, consistently with the BTC arm: testnet forms
        // are REJECTED even though the codec classifies them Valid.
        //
        // Testnet X-addresses (T…, prefix [0x04, 0x93]): the published
        // tagged testnet example and the genesis no-tag testnet form
        // from rail-xrp's vectors. The core's reason names the
        // mainnet-only rule distinctly from the classic-only rule.
        for (addr, tag) in [
            ("T7oKJ3q7s94kDH6tpkBowhetT1JKfcfdSCmAXbS75iATyLD", Some(123)),
            ("T719a5UwUCnEs54UsxG9CJYYDhwmFCqkr7wxCcNcfZ6p5GZ", None),
        ] {
            assert_eq!(
                rail_xrp::classify(addr),
                rail_xrp::Classification::Valid {
                    kind: rail_xrp::AddressKind::XAddress {
                        network: rail_xrp::Network::Testnet,
                        tag
                    }
                },
                "premise: codec accepts {addr} as testnet X-address"
            );
            let r = xrp_err(addr);
            assert!(r.contains("mainnet-only"), "{addr}: {r}");
            assert!(r.contains("testnet"), "{addr}: {r}");
        }
        // Classic form: classic addresses carry no network marker, so
        // there is no accepted classic testnet form distinct from
        // mainnet — the only accepted classic version byte is 0x00,
        // and a checksummed string carrying any other version byte
        // (rail-xrp's version-0x01 vector) is rejected by the codec
        // as BadVersion and by the core carrying that reason.
        let bad_version = "YxwvzhdpttbmU5oxRSiJufTiCzW4YdEvs";
        assert_eq!(
            rail_xrp::classify(bad_version),
            rail_xrp::Classification::Invalid {
                reason: rail_xrp::InvalidReason::BadVersion { version: 0x01 }
            },
            "premise: codec rejects non-0x00 classic version as BadVersion"
        );
        let r = xrp_err(bad_version);
        assert!(r.contains("version"), "{r}");
    }

    #[test]
    fn xrp_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum /
        // BadVersion (covered above): InvalidChar and BadLength.
        // Premise first (codec reason), then the core rejects
        // carrying that reason.
        let bad_char = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk50";
        assert_eq!(
            rail_xrp::classify(bad_char),
            rail_xrp::Classification::Invalid {
                reason: rail_xrp::InvalidReason::InvalidChar('0')
            },
            "premise: codec rejects '0' as InvalidChar('0')"
        );
        let r = xrp_err(bad_char);
        assert!(r.contains("invalid base58"), "{r}");

        assert_eq!(
            rail_xrp::classify("rABC"),
            rail_xrp::Classification::Invalid {
                reason: rail_xrp::InvalidReason::BadLength { decoded_bytes: 4 }
            },
            "premise: codec rejects short string as BadLength"
        );
        let r = xrp_err("rABC");
        assert!(r.contains("decoded to 4 bytes"), "{r}");
    }

    // -- ALGO full validation via rail-algo (L-71) ------------------------
    //
    // Vectors are rail-algo's pinned vectors, reused verbatim: the
    // Algorand zero address (32 zero bytes + checksum 0c74e554), the
    // public key 0x00..=0x1F address, and the all-0xFF public key
    // address, each computed independently from the Algorand spec in
    // rail-algo's lane.

    /// The core's rejection reason for an ALGO address (panics if accepted).
    fn algo_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Algo, "ALGO", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn algo_valid_addresses_accepted() {
        // The zero address and two more codec-pinned vectors.
        // Premise first (the codec classifies each as Valid), then
        // the core accepts.
        for addr in [
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
            "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP7MUPJQE",
            "7777777777777777777777777777777777777777777777777774MSJUVU",
        ] {
            assert_eq!(
                rail_algo::classify(addr),
                rail_algo::Classification::Valid,
                "premise: codec accepts {addr}"
            );
            assert!(
                validate_address_for_rail(Rail::Algo, "ALGO", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "ALGO",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
            )
            .is_ok()
        );
    }

    #[test]
    fn algo_bad_checksum_rejected_by_core() {
        // The zero address with its last character altered: shape-valid
        // under the old rule, checksum-invalid in fact. The codec's
        // typed reason must surface in the core's error.
        let bad = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKA";
        assert_eq!(
            rail_algo::classify(bad),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::BadChecksum
            },
            "premise: codec rejects altered zero address as BadChecksum"
        );
        let r = algo_err(bad);
        assert!(r.contains("checksum"), "{r}");
        assert!(r.contains("SHA-512/256"), "{r}");
        // The pre-wiring shape fixture "A" x 58 is likewise
        // checksum-invalid under the real codec (it decodes to 32
        // zero bytes + a zero checksum, while the real checksum of
        // the zero key is 0c74e554) — which is why the shape test's
        // ALGO fixture was swapped for the zero address above.
        assert_eq!(
            rail_algo::classify(&"A".repeat(58)),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::BadChecksum
            },
            "premise: codec rejects \"A\" x 58 as BadChecksum"
        );
        let r = algo_err(&"A".repeat(58));
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn algo_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum
        // (covered above): InvalidChar (lowercase and a forbidden
        // Base32 character) and BadLength. Premise first (codec
        // reason), then the core rejects carrying that reason.
        let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ";
        let lower = zero.to_lowercase();
        assert_eq!(
            rail_algo::classify(&lower),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::InvalidChar('a')
            },
            "premise: codec rejects lowercase as InvalidChar('a')"
        );
        let r = algo_err(&lower);
        assert!(r.contains("invalid base32 character"), "{r}");

        let mut bad_char = zero.to_string();
        bad_char.replace_range(5..6, "0");
        assert_eq!(
            rail_algo::classify(&bad_char),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::InvalidChar('0')
            },
            "premise: codec rejects '0' as InvalidChar('0')"
        );
        let r = algo_err(&bad_char);
        assert!(r.contains("invalid base32 character"), "{r}");

        assert_eq!(
            rail_algo::classify("AAAA"),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::BadLength { decoded_bytes: 2 }
            },
            "premise: codec rejects short string as BadLength"
        );
        let r = algo_err("AAAA");
        assert!(r.contains("decoded to 2 bytes"), "{r}");

        assert_eq!(
            rail_algo::classify(&"A".repeat(57)),
            rail_algo::Classification::Invalid {
                reason: rail_algo::InvalidReason::BadLength { decoded_bytes: 35 }
            },
            "premise: codec rejects 57-char string as BadLength"
        );
        let r = algo_err(&"A".repeat(57));
        assert!(r.contains("decoded to 35 bytes"), "{r}");
    }

    // -- ADA full validation via rail-ada (L-74) --------------------------
    //
    // Vectors are rail-ada's pinned vectors, reused verbatim: the
    // mainnet base / enterprise / reward addresses, the testnet base /
    // reward addresses, the bad-checksum base address, and the
    // Byron-shaped string, each computed independently from the
    // Shelley / CIP-19 spec in rail-ada's lane.

    /// The core's rejection reason for an ADA address (panics if accepted).
    fn ada_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Ada, "ADA", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn ada_valid_mainnet_payment_accepted() {
        // The mainnet base address (also this module's shape-test
        // fixture after the L-74 swap) and the mainnet enterprise
        // address from rail-ada's vectors: both are payment classes
        // on mainnet. Premise first (the codec classifies each as
        // Valid with its class / network), then the core accepts.
        assert_eq!(
            rail_ada::classify(
                "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7"
            ),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Base,
                network: rail_ada::Network::Mainnet,
                has_stake_part: true
            },
            "premise: codec accepts mainnet base address"
        );
        assert!(
            validate_address_for_rail(
                Rail::Ada,
                "ADA",
                "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7"
            )
            .is_ok(),
            "core should accept mainnet base address"
        );
        assert_eq!(
            rail_ada::classify(
                "addr1vyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcjrvarg"
            ),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Enterprise,
                network: rail_ada::Network::Mainnet,
                has_stake_part: false
            },
            "premise: codec accepts mainnet enterprise address"
        );
        assert!(
            validate_address_for_rail(
                Rail::Ada,
                "ADA",
                "addr1vyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcjrvarg"
            )
            .is_ok(),
            "core should accept mainnet enterprise address"
        );
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "ADA",
                "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7"
            )
            .is_ok()
        );
    }

    #[test]
    fn ada_bad_checksum_rejected_by_core() {
        // The mainnet base address with its last character altered:
        // shape-valid under the old rule, checksum-invalid in fact.
        // The codec's typed reason must surface in the core's error.
        let bad = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuumq";
        assert_eq!(
            rail_ada::classify(bad),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::BadChecksum
            },
            "premise: codec rejects altered base address as BadChecksum"
        );
        let r = ada_err(bad);
        assert!(r.contains("checksum"), "{r}");
        // The pre-wiring shape fixture "addr1" + "q" x 53 is likewise
        // checksum-invalid under the real codec — which is why the
        // shape test's ADA fixture was swapped for the codec-valid
        // mainnet base address above.
        let old_fixture = format!("addr1{}", "q".repeat(53));
        assert_eq!(
            rail_ada::classify(&old_fixture),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::BadChecksum
            },
            "premise: codec rejects \"addr1\" + \"q\" x 53 as BadChecksum"
        );
        let r = ada_err(&old_fixture);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn ada_testnet_policy_pinned() {
        // Pins the mainnet-only core policy documented at the
        // Rail::Ada arm, following the BTC precedent: testnet forms
        // are REJECTED even though the codec classifies them Valid.
        // Premise first — the codec classifies each as Valid on
        // Testnet — then the core behaviour, with the reason naming
        // the mainnet-only rule distinctly.
        assert_eq!(
            rail_ada::classify(
                "addr_test1qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyfzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qwzdgzn"
            ),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Base,
                network: rail_ada::Network::Testnet,
                has_stake_part: true
            },
            "premise: codec accepts testnet base address"
        );
        let r = ada_err(
            "addr_test1qqg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyfzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qwzdgzn",
        );
        assert!(r.contains("mainnet-only"), "{r}");
        assert!(r.contains("testnet"), "{r}");
        // A testnet reward address is likewise codec-Valid, and the
        // testnet rejection is matched before the reward-class rule
        // (as the XRP arm matches testnet X-addresses first), so its
        // reason is the mainnet-only rule, not the class rule.
        assert_eq!(
            rail_ada::classify(
                "stake_test1uq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsw4fsh7"
            ),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Reward,
                network: rail_ada::Network::Testnet,
                has_stake_part: true
            },
            "premise: codec accepts testnet reward address"
        );
        let r = ada_err(
            "stake_test1uq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsw4fsh7",
        );
        assert!(r.contains("mainnet-only"), "{r}");
        assert!(r.contains("testnet"), "{r}");
    }

    #[test]
    fn ada_reward_class_policy_pinned() {
        // Pins the payment-only core policy documented at the
        // Rail::Ada arm: a mainnet reward (stake) address is
        // codec-Valid but is REJECTED by the core as an unsupported
        // destination kind (it carries a stake credential only, no
        // payment credential, so a withdrawal to it is not a
        // spendable payment) — the XRP X-address precedent.
        // Premise first, then the core behaviour.
        let reward = "stake1uxs2rg4r5jj6dfag4x42ht9d46hmpvdjkw6ttd4hhzum4wc6h3hpw";
        assert_eq!(
            rail_ada::classify(reward),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Reward,
                network: rail_ada::Network::Mainnet,
                has_stake_part: true
            },
            "premise: codec accepts mainnet reward address"
        );
        let r = ada_err(reward);
        assert!(r.contains("reward"), "{r}");
        assert!(r.contains("payment destinations only"), "{r}");
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("ADA", reward).is_err());
    }

    #[test]
    fn ada_byron_rejected_by_core() {
        // A Byron-shaped string (the rail-ada shape fixture: known
        // Byron prefix + Base58 charset): the codec rejects it as
        // the named UnsupportedByron class, and the core surfaces
        // that typed reason. Premise first, then the core behaviour.
        let byron = "Ae2tdPwUPEZ99999999999999999999999999999999999999999999999999999999999999999999999999999999";
        assert_eq!(
            rail_ada::classify(byron),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::UnsupportedByron
            },
            "premise: codec rejects Byron-shaped string as UnsupportedByron"
        );
        let r = ada_err(byron);
        assert!(r.contains("Byron"), "{r}");
    }

    #[test]
    fn ada_uppercase_policy_pinned() {
        // Pins the uppercase core policy documented at the
        // Rail::Ada arm: ACCEPT all-uppercase Bech32 forms — BIP-173
        // defines them as the same address and the codec classifies
        // them Valid, so codec validity is the whole rule (as with
        // the BTC arm's all-uppercase acceptance). Premise first —
        // the codec classifies the uppercase form Valid with the
        // same class / network — then the core behaviour.
        let upper = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7"
            .to_ascii_uppercase();
        assert_eq!(
            rail_ada::classify(&upper),
            rail_ada::Classification::Valid {
                class: rail_ada::AddressClass::Base,
                network: rail_ada::Network::Mainnet,
                has_stake_part: true
            },
            "premise: codec accepts all-uppercase mainnet base address"
        );
        assert!(
            validate_address_for_rail(Rail::Ada, "ADA", &upper).is_ok(),
            "policy: all-uppercase accepted"
        );
    }

    #[test]
    fn ada_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum /
        // UnsupportedByron (covered above): UnknownHrp, MixedCase,
        // and BadLength. Premise first (codec reason), then the core
        // rejects carrying that reason.
        let unknown_hrp = "xyz1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asz3xe8z";
        assert_eq!(
            rail_ada::classify(unknown_hrp),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::UnknownHrp
            },
            "premise: codec rejects unknown HRP as UnknownHrp"
        );
        let r = ada_err(unknown_hrp);
        assert!(r.contains("unknown Shelley HRP"), "{r}");

        let mixed = "Addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xaq5x328f9956n632d24wk2mt40kzcm9va5kkmt0w9eh2asstuum7";
        assert_eq!(
            rail_ada::classify(mixed),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::MixedCase
            },
            "premise: codec rejects mixed-case string as MixedCase"
        );
        let r = ada_err(mixed);
        assert!(r.contains("mixes upper and lower case"), "{r}");

        let truncated = "addr1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcd6ka2g";
        assert_eq!(
            rail_ada::classify(truncated),
            rail_ada::Classification::Invalid {
                reason: rail_ada::InvalidReason::BadLength {
                    expected: 57,
                    actual: 29
                }
            },
            "premise: codec rejects truncated base payload as BadLength"
        );
        let r = ada_err(truncated);
        assert!(r.contains("bad payload length"), "{r}");
    }

    // -- XDC full validation via rail-xdc (L-77) -------------------------
    //
    // Vectors are rail-xdc's pinned vectors, reused verbatim: EIP-55's
    // first official checksummed account respelled with `xdc`, the
    // xdc.dev integration guide's example account, and the Keylo wallet
    // guide's example account — each published under both prefixes with
    // one identical capitalisation that plain EIP-55 over the bare hex
    // reproduces, as established in rail-xdc's lane.

    /// The core's rejection reason for an XDC address (panics if accepted).
    fn xdc_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Xdc, "XDC", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn xdc_valid_checksummed_accepted() {
        // Checksummed xdc-native vectors from rail-xdc's tests.
        // Premise first (the codec classifies each as Valid in the
        // Xdc form with a verified checksum), then the core accepts.
        for addr in [
            "xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "xdcA4e66f4Cc17752f331eaC6A20C00756156719519",
            "xdc71C7656EC7ab88b098defB751B7401B5f6d8976F",
        ] {
            assert_eq!(
                rail_xdc::classify(addr),
                rail_xdc::Classification::Valid {
                    form: rail_xdc::AddressForm::Xdc,
                    checksum: rail_xdc::ChecksumState::ChecksummedValid
                },
                "premise: codec accepts {addr} as checksummed xdc-native"
            );
            assert!(
                validate_address_for_rail(Rail::Xdc, "XDC", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(
            l.validate_address("XDC", "xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
                .is_ok()
        );
    }

    #[test]
    fn xdc_bad_checksum_rejected_by_core() {
        // A checksummed vector with one letter's case flipped:
        // shape-valid under the old rule, checksum-invalid in fact.
        // The codec's typed reason must surface in the core's error.
        let bad = "xdc5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(
            rail_xdc::classify(bad),
            rail_xdc::Classification::Invalid {
                reason: rail_xdc::InvalidReason::BadChecksum
            },
            "premise: codec rejects flipped-case vector as BadChecksum"
        );
        let r = xdc_err(bad);
        assert!(r.contains("checksum"), "{r}");
        assert!(r.contains("EIP-55"), "{r}");
    }

    #[test]
    fn xdc_unchecksummed_policy_pinned() {
        // Pins the checksum-state core policy documented at the
        // Rail::Xdc arm, mirroring the EVM arm: ACCEPT unchecksummed
        // all-lower / all-upper hex parts (codec Valid, flagged as
        // unchecksummed). Premise first — the codec classifies them
        // Valid in the Xdc form with the unchecksummed states — then
        // the core behaviour.
        let lower = "xdc5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let upper = "xdc5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
        assert_eq!(
            rail_xdc::classify(lower),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Xdc,
                checksum: rail_xdc::ChecksumState::AllLower
            },
            "premise: codec flags all-lower as unchecksummed AllLower"
        );
        assert_eq!(
            rail_xdc::classify(upper),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Xdc,
                checksum: rail_xdc::ChecksumState::AllUpper
            },
            "premise: codec flags all-upper as unchecksummed AllUpper"
        );
        assert!(
            validate_address_for_rail(Rail::Xdc, "XDC", lower).is_ok(),
            "policy: all-lower accepted"
        );
        assert!(
            validate_address_for_rail(Rail::Xdc, "XDC", upper).is_ok(),
            "policy: all-upper accepted"
        );
        // The pre-existing shape-test fixture ("xdc" + "a1" * 20,
        // all-lowercase hex) is in the agreement zone: codec-valid
        // as AllLower, and the core still accepts it — no fixture
        // swap was needed for this wiring.
        let fixture = format!("xdc{}", "a1".repeat(20));
        assert_eq!(
            rail_xdc::classify(&fixture),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Xdc,
                checksum: rail_xdc::ChecksumState::AllLower
            },
            "premise: codec accepts the shape fixture as AllLower"
        );
        assert!(
            validate_address_for_rail(Rail::Xdc, "XDC", &fixture).is_ok(),
            "core should still accept the shape fixture"
        );
    }

    #[test]
    fn xdc_evm_form_policy_pinned() {
        // Pins the native-form-only core policy documented at the
        // Rail::Xdc arm: the `0x` spelling of an XDC account is
        // codec-Valid in the distinct Evm class, but the core
        // REJECTS it for Rail::Xdc with a reason naming the
        // canonical form — a bare `0x` string is owned by the
        // Rail::Evm arm, which accepts the identical string as an
        // Ethereum destination. Premise first (codec verdict, and
        // the EVM arm's acceptance of the same string), then the
        // core behaviour.
        let evm_form = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(
            rail_xdc::classify(evm_form),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Evm,
                checksum: rail_xdc::ChecksumState::ChecksummedValid
            },
            "premise: codec accepts the 0x spelling as the distinct Evm class"
        );
        assert!(
            validate_address_for_rail(Rail::Evm, "ETH", evm_form).is_ok(),
            "premise: the EVM arm owns a bare 0x string (accepts it as ETH)"
        );
        let r = xdc_err(evm_form);
        assert!(r.contains("canonical xdc-native form"), "{r}");
        assert!(r.contains("EVM"), "{r}");
        // The shape test's XDC invalid fixture — the `0x` zero
        // address — stays invalid under this wiring, now by the
        // form policy rather than the old shape rule: the codec
        // classifies it Valid in the Evm class (no letters, so its
        // checksum state is ChecksummedValid).
        let zero_evm = "0x0000000000000000000000000000000000000000";
        assert_eq!(
            rail_xdc::classify(zero_evm),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Evm,
                checksum: rail_xdc::ChecksumState::ChecksummedValid
            },
            "premise: codec accepts the 0x zero address as Evm class"
        );
        let r = xdc_err(zero_evm);
        assert!(r.contains("canonical xdc-native form"), "{r}");
        // The form policy is independent of checksum state: an
        // unchecksummed all-lower `0x` spelling is likewise
        // codec-Valid as Evm and likewise rejected for XDC.
        let lower_evm = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        assert_eq!(
            rail_xdc::classify(lower_evm),
            rail_xdc::Classification::Valid {
                form: rail_xdc::AddressForm::Evm,
                checksum: rail_xdc::ChecksumState::AllLower
            },
            "premise: codec accepts unchecksummed 0x spelling as Evm class"
        );
        let r = xdc_err(lower_evm);
        assert!(r.contains("canonical xdc-native form"), "{r}");
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("XDC", evm_form).is_err());
    }

    #[test]
    fn xdc_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum
        // (covered above): BadPrefix (uppercase / mixed-case prefix
        // and bare hex — the prefix is literal lowercase only),
        // BadLength, and BadHex. Premise first (codec reason), then
        // the core rejects carrying that reason.
        for (addr, reason, needle) in [
            (
                "XDC5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                rail_xdc::InvalidReason::BadPrefix,
                "prefix is neither",
            ),
            (
                "Xdc5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                rail_xdc::InvalidReason::BadPrefix,
                "prefix is neither",
            ),
            (
                "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                rail_xdc::InvalidReason::BadPrefix,
                "prefix is neither",
            ),
            (
                "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
                rail_xdc::InvalidReason::BadPrefix,
                "prefix is neither",
            ),
            (
                "xdc5aaeb605",
                rail_xdc::InvalidReason::BadLength,
                "40 hex chars",
            ),
            (
                "xdc5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00",
                rail_xdc::InvalidReason::BadLength,
                "40 hex chars",
            ),
            (
                "xdcZZZZeb6053f3e94c9b9a09f33669435e7ef1beae",
                rail_xdc::InvalidReason::BadHex,
                "non-hex",
            ),
        ] {
            assert_eq!(
                rail_xdc::classify(addr),
                rail_xdc::Classification::Invalid { reason },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = xdc_err(addr);
            assert!(r.contains(needle), "{addr}: {r}");
        }
    }

    // -- HBAR full validation via rail-hbar (L-80) -----------------------
    //
    // Vectors are rail-hbar's pinned vectors, reused verbatim: the
    // HIP-15 checksums independently computed in Python in rail-hbar's
    // lane (0.0.123 mainnet `vfmkw`, testnet `esxsf`), its solidified
    // encodings, and its HIP-583 alias example.

    /// The core's rejection reason for an HBAR address (panics if accepted).
    fn hbar_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Hbar, "HBAR", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn hbar_valid_plain_dotted_accepted() {
        // Pins core policy 4 at the Rail::Hbar arm: plain dotted
        // without a checksum is ACCEPTED (the HIP-15 checksum is
        // optional; codec validity is the rule). Premise first (the
        // codec classifies each as Valid in the Dotted form with no
        // checksum network), then the core accepts. The first
        // address is this core's pre-existing shape-test fixture,
        // in the agreement zone — no fixture swap was needed.
        for (addr, num) in [("0.0.123456", 123456), ("0.0.1234", 1234)] {
            assert_eq!(
                rail_hbar::classify(addr),
                rail_hbar::Classification::Valid {
                    form: rail_hbar::AddressForm::Dotted,
                    account: rail_hbar::AccountId::new(0, 0, num),
                    checksum_network: None
                },
                "premise: codec accepts {addr} as plain dotted"
            );
            assert!(
                validate_address_for_rail(Rail::Hbar, "HBAR", addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("HBAR", "0.0.123456").is_ok());
    }

    #[test]
    fn hbar_checksummed_mainnet_accepted() {
        // A valid checksummed mainnet address from rail-hbar's
        // pinned vectors. Premise first (the codec classifies it
        // Valid in the DottedWithChecksum form, verified for
        // Mainnet), then the core accepts.
        let addr = "0.0.123-vfmkw";
        assert_eq!(
            rail_hbar::classify(addr),
            rail_hbar::Classification::Valid {
                form: rail_hbar::AddressForm::DottedWithChecksum,
                account: rail_hbar::AccountId::new(0, 0, 123),
                checksum_network: Some(rail_hbar::Network::Mainnet)
            },
            "premise: codec accepts {addr} as checksummed mainnet"
        );
        assert!(
            validate_address_for_rail(Rail::Hbar, "HBAR", addr).is_ok(),
            "core should accept {addr}"
        );
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("HBAR", addr).is_ok());
    }

    #[test]
    fn hbar_bad_checksum_rejected_by_core() {
        // A checksummed vector with corrupted letters: shape-valid
        // under the old rule (which rejected every checksummed
        // form outright as non-digits), checksum-invalid in fact.
        // The codec's typed reason must surface in the core's error.
        let bad = "0.0.123-vfmjx";
        assert_eq!(
            rail_hbar::classify(bad),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::BadChecksum
            },
            "premise: codec rejects corrupted checksum as BadChecksum"
        );
        let r = hbar_err(bad);
        assert!(r.contains("checksum"), "{r}");
        // A malformed suffix is a distinct typed reason, also
        // surfaced: uppercase letters are BadChecksumFormat, not
        // BadChecksum.
        let bad_format = "0.0.123-VFMKW";
        assert_eq!(
            rail_hbar::classify(bad_format),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::BadChecksumFormat
            },
            "premise: codec rejects uppercase suffix as BadChecksumFormat"
        );
        let r = hbar_err(bad_format);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn hbar_mainnet_only_network_policy_pinned() {
        // Pins core policy 1 at the Rail::Hbar arm: the core uses
        // the codec's mainnet-default entry point, so a checksum
        // minted for another ledger is BadChecksum here — the
        // mainnet-only consequence, exactly as the codec's own
        // tests pin for its default classifier. Premise first: the
        // testnet checksum of 0.0.123 verifies under Testnet via
        // the explicit-network entry point, and the default
        // (mainnet) classifier rejects it as BadChecksum; then the
        // core behaviour.
        let testnet = "0.0.123-esxsf";
        assert_eq!(
            rail_hbar::classify_for_network(testnet, rail_hbar::Network::Testnet),
            rail_hbar::Classification::Valid {
                form: rail_hbar::AddressForm::DottedWithChecksum,
                account: rail_hbar::AccountId::new(0, 0, 123),
                checksum_network: Some(rail_hbar::Network::Testnet)
            },
            "premise: codec accepts {testnet} under Testnet"
        );
        assert_eq!(
            rail_hbar::classify(testnet),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::BadChecksum
            },
            "premise: codec default (mainnet) rejects {testnet} as BadChecksum"
        );
        let r = hbar_err(testnet);
        assert!(r.contains("checksum"), "{r}");
        // The previewnet checksum of the same account is likewise
        // rejected under the mainnet default.
        let previewnet = "0.0.123-ogizo";
        assert_eq!(
            rail_hbar::classify(previewnet),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::BadChecksum
            },
            "premise: codec default (mainnet) rejects {previewnet} as BadChecksum"
        );
        let r = hbar_err(previewnet);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn hbar_solidified_form_policy_pinned() {
        // Pins core policy 2 at the Rail::Hbar arm: the solidified
        // form is ACCEPTED — it is the full account ID (4-byte
        // shard + 8-byte realm + 8-byte num), so nothing is packed
        // or dropped, unlike the XRP arm's rejected X-address tag.
        // Premise first (the codec classifies it Valid in the
        // distinct Solidified class, naming account 0.0.1234, and
        // the bare form is not a valid destination on the
        // prefix-carrying EVM/XDC arms), then the core behaviour.
        let bare = "00000000000000000000000000000000000004d2";
        assert_eq!(
            rail_hbar::classify(bare),
            rail_hbar::Classification::Valid {
                form: rail_hbar::AddressForm::Solidified,
                account: rail_hbar::AccountId::new(0, 0, 1234),
                checksum_network: None
            },
            "premise: codec accepts {bare} as solidified 0.0.1234"
        );
        assert!(
            validate_address_for_rail(Rail::Evm, "ETH", bare).is_err(),
            "premise: bare 40-hex is not an EVM destination (0x prefix required)"
        );
        assert!(
            validate_address_for_rail(Rail::Xdc, "XDC", bare).is_err(),
            "premise: bare 40-hex is not an XDC destination (xdc prefix required)"
        );
        assert!(
            validate_address_for_rail(Rail::Hbar, "HBAR", bare).is_ok(),
            "policy: solidified accepted"
        );
        // The 0x-prefixed spelling is the same Solidified class
        // in the codec, and the core accepts it on the same rule.
        let prefixed = format!("0x{bare}");
        assert_eq!(
            rail_hbar::classify(&prefixed),
            rail_hbar::Classification::Valid {
                form: rail_hbar::AddressForm::Solidified,
                account: rail_hbar::AccountId::new(0, 0, 1234),
                checksum_network: None
            },
            "premise: codec accepts {prefixed} as the same Solidified class"
        );
        assert!(
            validate_address_for_rail(Rail::Hbar, "HBAR", &prefixed).is_ok(),
            "policy: 0x-prefixed solidified accepted"
        );
        // A solidified zero account is still not an account.
        let zero = "0000000000000000000000000000000000000000";
        assert_eq!(
            rail_hbar::classify(zero),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::ZeroNum
            },
            "premise: codec rejects solidified zero as ZeroNum"
        );
        let r = hbar_err(zero);
        assert!(r.contains("account number 0"), "{r}");
    }

    #[test]
    fn hbar_alias_rejected_by_core() {
        // Pins core policy 3 at the Rail::Hbar arm: the codec's
        // Unsupported (alias) class surfaces as a rejection with
        // its reason — an alias is not an account number and
        // resolving it requires ledger state. The vector is
        // rail-hbar's HIP-583 dotted alias example. Premise first
        // (the codec classifies it Unsupported, not Invalid and
        // never Valid), then the core behaviour.
        let alias = "0.0.b794f5ea0ba39494ce839613fffba74279579268";
        assert_eq!(
            rail_hbar::classify(alias),
            rail_hbar::Classification::Unsupported {
                reason: rail_hbar::UnsupportedReason::AliasAddress
            },
            "premise: codec names {alias} Unsupported AliasAddress"
        );
        let r = hbar_err(alias);
        assert!(r.contains("alias"), "{r}");
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("HBAR", alias).is_err());
    }

    #[test]
    fn hbar_zero_and_leading_zero_rejected() {
        // Genuine-invalid forms the old shape rule ACCEPTED (every
        // part non-empty all-digits passed it): 0.0.0 is not an
        // account (ZeroNum) and leading zeros are not canonical
        // (LeadingZero). Premise first (codec reason), then the
        // core rejects carrying that reason. (The shape test
        // asserts neither string as valid, so no fixture swap was
        // needed for this wiring.)
        assert_eq!(
            rail_hbar::classify("0.0.0"),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::ZeroNum
            },
            "premise: codec rejects 0.0.0 as ZeroNum"
        );
        let r = hbar_err("0.0.0");
        assert!(r.contains("account number 0"), "{r}");
        for bad in ["0.0.007", "00.0.123", "0.00.123"] {
            assert_eq!(
                rail_hbar::classify(bad),
                rail_hbar::Classification::Invalid {
                    reason: rail_hbar::InvalidReason::LeadingZero
                },
                "premise: codec rejects {bad} as LeadingZero"
            );
            let r = hbar_err(bad);
            assert!(r.contains("leading zeros"), "{bad}: {r}");
        }
        // An out-of-range component is likewise newly rejected.
        assert_eq!(
            rail_hbar::classify("4294967296.0.1"),
            rail_hbar::Classification::Invalid {
                reason: rail_hbar::InvalidReason::ComponentOutOfRange
            },
            "premise: codec rejects 2^32 shard as ComponentOutOfRange"
        );
        let r = hbar_err("4294967296.0.1");
        assert!(r.contains("wire width"), "{r}");
    }

    // -- IOTA full validation via rail-iota (L-84) -----------------------
    //
    // Vectors are rail-iota's pinned vectors, reused verbatim: the
    // IOTA Foundation docs' published example (bech32 + its paired
    // hex form), the independently computed mainnet Ed25519 / Alias /
    // NFT and testnet Ed25519 addresses, the bad-checksum address,
    // the unsupported-type address, the Shimmer-HRP address, and the
    // legacy-tryte-shaped string, as established in rail-iota's lane.

    /// The core's rejection reason for an IOTA address (panics if accepted).
    fn iota_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Iota, "IOTA", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn iota_valid_mainnet_bech32_accepted() {
        // The IOTA docs' published example — also this module's
        // shape-test fixture after the L-84 swap (see
        // `iota_bad_checksum_rejected_by_core` for the old fixture's
        // premise). Premise first (the codec classifies it Valid as
        // Ed25519 / Mainnet / Bech32, and it is a real 64-char
        // address, not the old rule's 62), then the core accepts.
        let docs = "iota1qrhacyfwlcnzkvzteumekfkrrwks98mpdm37cj4xx3drvmjvnep6xqgyzyx";
        assert_eq!(docs.len(), 64, "premise: a real bech32 address is 64 chars");
        assert_eq!(
            rail_iota::classify(docs),
            rail_iota::Classification::Valid {
                class: rail_iota::AddressClass::Ed25519,
                network: Some(rail_iota::Network::Mainnet),
                form: rail_iota::AddressForm::Bech32
            },
            "premise: codec accepts the docs example as mainnet Ed25519"
        );
        assert!(
            validate_address_for_rail(Rail::Iota, "IOTA", docs).is_ok(),
            "core should accept {docs}"
        );
        // The independently computed mainnet Ed25519 vector too.
        let seq = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7juvtk9";
        assert_eq!(
            rail_iota::classify(seq),
            rail_iota::Classification::Valid {
                class: rail_iota::AddressClass::Ed25519,
                network: Some(rail_iota::Network::Mainnet),
                form: rail_iota::AddressForm::Bech32
            },
            "premise: codec accepts mainnet Ed25519 vector"
        );
        assert!(
            validate_address_for_rail(Rail::Iota, "IOTA", seq).is_ok(),
            "core should accept {seq}"
        );
        // All-uppercase Bech32 is the same BIP-173 address: the
        // codec classifies it Valid, so the core accepts it too
        // (as with the BTC / ADA arms).
        assert!(
            validate_address_for_rail(Rail::Iota, "IOTA", &docs.to_ascii_uppercase()).is_ok(),
            "policy: all-uppercase bech32 accepted"
        );
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("IOTA", docs).is_ok());
    }

    #[test]
    fn iota_bad_checksum_rejected_by_core() {
        // A valid mainnet address with its last character altered:
        // the codec's typed reason must surface in the core's error.
        let bad = "iota1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7juvtkq";
        assert_eq!(
            rail_iota::classify(bad),
            rail_iota::Classification::Invalid {
                reason: rail_iota::InvalidReason::BadChecksum
            },
            "premise: codec rejects altered address as BadChecksum"
        );
        let r = iota_err(bad);
        assert!(r.contains("checksum"), "{r}");
        // The pre-wiring shape fixture "iota1" + "q" x 57 — the
        // ONLY IOTA string the old 62-char shape rule accepted as
        // valid — is checksum-invalid under the real codec, which
        // is why the shape test's IOTA valid fixture was swapped
        // for the codec's pinned docs address (the IOTA docs'
        // published example, in `iota_valid_mainnet_bech32_accepted`
        // and in the shape test). Pin the premise here so the swap
        // is never mistaken for a silent edit.
        let old_fixture = format!("iota1{}", "q".repeat(57));
        assert_eq!(old_fixture.len(), 62);
        assert_eq!(
            rail_iota::classify(&old_fixture),
            rail_iota::Classification::Invalid {
                reason: rail_iota::InvalidReason::BadChecksum
            },
            "premise: codec rejects \"iota1\" + \"q\" x 57 as BadChecksum"
        );
        let r = iota_err(&old_fixture);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn iota_testnet_policy_pinned() {
        // Pins core policy 1 at the Rail::Iota arm, following the
        // BTC / ADA / HBAR marker precedents: the HRP is a real
        // network marker (`atoi` = testnet), so testnet forms are
        // REJECTED with a distinct mainnet-only reason even though
        // the codec classifies them Valid. Premise first, then the
        // core behaviour.
        let testnet = "atoi1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p74ja2vg";
        assert_eq!(
            rail_iota::classify(testnet),
            rail_iota::Classification::Valid {
                class: rail_iota::AddressClass::Ed25519,
                network: Some(rail_iota::Network::Testnet),
                form: rail_iota::AddressForm::Bech32
            },
            "premise: codec accepts testnet address as Valid Testnet"
        );
        let r = iota_err(testnet);
        assert!(r.contains("mainnet-only"), "{r}");
        assert!(r.contains("testnet"), "{r}");
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("IOTA", testnet).is_err());
    }

    #[test]
    fn iota_alias_nft_classes_policy_pinned() {
        // Pins core policy 2 at the Rail::Iota arm: Alias (type 8)
        // and NFT (type 16) mainnet addresses are ACCEPTED as
        // destinations — they own outputs and can receive, unlike
        // an ADA reward address, which carries no payment
        // credential. Premise first (the codec classifies each as
        // Valid with its class on Mainnet), then the core accepts.
        for (addr, class) in [
            (
                "iota1pqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7dhuwtm",
                rail_iota::AddressClass::Alias,
            ),
            (
                "iota1zqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7929p9s",
                rail_iota::AddressClass::Nft,
            ),
        ] {
            assert_eq!(
                rail_iota::classify(addr),
                rail_iota::Classification::Valid {
                    class,
                    network: Some(rail_iota::Network::Mainnet),
                    form: rail_iota::AddressForm::Bech32
                },
                "premise: codec accepts {addr} as {class:?} on mainnet"
            );
            assert!(
                validate_address_for_rail(Rail::Iota, "IOTA", addr).is_ok(),
                "policy: {class:?} accepted as a destination"
            );
        }
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "IOTA",
                "iota1pqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7dhuwtm"
            )
            .is_ok()
        );
    }

    #[test]
    fn iota_hex_form_policy_pinned() {
        // Pins core policy 3 at the Rail::Iota arm: the hex form
        // (`0x` + 64 hex chars) is ACCEPTED. The XDC arm's
        // cross-rail ambiguity rationale does not hold here —
        // premise: the same 66-char string is NOT a valid EVM
        // destination (the EVM arm requires exactly 40 hex chars),
        // so no other rail in this core claims this string space.
        // Premise first (the codec classifies each as Valid in the
        // distinct Hex class with no network signal), then the
        // core behaviour.
        for addr in [
            "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            // The hex side of the IOTA docs' published pair.
            "0xefdc112efe262b304bcf379b26c31bad029f616ee3ec4aa6345a366e4c9e43a3",
        ] {
            assert_eq!(addr.len(), 66, "premise: hex form is 66 chars");
            assert_eq!(
                rail_iota::classify(addr),
                rail_iota::Classification::Valid {
                    class: rail_iota::AddressClass::Hex,
                    network: None,
                    form: rail_iota::AddressForm::Hex
                },
                "premise: codec accepts {addr} as the Hex class"
            );
            assert!(
                validate_address_for_rail(Rail::Evm, "ETH", addr).is_err(),
                "premise: {addr} is not an EVM destination (40 hex chars required)"
            );
            assert!(
                validate_address_for_rail(Rail::Iota, "IOTA", addr).is_ok(),
                "policy: hex form accepted for IOTA"
            );
        }
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "IOTA",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            )
            .is_ok()
        );
    }

    #[test]
    fn iota_legacy_tryte_rejected_by_core() {
        // Pins core policy 4 at the Rail::Iota arm: a legacy
        // pre-Chrysalis address (81 trytes) surfaces as a rejection
        // carrying the codec's named UnsupportedLegacy reason —
        // never generic garbage, never an acceptance. The string
        // is rail-iota's legacy-shaped fixture. Premise first,
        // then the core behaviour.
        let legacy = "9ABCDEFGHIJKLMNOPQRSTUVWXYZ9ABCDEFGHIJKLMNOPQRSTUVWXYZ9ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        assert_eq!(legacy.len(), 81);
        assert_eq!(
            rail_iota::classify(legacy),
            rail_iota::Classification::Invalid {
                reason: rail_iota::InvalidReason::UnsupportedLegacy
            },
            "premise: codec rejects 81-tryte string as UnsupportedLegacy"
        );
        let r = iota_err(legacy);
        assert!(r.contains("legacy"), "{r}");
        assert!(r.contains("not supported"), "{r}");
    }

    #[test]
    fn iota_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum /
        // UnsupportedLegacy (covered above): InvalidLength (the
        // shape test's IOTA invalid fixture "iota1qqq", checked
        // individually — it stays invalid under this wiring, now
        // for a typed reason), UnknownHrp, UnsupportedType, and
        // MissingHexPrefix. Premise first (codec reason), then the
        // core rejects carrying that reason.
        for (addr, reason, needle) in [
            (
                "iota1qqq",
                rail_iota::InvalidReason::InvalidLength,
                "invalid bech32 length",
            ),
            (
                "smr1qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p79v4tq5",
                rail_iota::InvalidReason::UnknownHrp,
                "unknown IOTA HRP",
            ),
            (
                "iota1qyqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7gre54j",
                rail_iota::InvalidReason::UnsupportedType(1),
                "unsupported IOTA address type 1",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                rail_iota::InvalidReason::MissingHexPrefix,
                "0x prefix",
            ),
        ] {
            assert_eq!(
                rail_iota::classify(addr),
                rail_iota::Classification::Invalid {
                    reason: reason.clone()
                },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = iota_err(addr);
            assert!(r.contains(needle), "{addr}: {r}");
        }
    }

    // -- XMR full validation via rail-xmr (L-87) ------------------------
    //
    // Vectors are rail-xmr's pinned vectors, reused verbatim: the
    // independently computed mainnet standard / integrated /
    // subaddress addresses, the testnet and stagenet standard
    // addresses, the testnet integrated address, the bad-checksum
    // address, the clean 94-char BadLength address, and the
    // unknown-network-byte address, as established in rail-xmr's
    // lane.

    /// The core's rejection reason for an XMR address (panics if accepted).
    fn xmr_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Xmr, "XMR", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn xmr_valid_mainnet_standard_accepted() {
        // Also this module's shape-test fixture after the L-87
        // swap (see `xmr_bad_checksum_rejected_by_core` for the
        // old fixture's premise). Premise first (the codec
        // classifies it Valid as Standard on Mainnet), then the
        // core accepts.
        let std_mainnet = "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBUS";
        assert_eq!(std_mainnet.len(), 95);
        assert_eq!(
            rail_xmr::classify(std_mainnet),
            rail_xmr::Classification::Valid {
                kind: rail_xmr::AddressKind::Standard {
                    network: rail_xmr::Network::Mainnet
                }
            },
            "premise: codec accepts the vector as mainnet Standard"
        );
        assert!(
            validate_address_for_rail(Rail::Xmr, "XMR", std_mainnet).is_ok(),
            "core should accept {std_mainnet}"
        );
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("XMR", std_mainnet).is_ok());
    }

    #[test]
    fn xmr_bad_checksum_rejected_by_core() {
        // A valid mainnet address with its last character altered:
        // the codec's typed reason must surface in the core's error.
        let bad = "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBU1";
        assert_eq!(
            rail_xmr::classify(bad),
            rail_xmr::Classification::Invalid {
                reason: rail_xmr::InvalidReason::BadChecksum
            },
            "premise: codec rejects altered address as BadChecksum"
        );
        let r = xmr_err(bad);
        assert!(r.contains("checksum"), "{r}");
        // The pre-wiring shape fixture `4` + `A`×94 — a string the
        // old shape rule accepted as valid — is checksum-invalid
        // under the real codec, which is why the shape test's XMR
        // valid fixture was swapped for the codec's pinned mainnet
        // standard vector (in `xmr_valid_mainnet_standard_accepted`
        // and in the shape test). Pin the premise here so the swap
        // is never mistaken for a silent edit.
        let old_fixture = format!("4{}", "A".repeat(94));
        assert_eq!(old_fixture.len(), 95);
        assert_eq!(
            rail_xmr::classify(&old_fixture),
            rail_xmr::Classification::Invalid {
                reason: rail_xmr::InvalidReason::BadChecksum
            },
            "premise: codec rejects \"4\" + \"A\" x 94 as BadChecksum"
        );
        let r = xmr_err(&old_fixture);
        assert!(r.contains("checksum"), "{r}");
    }

    #[test]
    fn xmr_nonmainnet_policy_pinned() {
        // Pins core policy 1 at the Rail::Xmr arm, following the
        // BTC / ADA / IOTA marker precedents: the network byte is
        // a real network marker, so testnet and stagenet forms are
        // REJECTED with a distinct mainnet-only reason even though
        // the codec classifies them Valid. Premise first, then the
        // core behaviour.
        for (addr, network, needle) in [
            (
                "9sAfEtjkh9X2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8DgTyWM",
                rail_xmr::Network::Testnet,
                "testnet",
            ),
            (
                "51q9qUzT4PX2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8BEx4kx",
                rail_xmr::Network::Stagenet,
                "stagenet",
            ),
        ] {
            assert_eq!(
                rail_xmr::classify(addr),
                rail_xmr::Classification::Valid {
                    kind: rail_xmr::AddressKind::Standard { network }
                },
                "premise: codec accepts {addr} as Valid {network}"
            );
            let r = xmr_err(addr);
            assert!(r.contains("mainnet-only"), "{addr}: {r}");
            assert!(r.contains(needle), "{addr}: {r}");
        }
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(
            l.validate_address(
                "XMR",
                "9sAfEtjkh9X2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8DgTyWM"
            )
            .is_err()
        );
    }

    #[test]
    fn xmr_integrated_policy_pinned() {
        // Pins core policy 2 at the Rail::Xmr arm: a mainnet
        // integrated address is REJECTED with a DISTINCT reason
        // naming the integrated class and its packed payment ID —
        // the XRP X-address precedent (a packed tag/ID this core
        // does not model) — never the generic codec-invalid
        // mapping, because the address is codec-Valid. Premise
        // first, then the core behaviour.
        let integrated = "4BMzkK7uaiS2LcPcZtZL7F2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ88ML4r2";
        assert_eq!(integrated.len(), 106);
        assert_eq!(
            rail_xmr::classify(integrated),
            rail_xmr::Classification::Valid {
                kind: rail_xmr::AddressKind::Integrated {
                    network: rail_xmr::Network::Mainnet,
                    payment_id: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
                }
            },
            "premise: codec accepts the vector as mainnet Integrated carrying a payment ID"
        );
        let r = xmr_err(integrated);
        assert!(r.contains("integrated"), "{r}");
        assert!(r.contains("payment ID"), "{r}");
        assert!(r.contains("does not model"), "{r}");
        assert!(
            !r.contains("failed full validation"),
            "integrated rejection must be distinct from codec invalidity: {r}"
        );
        assert!(
            !r.contains("mainnet-only"),
            "a mainnet integrated address must not report the network rule: {r}"
        );
        // Precedence, as with the testnet XRP X-address: a TESTNET
        // integrated address reports the mainnet-only rule (policy
        // 1 is matched before the class rule).
        let integrated_testnet = "A2uYEZnAs5Y2LcPcZtZL7F2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ87zjhVX";
        assert_eq!(
            rail_xmr::classify(integrated_testnet),
            rail_xmr::Classification::Valid {
                kind: rail_xmr::AddressKind::Integrated {
                    network: rail_xmr::Network::Testnet,
                    payment_id: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
                }
            },
            "premise: codec accepts the vector as testnet Integrated"
        );
        let r = xmr_err(integrated_testnet);
        assert!(r.contains("mainnet-only"), "{r}");
        assert!(r.contains("testnet"), "{r}");
    }

    #[test]
    fn xmr_subaddress_policy_pinned() {
        // Pins core policy 3 at the Rail::Xmr arm: a mainnet
        // subaddress is ACCEPTED as a destination — it is an
        // ordinary receive destination with the standard layout
        // and no extra payload (no packed payment ID, no tag).
        // Premise first (the codec classifies it Valid as
        // Subaddress on Mainnet), then the core accepts.
        let sub = "88YJxZP67QqV3W3YPX8dAVWPR5VmrTzcdXjL7TABoN4mZ5F9QYX8jWuaRABMvrU6y3bm5DKKBoURBd6zFGhX8qsKSB3PnGd";
        assert_eq!(sub.len(), 95);
        assert_eq!(
            rail_xmr::classify(sub),
            rail_xmr::Classification::Valid {
                kind: rail_xmr::AddressKind::Subaddress {
                    network: rail_xmr::Network::Mainnet
                }
            },
            "premise: codec accepts the vector as mainnet Subaddress"
        );
        assert!(
            validate_address_for_rail(Rail::Xmr, "XMR", sub).is_ok(),
            "policy: subaddress accepted as a destination"
        );
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("XMR", sub).is_ok());
    }

    #[test]
    fn xmr_malformed_rejected() {
        // One case per codec Invalid class other than BadChecksum
        // (covered above): InvalidChar, InvalidBlockLength (the
        // shape test's XMR invalid fixture "4ABC", checked
        // individually — it stays invalid under this wiring, now
        // for a typed reason), BadLength, and
        // UnknownNetworkByte. Premise first (codec reason), then
        // the core rejects carrying that reason.
        for (addr, reason, needle) in [
            (
                "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ89rbBU0",
                rail_xmr::InvalidReason::InvalidChar('0'),
                "invalid base58 character",
            ),
            (
                "4ABC",
                rail_xmr::InvalidReason::InvalidBlockLength {
                    encoded_block_chars: 4,
                },
                "encoded block of 4 chars",
            ),
            (
                "41d7ke5VQnR2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ2czTKg",
                rail_xmr::InvalidReason::BadLength { decoded_bytes: 68 },
                "decoded to 68 bytes",
            ),
            (
                "HZRbt2QSfTK2BDNSgrTE9j3X8QQ5Bnbbs4s3SMTX7y416CxUJqrTLW97YsWGEBnhxH8tnYDcX85QRAEhaAzrTSrZ8Cf6chh",
                rail_xmr::InvalidReason::UnknownNetworkByte { byte: 99 },
                "unknown network byte 99",
            ),
        ] {
            assert_eq!(
                rail_xmr::classify(addr),
                rail_xmr::Classification::Invalid { reason },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = xmr_err(addr);
            assert!(r.contains(needle), "{addr}: {r}");
        }
    }

    // -- FedNow full validation via rail-fednow (L-91) ------------------
    //
    // Vectors are rail-fednow's pinned vectors, reused verbatim: the
    // published routing numbers 021000021 / 011000015 / 091000019, the
    // Python-computed one-per-prefix-class numbers 001000012
    // (government) / 261000014 (thrift) / 611000017 (electronic) /
    // 801000018 (traveller's cheques), the checksum corruptions
    // 021000022 and 121000021, and 131000018 (valid checksum, prefix
    // 13 in no assigned class), as established in rail-fednow's lane.

    /// The core's rejection reason for a FedNow destination (panics
    /// if accepted).
    fn fednow_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::FedNow, "USD-FEDNOW", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn fednow_valid_pair_accepted() {
        // Also this module's shape-test fixture — it needed NO swap
        // under this wiring (see
        // `fednow_checksum_invalid_rejected_by_core`): 021000021 is
        // a published routing number whose ABA checksum verifies.
        // Premise first (the codec classifies the pair Valid and
        // round-trips its colon form), then the core accepts.
        let pair = "021000021:123456789";
        match rail_fednow::classify_destination_colon_form(pair) {
            rail_fednow::DestinationClassification::Valid { destination } => {
                assert_eq!(destination.to_colon_form(), pair);
                assert_eq!(
                    destination.routing.prefix_class(),
                    rail_fednow::RoutingPrefixClass::FederalReserveDistrict
                );
            }
            other => panic!("premise: codec should accept {pair}, got {other:?}"),
        }
        assert!(
            validate_address_for_rail(Rail::FedNow, "USD-FEDNOW", pair).is_ok(),
            "core should accept {pair}"
        );
        // The other published routing numbers the codec pins are
        // accepted with the same account.
        for routing in ["011000015", "091000019"] {
            let addr = format!("{routing}:123456789");
            assert!(
                matches!(
                    rail_fednow::classify_destination_colon_form(&addr),
                    rail_fednow::DestinationClassification::Valid { .. }
                ),
                "premise: codec accepts {addr}"
            );
            assert!(
                validate_address_for_rail(Rail::FedNow, "USD-FEDNOW", &addr).is_ok(),
                "core should accept {addr}"
            );
        }
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("USD-FEDNOW", pair).is_ok());
    }

    #[test]
    fn fednow_checksum_invalid_rejected_by_core() {
        // 021000022 is 021000021 with its check digit altered:
        // shape-valid under the pre-wiring rule (which ACCEPTED it —
        // rail-fednow's own tests pin this consistency delta),
        // checksum-invalid in fact. No core fixture used it as a
        // valid example, so no fixture swap was needed; the valid
        // fixture 021000021:123456789 is genuinely codec-Valid (see
        // `fednow_valid_pair_accepted`). Pin the premise here so
        // the wiring's delta is never mistaken for a no-op.
        let bad_pair = "021000022:123456789";
        assert_eq!(
            rail_fednow::classify_destination_colon_form(bad_pair),
            rail_fednow::DestinationClassification::Invalid {
                reason: rail_fednow::DestinationInvalidReason::Routing(
                    rail_fednow::RoutingInvalidReason::BadChecksum
                )
            },
            "premise: codec rejects {bad_pair} as Routing(BadChecksum)"
        );
        let r = fednow_err(bad_pair);
        assert!(r.contains("BadChecksum"), "{r}");
        // A corruption in a weighted position (first digit), also
        // pinned by the codec, is rejected the same way.
        let bad_pair2 = "121000021:123456789";
        assert_eq!(
            rail_fednow::classify_destination_colon_form(bad_pair2),
            rail_fednow::DestinationClassification::Invalid {
                reason: rail_fednow::DestinationInvalidReason::Routing(
                    rail_fednow::RoutingInvalidReason::BadChecksum
                )
            },
            "premise: codec rejects {bad_pair2} as Routing(BadChecksum)"
        );
        let r = fednow_err(bad_pair2);
        assert!(r.contains("BadChecksum"), "{r}");
    }

    #[test]
    fn fednow_prefix_classes_policy_pinned() {
        // Pins core policy 1 at the Rail::FedNow arm: ALL
        // codec-Valid prefix classes are ACCEPTED as withdrawal
        // destinations — prefix class is a destination-validity
        // fact (what kind of institution the ABA assigned the
        // number to), not a capability fact, and every assigned
        // class denotes a real routable destination. Premise first
        // (codec Valid, with the stated class), then the core
        // accepts, for each class.
        for (routing, class) in [
            (
                "001000012",
                rail_fednow::RoutingPrefixClass::Government,
            ),
            (
                "021000021",
                rail_fednow::RoutingPrefixClass::FederalReserveDistrict,
            ),
            ("261000014", rail_fednow::RoutingPrefixClass::Thrift),
            (
                "611000017",
                rail_fednow::RoutingPrefixClass::Electronic,
            ),
            (
                "801000018",
                rail_fednow::RoutingPrefixClass::TravellersCheque,
            ),
        ] {
            assert_eq!(
                rail_fednow::RoutingNumber::parse(routing)
                    .unwrap()
                    .prefix_class(),
                class,
                "premise: codec classifies {routing} as {class:?}"
            );
            let addr = format!("{routing}:123456789");
            assert!(
                matches!(
                    rail_fednow::classify_destination_colon_form(&addr),
                    rail_fednow::DestinationClassification::Valid { .. }
                ),
                "premise: codec accepts {addr}"
            );
            assert!(
                validate_address_for_rail(Rail::FedNow, "USD-FEDNOW", &addr).is_ok(),
                "policy: {class:?} destination accepted: {addr}"
            );
        }
        // The 00 government class — the policy's named case — also
        // through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("USD-FEDNOW", "001000012:123456789").is_ok());
    }

    #[test]
    fn fednow_capability_independence_pinned() {
        // Pins core policy 2 at the Rail::FedNow arm: validation
        // and capability are SEPARATE. With no partner configured —
        // the only state this core has; it holds no partner type or
        // configuration at all — the codec's capability evaluator
        // rests at PartnerRequired (Q-33: the rail's resting state,
        // NOT an error), while the same destination VALIDATES.
        // Address validation must not depend on partner state.
        assert_eq!(
            rail_fednow::evaluate_capability(
                None,
                rail_fednow::Direction::Send,
                100
            ),
            rail_fednow::CapabilityOutcome::PartnerRequired,
            "premise: no partner configured -> PartnerRequired resting state"
        );
        assert!(
            validate_address_for_rail(
                Rail::FedNow,
                "USD-FEDNOW",
                "021000021:123456789"
            )
            .is_ok(),
            "validation succeeds in the same no-partner state"
        );
        // End to end: a withdrawal to that destination is accepted
        // by validation and stops at the generic seam (funds in
        // escrow, SeamBlocked) — it is NOT rejected as an invalid
        // address for want of a partner.
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "USD-FEDNOW", "100.00");
        let amount = l.parse_amount("USD-FEDNOW", "10.00").unwrap();
        let w = l
            .request_withdrawal(
                2,
                "alice-main",
                "USD-FEDNOW",
                amount,
                "021000021:123456789",
                None,
            )
            .unwrap();
        assert_eq!(w.state, WithdrawalState::SeamBlocked);
        assert_eq!(
            l.balance(&escrow_account(Rail::FedNow), "USD-FEDNOW"),
            amount
        );
    }

    #[test]
    fn fednow_malformed_rejected() {
        // One case per codec Invalid class: BadFormat (both the
        // no-colon form — the shape test's FedNow invalid fixture
        // "021000021", checked individually: it stays invalid, now
        // for a typed reason — and a second colon), Routing
        // BadLength (the shape test's other FedNow invalid fixture
        // "12345:123456789", likewise), Routing NonDigit, Routing
        // BadPrefixClass (valid checksum, unassigned prefix — the
        // case a checksum-only validator would wrongly accept),
        // Account BadLength (both bounds), and Account NonDigit.
        // Premise first (codec reason), then the core rejects
        // carrying that reason.
        for (addr, reason, needle) in [
            (
                "021000021",
                rail_fednow::DestinationInvalidReason::BadFormat,
                "BadFormat",
            ),
            (
                "021000021:1234:5678",
                rail_fednow::DestinationInvalidReason::BadFormat,
                "BadFormat",
            ),
            (
                "12345:123456789",
                rail_fednow::DestinationInvalidReason::Routing(
                    rail_fednow::RoutingInvalidReason::BadLength,
                ),
                "BadLength",
            ),
            (
                "02100002a:123456789",
                rail_fednow::DestinationInvalidReason::Routing(
                    rail_fednow::RoutingInvalidReason::NonDigit,
                ),
                "NonDigit",
            ),
            (
                "131000018:123456789",
                rail_fednow::DestinationInvalidReason::Routing(
                    rail_fednow::RoutingInvalidReason::BadPrefixClass,
                ),
                "BadPrefixClass",
            ),
            (
                "021000021:123",
                rail_fednow::DestinationInvalidReason::Account(
                    rail_fednow::AccountInvalidReason::BadLength,
                ),
                "BadLength",
            ),
            (
                "021000021:123456789012345678",
                rail_fednow::DestinationInvalidReason::Account(
                    rail_fednow::AccountInvalidReason::BadLength,
                ),
                "BadLength",
            ),
            (
                "021000021:1234a",
                rail_fednow::DestinationInvalidReason::Account(
                    rail_fednow::AccountInvalidReason::NonDigit,
                ),
                "NonDigit",
            ),
        ] {
            assert_eq!(
                rail_fednow::classify_destination_colon_form(addr),
                rail_fednow::DestinationClassification::Invalid { reason },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = fednow_err(addr);
            assert!(r.contains(needle), "{addr}: {r}");
            assert!(r.contains("FedNow destination failed full validation"), "{addr}: {r}");
        }
    }

    // -- Swift full validation via rail-swift (L-93) --------------------
    //
    // Vectors are rail-swift's pinned vectors, reused verbatim: the
    // published registry IBAN example and the published
    // SWIFT-documentation BIC for the same institution, the codec's
    // mod-97 corruptions and wrong-country-length vectors (both
    // Python-verified in rail-swift's lane), as established there.

    /// The core's rejection reason for a Swift destination (panics
    /// if accepted).
    fn swift_err(addr: &str) -> String {
        match validate_address_for_rail(Rail::Swift, "USD-SWIFT", addr) {
            Err(WalletError::InvalidAddress { reason, .. }) => reason,
            other => panic!("expected InvalidAddress for {addr}, got {other:?}"),
        }
    }

    #[test]
    fn swift_valid_iban_only_accepted() {
        // The shape test's valid IBAN fixture needed NO swap under
        // this wiring — it agrees with the codec. Premise first
        // (the codec classifies it a Valid IBAN-only destination),
        // then the core accepts.
        let iban = "DE89370400440532013000";
        match rail_swift::classify_destination_iban_only(iban) {
            rail_swift::DestinationClassification::Valid { destination } => {
                assert!(destination.is_iban_only());
                assert_eq!(destination.iban.as_str(), iban);
                assert!(destination.iban.country_length_checked());
            }
            other => panic!("premise: codec should accept {iban}, got {other:?}"),
        }
        assert!(
            validate_address_for_rail(Rail::Swift, "USD-SWIFT", iban).is_ok(),
            "core should accept {iban}"
        );
        // The codec's print-format acceptance is inherited: groups
        // separated by single ASCII spaces validate here too.
        let print_form = "DE89 3704 0044 0532 0130 00";
        assert!(
            matches!(
                rail_swift::classify_destination_iban_only(print_form),
                rail_swift::DestinationClassification::Valid { .. }
            ),
            "premise: codec accepts print format {print_form}"
        );
        assert!(
            validate_address_for_rail(Rail::Swift, "USD-SWIFT", print_form).is_ok(),
            "core should accept print format {print_form}"
        );
        // Also through the Ledger facade the withdrawal seam uses.
        let l = Ledger::new();
        assert!(l.validate_address("USD-SWIFT", iban).is_ok());
    }

    #[test]
    fn swift_mod97_corrupt_rejected_by_core() {
        // A single-digit corruption of the valid fixture: shape-
        // valid under the pre-wiring rule (which ACCEPTED it —
        // rail-swift's own tests pin this consistency delta),
        // mod-97-invalid in fact. Pin the premise here so the
        // wiring's delta is never mistaken for a no-op.
        let corrupt = "DE89370400440532013001";
        assert_eq!(
            rail_swift::classify_destination_iban_only(corrupt),
            rail_swift::DestinationClassification::Invalid {
                reason: rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadMod97
                )
            },
            "premise: codec rejects {corrupt} as Iban(BadMod97)"
        );
        let r = swift_err(corrupt);
        assert!(r.contains("BadMod97"), "{r}");
        assert!(r.contains("SWIFT destination failed full validation"), "{r}");
        // The same corrupt IBAN inside a pair is rejected the same
        // way (the pair's BIC is valid; the IBAN reason surfaces).
        let corrupt_pair = "DEUTDEFF:DE89370400440532013001";
        assert_eq!(
            rail_swift::classify_destination_colon_form(corrupt_pair),
            rail_swift::DestinationClassification::Invalid {
                reason: rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadMod97
                )
            },
            "premise: codec rejects {corrupt_pair} as Iban(BadMod97)"
        );
        let r = swift_err(corrupt_pair);
        assert!(r.contains("BadMod97"), "{r}");
    }

    #[test]
    fn swift_wrong_country_length_rejected_by_core() {
        // Both are mod-97 VALID (Python-generated, pinned by the
        // codec) but the wrong total length for their in-table
        // country — the second pinned delta vs the shape rule,
        // which accepted both by shape.
        for (iban, expected) in [
            ("DE571234567890123456789", 22usize),
            ("GB24NWBK6016133192681", 22usize),
        ] {
            assert_eq!(
                rail_swift::classify_destination_iban_only(iban),
                rail_swift::DestinationClassification::Invalid {
                    reason: rail_swift::DestinationInvalidReason::Iban(
                        rail_swift::IbanInvalidReason::WrongCountryLength { expected }
                    )
                },
                "premise: codec rejects {iban} as WrongCountryLength"
            );
            let r = swift_err(iban);
            assert!(r.contains("WrongCountryLength"), "{iban}: {r}");
        }
    }

    #[test]
    fn swift_pair_form_policy_pinned() {
        // Pins core policy 1 at the Rail::Swift arm: the
        // `<BIC>:<IBAN>` pair is ACCEPTED — an EXPANSION of the
        // pre-wiring accepted set (singles only). A pair names
        // both the institution and the account, strictly more
        // identifying than either single. Premise first (codec
        // Valid, colon form round-trips), then the core accepts,
        // for both an 8-char and an 11-char BIC.
        for pair in [
            "DEUTDEFF:DE89370400440532013000",
            "DEUTDEFF500:DE89370400440532013000",
        ] {
            match rail_swift::classify_destination_colon_form(pair) {
                rail_swift::DestinationClassification::Valid { destination } => {
                    assert!(!destination.is_iban_only());
                    assert_eq!(destination.to_colon_form().as_deref(), Some(pair));
                }
                other => panic!("premise: codec should accept {pair}, got {other:?}"),
            }
            assert!(
                validate_address_for_rail(Rail::Swift, "USD-SWIFT", pair).is_ok(),
                "policy: pair form accepted: {pair}"
            );
        }
        let l = Ledger::new();
        assert!(
            l.validate_address("USD-SWIFT", "DEUTDEFF:DE89370400440532013000")
                .is_ok()
        );
    }

    #[test]
    fn swift_bic_only_policy_pinned() {
        // Pins core policy 2 at the Rail::Swift arm — a CHANGE TO
        // EXISTING BEHAVIOUR: a bare BIC was a VALID fixture under
        // the pre-wiring shape rule and is now REJECTED as
        // not-a-destination. Premise first: the strings ARE valid
        // BICs as identifiers (the codec's `classify_bic` says so,
        // for both the 8-char and 11-char forms) — the rejection
        // is the core's destination policy (a BIC identifies an
        // institution, not an account), not a validity finding,
        // and it carries the distinct BIC-only reason, never a
        // misleading IBAN reason.
        for bic in ["DEUTDEFF", "DEUTDEFF500"] {
            assert!(
                matches!(
                    rail_swift::classify_bic(bic),
                    rail_swift::BicClassification::Valid { .. }
                ),
                "premise: codec classifies {bic} as a Valid BIC identifier"
            );
            let r = swift_err(bic);
            assert!(r.contains("BIC-only"), "{bic}: {r}");
            assert!(
                r.contains("identifies an institution, not an account"),
                "{bic}: {r}"
            );
            assert!(!r.contains("BadMod97"), "{bic}: {r}");
        }
        // Also through the Ledger facade.
        let l = Ledger::new();
        assert!(l.validate_address("USD-SWIFT", "DEUTDEFF").is_err());
    }

    #[test]
    fn swift_capability_independence_pinned() {
        // Pins core policy 3 at the Rail::Swift arm: validation
        // and capability are SEPARATE. The codec's access-class
        // stamp is exactly this core's string for the rail. With
        // no partner configured — the only state this core has; it
        // holds no partner type or configuration at all — the
        // codec's capability evaluator rests at PartnerRequired
        // (W-13: the rail's resting state, NOT an error), while
        // the same destination VALIDATES. Address validation must
        // not depend on partner state.
        assert_eq!(
            rail_swift::ACCESS_CLASS_WITH_ROW,
            Rail::Swift.access_class(),
            "premise: codec access-class stamp matches the core's W-13 string"
        );
        assert_eq!(
            rail_swift::evaluate_capability(
                None,
                rail_swift::Direction::Send,
                100
            ),
            rail_swift::CapabilityOutcome::PartnerRequired,
            "premise: no partner configured -> PartnerRequired resting state"
        );
        assert!(
            validate_address_for_rail(
                Rail::Swift,
                "USD-SWIFT",
                "DEUTDEFF:DE89370400440532013000"
            )
            .is_ok(),
            "validation succeeds in the same no-partner state"
        );
        // End to end: a withdrawal to that destination is accepted
        // by validation and stops at the generic seam (funds in
        // escrow, SeamBlocked) — it is NOT rejected as an invalid
        // address for want of a partner. The Swift withdrawal path
        // supports exactly the FedNow test shape.
        let mut l = ledger_with_two();
        fund(&mut l, "alice-main", "USD-SWIFT", "100.00");
        let amount = l.parse_amount("USD-SWIFT", "10.00").unwrap();
        let w = l
            .request_withdrawal(
                2,
                "alice-main",
                "USD-SWIFT",
                amount,
                "DEUTDEFF:DE89370400440532013000",
                None,
            )
            .unwrap();
        assert_eq!(w.state, WithdrawalState::SeamBlocked);
        assert_eq!(
            l.balance(&escrow_account(Rail::Swift), "USD-SWIFT"),
            amount
        );
    }

    #[test]
    fn swift_malformed_rejected() {
        // One case per codec Invalid class reachable here:
        // Iban BadLength (the shape test's Swift invalid fixture
        // "XX", checked individually: it stays invalid, now for a
        // typed reason), Iban BadCountryCode, Iban BadCharacter,
        // Bic BadInstitutionCode (inside a pair), BadFormat (a
        // second colon in the pair form), and Iban BadLength
        // again via an empty IBAN after the colon. Premise first
        // (codec reason, via the entry point the core uses for
        // that form), then the core rejects carrying that reason.
        for (addr, reason, needle) in [
            (
                "XX",
                rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadLength,
                ),
                "BadLength",
            ),
            (
                "1E89370400440532013000",
                rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadCountryCode,
                ),
                "BadCountryCode",
            ),
            (
                "DE8937040044053201300a",
                rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadCharacter,
                ),
                "BadCharacter",
            ),
            (
                "DEU1DEFF:DE89370400440532013000",
                rail_swift::DestinationInvalidReason::Bic(
                    rail_swift::BicInvalidReason::BadInstitutionCode,
                ),
                "BadInstitutionCode",
            ),
            (
                "DEUTDEFF:DE89370400440532013000:XX",
                rail_swift::DestinationInvalidReason::BadFormat,
                "BadFormat",
            ),
            (
                "DEUTDEFF:",
                rail_swift::DestinationInvalidReason::Iban(
                    rail_swift::IbanInvalidReason::BadLength,
                ),
                "BadLength",
            ),
        ] {
            let premise = if addr.contains(':') {
                rail_swift::classify_destination_colon_form(addr)
            } else {
                rail_swift::classify_destination_iban_only(addr)
            };
            assert_eq!(
                premise,
                rail_swift::DestinationClassification::Invalid { reason },
                "premise: codec rejects {addr} as {reason:?}"
            );
            let r = swift_err(addr);
            assert!(r.contains(needle), "{addr}: {r}");
            assert!(r.contains("SWIFT destination failed full validation"), "{addr}: {r}");
        }
    }
}
