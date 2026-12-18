//! `il-wallet-service` — Interstitium Wallet: the account-scoped wallet
//! service over `il-wallet-core` + `il-iso20022` (spec §2.10, G-W1).
//!
//! Implemented in this slice (Prism acceleration lane L-37, 2026-11-17):
//!
//! - **Accounts (W-1 service slice)** — `POST /api/v1/accounts` opens a
//!   wallet account in the core with `owner = caller` (the Bearer
//!   identity). `GET /api/v1/accounts` and `GET /api/v1/accounts/{id}`
//!   serve per-asset balances taken *only* from the core: every
//!   registered asset is reported, formatted with the core's own
//!   `format_amount` over the core's snapshot `balance` — this service
//!   computes no balance of its own. An account owned by someone else
//!   is indistinguishable from a nonexistent one (`404` isolation,
//!   the suite pattern).
//! - **Deposits (W-7 service slice)** — two-step, modelled honestly.
//!   The core has **no pending-deposit type**: its only deposit entry
//!   point is the single seam call `Ledger::confirm_deposit`. So the
//!   pending state lives in this service's store only:
//!   `POST /api/v1/deposits { account, asset, amount }` records a
//!   PENDING deposit and moves **no** funds; only
//!   `POST /api/v1/deposits/{id}/confirm { confirmer_ref }` calls the
//!   core's `confirm_deposit` (with the confirmer reference carried in
//!   the journal memo and as the entry's idempotency key), at which
//!   point the funds appear. No chain watching exists or is claimed:
//!   a confirmation is a caller-supplied reference, not an observed
//!   on-chain / on-rail event.
//! - **Transfers (W-1/W-43 service slice)** —
//!   `POST /api/v1/transfers { from, to, asset, amount,
//!   idempotency_key }` is the core's atomic `Ledger::transfer`. The
//!   caller must own `from` (otherwise `404`); `to` may be any
//!   existing account (paying another owner is the point of a
//!   transfer). A repeated `idempotency_key` returns the original
//!   journal entry with no double post (the core's guarantee,
//!   surfaced verbatim). Core errors map to typed `{error, code}`
//!   responses that also carry the core error's `funds_moved` field
//!   verbatim (always `"no"` for a returned error, per W-43 at core
//!   level — the core raises every error before any journal mutation).
//! - **Withdrawals (W-7 service slice)** —
//!   `POST /api/v1/withdrawals { account, asset, amount, address }`
//!   calls the core's `request_withdrawal`: the core validates the
//!   destination address shape, checks funds, posts the amount to the
//!   per-rail escrow account, and records the withdrawal as
//!   `SeamBlocked` with its seam reason. **There is NO endpoint in
//!   this service that confirms a withdrawal** — confirmation belongs
//!   to a rail adapter, and no rail adapter exists in this workspace.
//!   `GET /api/v1/withdrawals/{id}` therefore shows the `SeamBlocked`
//!   state forever in production. This is stated without hedging:
//!   the funds sit in escrow, visible in the ledger, and nothing in
//!   this service can move them on.
//! - **ISO 20022 view (W-10 service slice)** —
//!   `GET /api/v1/transfers/{journal_entry_id}/iso20022` is the
//!   wallet-service adapter role the `il-iso20022` crate docs name:
//!   it builds a `WalletTransferInput` from the stored journal entry
//!   (debtor = the negative posting's account, creditor = the
//!   positive posting's account, amount = the positive posting's
//!   scaled amount) plus the core's asset registry row (rail,
//!   decimals, kind), and returns `il_iso20022::from_journal_transfer`'s
//!   `CanonicalPayment` as JSON. Crypto assets are refused by the iso
//!   crate with `UnsupportedRailForIso`; that surfaces here as a
//!   `422` whose `error` is the iso error's Display verbatim.
//! - **Amounts (W-40 service slice)** — amounts cross the API as
//!   decimal **strings** and are parsed only via the core's
//!   `Ledger::parse_amount`: input with more fractional digits than
//!   the asset supports is the core's typed `OverPrecision` error,
//!   never rounding. Responses carry the core's `format_amount`
//!   string plus the scaled integer as a string.
//!
//! Named remainders (not in this slice, never faked): rail adapters
//! (all 13 `rail-*` crates are scaffolds declaring no types — the
//! withdrawal seam and any real settlement wait on them), deposit
//! confirmation *sources* (a chain watcher / rail webhook that would
//! supply `confirmer_ref` values — the confirm endpoint accepts a
//! reference, it does not obtain one), any UI, threshold signing
//! (W-16), and every wallet row other than the W-1/W-7/W-10/W-40/W-43
//! service slices above.
//!
//! Auth: Bearer tokens, the suite pattern (as `il-docs-service`) —
//! validated against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against configured
//! token→identity pairs (`IL_WALLET_SERVICE_TOKENS`, comma-separated
//! `token=identity` entries; a bare token maps to `service-token`).
//! The Bearer identity IS the account owner. Missing/invalid token
//! → 401 on every API route.
//!
//! Errors: typed JSON `{error, code}` everywhere; wallet-core errors
//! additionally carry `funds_moved` verbatim from the core.
//!
//! Persistence: `il-platform`'s JSON document store. `Ledger` is not
//! serialisable, so the store holds a replayable record — the user
//! accounts, the pending/confirmed deposit records, and the ordered
//! ledger operations (confirmed deposits, transfers, withdrawal
//! requests, with their timestamps and idempotency keys). On startup
//! the ledger is rebuilt by replaying those operations through the
//! core in order, which reproduces journal entry ids and withdrawal
//! ids exactly. A restart therefore restores the exact state within
//! that store's honesty limits — the same limits as sibling services.

use il_iso20022::{
    from_journal_transfer, IsoError, WalletAssetKind, WalletRail, WalletTransferInput,
};
use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use il_wallet_core::{AssetKind, Ledger, Rail, WalletError, Withdrawal};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the wallet
/// owner identity it acts as. Only SHA-256 hashes of tokens are held.
#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<(String, String)>, // (token hash, identity id)
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(pairs: &[(&str, &str)], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_hashes: pairs
                .iter()
                .map(|(t, id)| (session_hash(t), id.to_string()))
                .collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let mut pairs = Vec::new();
        for entry in std::env::var("IL_WALLET_SERVICE_TOKENS")
            .unwrap_or_default()
            .split(',')
        {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            match entry.split_once('=') {
                Some((token, identity)) => {
                    pairs.push((session_hash(token.trim()), identity.trim().to_string()))
                }
                None => pairs.push((session_hash(entry), "service-token".to_string())),
            }
        }
        ServiceAuth {
            token_hashes: pairs,
            introspect_url: std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        }
    }

    fn authenticate(&self, request: &Request) -> Result<String, Response> {
        let Some(token) = request.bearer_token() else {
            return Err(typed(401, "unauthorized", "missing or malformed session token"));
        };
        let hash = session_hash(token);
        if let Some((_, identity)) = self.token_hashes.iter().find(|(h, _)| h == &hash) {
            return Ok(identity.clone());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(typed(401, "unauthorized", "invalid or expired session"))
    }
}

/// Ask the suite auth service whether `token` is a live suite session
/// (same mechanism as `il-docs-service` / `il-pass-service`).
fn introspect(url: &str, token: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    let body = json!({ "token": token }).to_string();
    let mut stream = TcpStream::connect(host).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let body_text = raw.split("\r\n\r\n").nth(1)?;
    let value: Value = serde_json::from_str(body_text).ok()?;
    if value["active"].as_bool() == Some(true) {
        value["identity_id"].as_str().map(|s| s.to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct WalletConfig {
    pub auth: ServiceAuth,
}

impl WalletConfig {
    pub fn from_env() -> WalletConfig {
        WalletConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Persisted state — a replayable record (Ledger itself is not serde)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountRecord {
    id: String,
    owner: String,
}

/// A deposit as this service models it: PENDING in this store until
/// the confirm endpoint drives the core's `confirm_deposit` seam.
/// The core never sees a pending deposit.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DepositRecord {
    id: String,
    account: String,
    owner: String,
    asset: String,
    /// Scaled integer as a string (i128 does not fit JSON numbers).
    amount_scaled: String,
    /// "pending" | "confirmed"
    state: String,
    confirmer_ref: Option<String>,
    entry_id: Option<u64>,
    created_at: u64,
    confirmed_at: Option<u64>,
}

/// One ledger operation, in journal order, replayed through the core
/// on startup to rebuild the exact ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LedgerOp {
    Deposit {
        at: u64,
        account: String,
        asset: String,
        amount_scaled: String,
        memo: String,
        idempotency_key: Option<String>,
    },
    Transfer {
        at: u64,
        from: String,
        to: String,
        asset: String,
        amount_scaled: String,
        memo: String,
        idempotency_key: Option<String>,
    },
    Withdrawal {
        at: u64,
        account: String,
        asset: String,
        amount_scaled: String,
        destination: String,
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    accounts: Vec<AccountRecord>,
    deposits: Vec<DepositRecord>,
    ops: Vec<LedgerOp>,
    next_deposit_seq: u64,
}

/// Rebuild the core ledger by replaying the stored record in order.
fn rebuild_ledger(data: &StoreData) -> Ledger {
    let mut ledger = Ledger::new();
    for a in &data.accounts {
        let _ = ledger.create_account(&a.id, &a.owner);
    }
    for op in &data.ops {
        match op {
            LedgerOp::Deposit { at, account, asset, amount_scaled, memo, idempotency_key } => {
                if let Ok(amount) = amount_scaled.parse::<i128>() {
                    let _ = ledger.confirm_deposit(
                        *at,
                        account,
                        asset,
                        amount,
                        memo.clone(),
                        idempotency_key.clone(),
                    );
                }
            }
            LedgerOp::Transfer { at, from, to, asset, amount_scaled, memo, idempotency_key } => {
                if let Ok(amount) = amount_scaled.parse::<i128>() {
                    let _ = ledger.transfer(
                        *at,
                        from,
                        to,
                        asset,
                        amount,
                        memo.clone(),
                        idempotency_key.clone(),
                    );
                }
            }
            LedgerOp::Withdrawal { at, account, asset, amount_scaled, destination, idempotency_key } => {
                if let Ok(amount) = amount_scaled.parse::<i128>() {
                    let _ = ledger.request_withdrawal(
                        *at,
                        account,
                        asset,
                        amount,
                        destination,
                        idempotency_key.clone(),
                    );
                }
            }
        }
    }
    ledger
}

struct State {
    ledger: Ledger,
    data: StoreData,
}

struct Shared {
    state: Mutex<State>,
    store: JsonStore<StoreData>,
}

impl Shared {
    fn persist(&self, data: &StoreData) {
        let snapshot = data.clone();
        let _ = self.store.mutate(|d| {
            *d = snapshot;
            Ok(())
        });
    }
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

/// Map a core error to a typed response carrying the core's
/// `funds_moved` field verbatim (W-43 service slice).
fn wallet_error_response(err: &WalletError) -> Response {
    let (status, code) = match err {
        WalletError::InsufficientFunds { .. } => (422, "insufficient_funds"),
        WalletError::UnknownAccount { .. } => (404, "unknown_account"),
        WalletError::UnknownWithdrawal { .. } => (404, "unknown_withdrawal"),
        WalletError::DuplicateAccount { .. } => (409, "duplicate_account"),
        WalletError::DuplicateAsset { .. } => (409, "duplicate_asset"),
        WalletError::WithdrawalNotBlocked { .. } => (409, "withdrawal_not_blocked"),
        WalletError::UnknownAsset { .. } => (400, "unknown_asset"),
        WalletError::SameAccountTransfer => (400, "same_account_transfer"),
        WalletError::InvalidAmount { .. } => (400, "invalid_amount"),
        WalletError::OverPrecision { .. } => (400, "over_precision"),
        WalletError::NonPositiveAmount { .. } => (400, "non_positive_amount"),
        WalletError::InvalidAddress { .. } => (400, "invalid_address"),
        WalletError::UnbalancedEntry { .. } => (400, "unbalanced_entry"),
        WalletError::EmptyPostings => (400, "empty_postings"),
        WalletError::ZeroPosting { .. } => (400, "zero_posting"),
        WalletError::AmountOverflow => (400, "amount_overflow"),
    };
    Response::json(
        status,
        json!({
            "error": err.to_string(),
            "code": code,
            "funds_moved": err.funds_moved(),
        }),
    )
}

/// Map an iso-crate error; the `error` field is the iso error's
/// Display verbatim in every case.
fn iso_error_response(err: &IsoError) -> Response {
    let (status, code) = match err {
        IsoError::UnsupportedRailForIso { .. } => (422, "unsupported_rail_for_iso"),
        IsoError::AmountNotExactlyRepresentable { .. } => {
            (422, "amount_not_exactly_representable")
        }
        IsoError::InvalidAmount(_) => (400, "invalid_amount"),
        _ => (400, "iso_error"),
    };
    typed(status, code, err.to_string())
}

// ---------------------------------------------------------------------------
// JSON views + helpers
// ---------------------------------------------------------------------------

fn auth(config: &WalletConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

fn now() -> u64 {
    now_unix().max(0) as u64
}

/// Format a unix-seconds timestamp as ISO 8601 UTC
/// (`YYYY-MM-DDTHH:MM:SSZ`) — the `created_at` the iso model carries.
/// Civil-date conversion is the standard days-from-epoch algorithm;
/// no wall-clock library is used.
fn iso8601_from_unix(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Account view: balances are the core's numbers only — every
/// registered asset, `balance` from the core snapshot, rendered with
/// the core's `format_amount`.
fn account_json(ledger: &Ledger, id: &str) -> Value {
    let account = ledger.account(id).expect("account checked by caller");
    let mut balances = Map::new();
    let mut balances_scaled = Map::new();
    for asset in ledger.assets() {
        let scaled = ledger.balance(id, &asset.id);
        balances.insert(
            asset.id.clone(),
            json!(ledger.format_amount(&asset.id, scaled).unwrap_or_else(|_| scaled.to_string())),
        );
        balances_scaled.insert(asset.id.clone(), json!(scaled.to_string()));
    }
    json!({
        "id": account.id,
        "owner": account.owner,
        "balances": balances,
        "balances_scaled": balances_scaled,
    })
}

fn entry_json(ledger: &Ledger, entry: &il_wallet_core::JournalEntry) -> Value {
    let postings: Vec<Value> = entry
        .postings
        .iter()
        .map(|p| {
            json!({
                "account": p.account,
                "asset": p.asset,
                "amount": ledger.format_amount(&p.asset, p.amount).unwrap_or_else(|_| p.amount.to_string()),
                "amount_scaled": p.amount.to_string(),
            })
        })
        .collect();
    json!({
        "id": entry.id,
        "journal_entry_id": entry.id,
        "at": entry.at,
        "kind": format!("{:?}", entry.kind),
        "memo": entry.memo,
        "idempotency_key": entry.idempotency_key,
        "postings": postings,
    })
}

fn deposit_json(ledger: &Ledger, d: &DepositRecord) -> Value {
    let scaled: i128 = d.amount_scaled.parse().unwrap_or(0);
    json!({
        "id": d.id,
        "account": d.account,
        "owner": d.owner,
        "asset": d.asset,
        "amount": ledger.format_amount(&d.asset, scaled).unwrap_or_else(|_| d.amount_scaled.clone()),
        "amount_scaled": d.amount_scaled,
        "state": d.state,
        "status": d.state,
        "confirmer_ref": d.confirmer_ref,
        "entry_id": d.entry_id,
        "journal_entry_id": d.entry_id,
        "created_at": d.created_at,
        "confirmed_at": d.confirmed_at,
    })
}

fn withdrawal_json(ledger: &Ledger, w: &Withdrawal) -> Value {
    json!({
        "id": w.id,
        "account": w.account,
        "asset": w.asset,
        "amount": ledger.format_amount(&w.asset, w.amount).unwrap_or_else(|_| w.amount.to_string()),
        "amount_scaled": w.amount.to_string(),
        "destination": w.destination,
        "address": w.destination,
        "state": format!("{:?}", w.state),
        "seam_reason": w.seam_reason,
        "entry_id": w.entry_id,
        "journal_entry_id": w.entry_id,
        "rail_reference": w.rail_reference,
    })
}

/// True iff `account` exists in the core and is owned by `caller`.
/// System accounts (owner `system`) are never caller accounts.
fn owns(state: &State, caller: &str, account: &str) -> bool {
    matches!(state.ledger.account(account), Ok(a) if a.owner == caller)
}

/// Parse a decimal-string amount through the core's exact parse.
fn parse_amount(state: &State, asset: &str, input: &str) -> Result<i128, Response> {
    state.ledger.parse_amount(asset, input).map_err(|e| wallet_error_response(&e))
}

// ---------------------------------------------------------------------------
// Handlers: accounts + assets
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CreateAccountRequest {
    #[serde(default)]
    id: Option<String>,
}

fn create_account(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // An empty body is a valid "open an account with a generated id".
    let req: CreateAccountRequest = if request.body.is_empty() {
        CreateAccountRequest::default()
    } else {
        match json_body(request) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut state = shared.state.lock().unwrap();
    if let Err(e) = state.ledger.create_account(&id, &caller) {
        return wallet_error_response(&e);
    }
    state.data.accounts.push(AccountRecord { id: id.clone(), owner: caller });
    let view = account_json(&state.ledger, &id);
    shared.persist(&state.data);
    Response::json(201, view)
}

fn list_accounts(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    let mut accounts: Vec<Value> = state
        .data
        .accounts
        .iter()
        .filter(|a| a.owner == caller)
        .map(|a| account_json(&state.ledger, &a.id))
        .collect();
    accounts.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Response::json(200, json!({ "accounts": accounts }))
}

fn get_account(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    if !owns(&state, &caller, id) {
        return not_found("account");
    }
    Response::json(200, account_json(&state.ledger, id))
}

fn list_assets(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    if let Err(resp) = auth(config, request) {
        return resp;
    }
    let state = shared.state.lock().unwrap();
    let assets: Vec<Value> = state
        .ledger
        .assets()
        .map(|a| {
            json!({
                "id": a.id,
                "rail": a.rail.to_string(),
                "decimals": a.decimals,
                "kind": match a.kind {
                    AssetKind::Crypto => "crypto",
                    AssetKind::FiatRail => "fiat_rail",
                },
            })
        })
        .collect();
    Response::json(200, json!({ "assets": assets }))
}

// ---------------------------------------------------------------------------
// Handlers: deposits (two-step; pending lives in this service — see docs)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateDepositRequest {
    account: String,
    asset: String,
    amount: String,
}

fn create_deposit(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: CreateDepositRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut state = shared.state.lock().unwrap();
    if !owns(&state, &caller, &req.account) {
        return not_found("account");
    }
    // Validate asset + amount through the core now, so a malformed
    // deposit is refused at record time, not at confirm time. This
    // moves no funds: the record is PENDING and the core is untouched.
    if let Err(resp) = parse_amount(&state, &req.asset, &req.amount) {
        return resp;
    }
    let scaled = state.ledger.parse_amount(&req.asset, &req.amount).unwrap();
    if scaled <= 0 {
        return wallet_error_response(&WalletError::NonPositiveAmount { amount: scaled });
    }
    state.data.next_deposit_seq += 1;
    let record = DepositRecord {
        id: format!("dep-{}", state.data.next_deposit_seq),
        account: req.account.clone(),
        owner: caller,
        asset: req.asset.clone(),
        amount_scaled: scaled.to_string(),
        state: "pending".to_string(),
        confirmer_ref: None,
        entry_id: None,
        created_at: now(),
        confirmed_at: None,
    };
    let view = deposit_json(&state.ledger, &record);
    state.data.deposits.push(record);
    shared.persist(&state.data);
    Response::json(201, view)
}

fn list_deposits(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    let deposits: Vec<Value> = state
        .data
        .deposits
        .iter()
        .filter(|d| d.owner == caller)
        .map(|d| deposit_json(&state.ledger, d))
        .collect();
    Response::json(200, json!({ "deposits": deposits }))
}

fn find_deposit<'a>(state: &'a State, caller: &str, id: &str) -> Option<&'a DepositRecord> {
    state.data.deposits.iter().find(|d| d.id == id && d.owner == caller)
}

fn get_deposit(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    match find_deposit(&state, &caller, id) {
        Some(d) => Response::json(200, deposit_json(&state.ledger, d)),
        None => not_found("deposit"),
    }
}

#[derive(Deserialize)]
struct ConfirmDepositRequest {
    confirmer_ref: String,
}

fn confirm_deposit(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: ConfirmDepositRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.confirmer_ref.trim().is_empty() {
        return typed(400, "invalid_confirmer_ref", "confirmer_ref must not be empty");
    }
    let mut state = shared.state.lock().unwrap();
    let Some(pos) = state.data.deposits.iter().position(|d| d.id == id && d.owner == caller) else {
        return not_found("deposit");
    };
    if state.data.deposits[pos].state == "confirmed" {
        return typed(409, "deposit_already_confirmed", "deposit is already confirmed");
    }
    let record = state.data.deposits[pos].clone();
    let amount: i128 = record.amount_scaled.parse().unwrap_or(0);
    let at = now();
    // The one and only funds-moving step: the core's deposit seam.
    let entry = match state.ledger.confirm_deposit(
        at,
        &record.account,
        &record.asset,
        amount,
        format!("deposit {} confirmed by {}", record.id, req.confirmer_ref),
        Some(format!("deposit:{}", record.id)),
    ) {
        Ok(e) => e,
        Err(e) => return wallet_error_response(&e),
    };
    state.data.ops.push(LedgerOp::Deposit {
        at,
        account: record.account.clone(),
        asset: record.asset.clone(),
        amount_scaled: record.amount_scaled.clone(),
        memo: entry.memo.clone(),
        idempotency_key: entry.idempotency_key.clone(),
    });
    {
        let stored = &mut state.data.deposits[pos];
        stored.state = "confirmed".to_string();
        stored.confirmer_ref = Some(req.confirmer_ref);
        stored.entry_id = Some(entry.id);
        stored.confirmed_at = Some(at);
    }
    let view = deposit_json(&state.ledger, &state.data.deposits[pos].clone());
    shared.persist(&state.data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: transfers + ISO view
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateTransferRequest {
    from: String,
    to: String,
    asset: String,
    amount: String,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    memo: Option<String>,
}

fn create_transfer(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: CreateTransferRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut state = shared.state.lock().unwrap();
    if !owns(&state, &caller, &req.from) {
        return not_found("account");
    }
    let amount = match parse_amount(&state, &req.asset, &req.amount) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let at = now();
    let memo = req.memo.clone().unwrap_or_else(|| "transfer".to_string());
    let entry = match state.ledger.transfer(
        at,
        &req.from,
        &req.to,
        &req.asset,
        amount,
        memo,
        req.idempotency_key.clone(),
    ) {
        Ok(e) => e,
        Err(e) => return wallet_error_response(&e),
    };
    // Record the op for replay only when this call actually posted a
    // new entry: an idempotent replay returns the original entry and
    // the journal does not grow, so the op count already equals the
    // journal length and nothing is recorded twice.
    let is_newest = state.ledger.journal().last().map(|e| e.id) == Some(entry.id)
        && state.data.ops.len() < state.ledger.journal().len();
    if is_newest {
        state.data.ops.push(LedgerOp::Transfer {
            at: entry.at,
            from: req.from.clone(),
            to: req.to.clone(),
            asset: req.asset.clone(),
            amount_scaled: amount.to_string(),
            memo: entry.memo.clone(),
            idempotency_key: entry.idempotency_key.clone(),
        });
        shared.persist(&state.data);
    }
    let mut view = entry_json(&state.ledger, &entry);
    view["funds_moved"] = json!("yes");
    Response::json(201, view)
}

fn get_transfer(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(entry_id) = id.parse::<u64>() else {
        return typed(400, "bad_request", "journal entry id must be a number");
    };
    let state = shared.state.lock().unwrap();
    let Some(entry) = state.ledger.entry(entry_id) else {
        return not_found("transfer");
    };
    // Isolation: the caller must be a party to the entry (owner of
    // either posting account) — otherwise 404.
    let involved = entry.postings.iter().any(|p| owns(&state, &caller, &p.account));
    if !involved {
        return not_found("transfer");
    }
    Response::json(200, entry_json(&state.ledger, entry))
}

/// The adapter role the `il-iso20022` docs describe: fill
/// `WalletTransferInput` from the stored journal entry + the core's
/// asset registry, and return the canonical payment.
fn get_transfer_iso(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(entry_id) = id.parse::<u64>() else {
        return typed(400, "bad_request", "journal entry id must be a number");
    };
    let state = shared.state.lock().unwrap();
    let Some(entry) = state.ledger.entry(entry_id).cloned() else {
        return not_found("transfer");
    };
    let involved = entry.postings.iter().any(|p| owns(&state, &caller, &p.account));
    if !involved {
        return not_found("transfer");
    }
    if entry.kind != il_wallet_core::EntryKind::Transfer {
        return typed(
            422,
            "not_a_transfer",
            format!("journal entry {} is a {:?}, not a Transfer", entry.id, entry.kind),
        );
    }
    let Some(debit) = entry.postings.iter().find(|p| p.amount < 0) else {
        return typed(422, "not_a_transfer", "journal entry has no debit posting");
    };
    let Some(credit) = entry.postings.iter().find(|p| p.amount > 0) else {
        return typed(422, "not_a_transfer", "journal entry has no credit posting");
    };
    let (debtor, creditor, asset_id, scaled) = (
        debit.account.clone(),
        credit.account.clone(),
        credit.asset.clone(),
        credit.amount,
    );
    let asset = match state.ledger.asset(&asset_id) {
        Ok(a) => a.clone(),
        Err(e) => return wallet_error_response(&e),
    };
    let owner_of = |account: &str| {
        state.ledger.account(account).map(|a| a.owner.clone()).unwrap_or_default()
    };
    let input = WalletTransferInput {
        journal_entry_id: entry.id,
        created_at: iso8601_from_unix(entry.at),
        asset_id: asset.id.clone(),
        rail: wallet_rail(asset.rail),
        asset_kind: match asset.kind {
            AssetKind::Crypto => WalletAssetKind::Crypto,
            AssetKind::FiatRail => WalletAssetKind::FiatRail,
        },
        asset_decimals: asset.decimals,
        scaled_amount: scaled,
        debtor_name: owner_of(&debtor),
        debtor_account_id: debtor,
        creditor_name: owner_of(&creditor),
        creditor_account_id: creditor,
        memo: if entry.memo.is_empty() { None } else { Some(entry.memo.clone()) },
    };
    match from_journal_transfer(&input) {
        Ok(payment) => Response::json(
            200,
            serde_json::to_value(&payment).unwrap_or(Value::Null),
        ),
        Err(e) => iso_error_response(&e),
    }
}

fn wallet_rail(rail: Rail) -> WalletRail {
    match rail {
        Rail::Btc => WalletRail::Btc,
        Rail::Xrp => WalletRail::Xrp,
        Rail::Xlm => WalletRail::Xlm,
        Rail::Xdc => WalletRail::Xdc,
        Rail::Algo => WalletRail::Algo,
        Rail::Ada => WalletRail::Ada,
        Rail::Hbar => WalletRail::Hbar,
        Rail::Iota => WalletRail::Iota,
        Rail::Evm => WalletRail::Evm,
        Rail::Xmr => WalletRail::Xmr,
        Rail::Circle => WalletRail::Circle,
        Rail::FedNow => WalletRail::FedNow,
        Rail::Swift => WalletRail::Swift,
    }
}

// ---------------------------------------------------------------------------
// Handlers: withdrawals — request only. There is deliberately NO
// confirm handler in this service (see crate docs): confirmation
// belongs to a rail adapter that does not exist.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateWithdrawalRequest {
    account: String,
    asset: String,
    amount: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    destination: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

fn create_withdrawal(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let req: CreateWithdrawalRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(destination) = req.address.clone().or(req.destination.clone()) else {
        return typed(400, "invalid_address", "address is required");
    };
    let mut state = shared.state.lock().unwrap();
    if !owns(&state, &caller, &req.account) {
        return not_found("account");
    }
    let amount = match parse_amount(&state, &req.asset, &req.amount) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let at = now();
    let withdrawal = match state.ledger.request_withdrawal(
        at,
        &req.account,
        &req.asset,
        amount,
        &destination,
        req.idempotency_key.clone(),
    ) {
        Ok(w) => w,
        Err(e) => return wallet_error_response(&e),
    };
    let is_newest = state.ledger.journal().last().map(|e| e.id) == Some(withdrawal.entry_id)
        && state.data.ops.len() < state.ledger.journal().len();
    if is_newest {
        state.data.ops.push(LedgerOp::Withdrawal {
            at,
            account: req.account.clone(),
            asset: req.asset.clone(),
            amount_scaled: amount.to_string(),
            destination: destination.clone(),
            idempotency_key: req.idempotency_key.clone(),
        });
        shared.persist(&state.data);
    }
    Response::json(201, withdrawal_json(&state.ledger, &withdrawal))
}

fn list_withdrawals(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    // Withdrawal ids are sequential (wd-1, wd-2, …) in the core.
    let mut withdrawals = Vec::new();
    let mut seq = 1u64;
    loop {
        let id = format!("wd-{seq}");
        match state.ledger.withdrawal(&id) {
            Ok(w) => {
                if owns(&state, &caller, &w.account) {
                    withdrawals.push(withdrawal_json(&state.ledger, w));
                }
                seq += 1;
            }
            Err(_) => break,
        }
    }
    Response::json(200, json!({ "withdrawals": withdrawals }))
}

fn get_withdrawal(shared: &Shared, config: &WalletConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let state = shared.state.lock().unwrap();
    match state.ledger.withdrawal(id) {
        Ok(w) if owns(&state, &caller, &w.account) => {
            Response::json(200, withdrawal_json(&state.ledger, w))
        }
        _ => not_found("withdrawal"),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Wallet</title></head>
<body>
<h1>Interstitium Wallet</h1>
<p>Account-scoped wallet service over the Interstitium wallet core:
accounts and balances, two-step deposits, atomic internal transfers,
withdrawals that stop at the rail seam (SeamBlocked — no rail adapter
exists, and this service has no withdrawal-confirmation endpoint),
and an ISO 20022 canonical view of journal transfers.
An Interstitium Labs product.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &WalletConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-wallet-service", "Interstitium Wallet", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "assets"]) => list_assets(shared, config, request),
        ("POST", ["api", "v1", "accounts"]) => create_account(shared, config, request),
        ("GET", ["api", "v1", "accounts"]) => list_accounts(shared, config, request),
        ("GET", ["api", "v1", "accounts", id]) => get_account(shared, config, request, id),
        ("POST", ["api", "v1", "deposits"]) => create_deposit(shared, config, request),
        ("GET", ["api", "v1", "deposits"]) => list_deposits(shared, config, request),
        ("GET", ["api", "v1", "deposits", id]) => get_deposit(shared, config, request, id),
        ("POST", ["api", "v1", "deposits", id, "confirm"]) => {
            confirm_deposit(shared, config, request, id)
        }
        ("POST", ["api", "v1", "transfers"]) => create_transfer(shared, config, request),
        ("GET", ["api", "v1", "transfers", id]) => get_transfer(shared, config, request, id),
        ("GET", ["api", "v1", "transfers", id, "iso20022"]) => {
            get_transfer_iso(shared, config, request, id)
        }
        ("POST", ["api", "v1", "withdrawals"]) => create_withdrawal(shared, config, request),
        ("GET", ["api", "v1", "withdrawals"]) => list_withdrawals(shared, config, request),
        ("GET", ["api", "v1", "withdrawals", id]) => get_withdrawal(shared, config, request, id),
        // Deliberately absent: POST /api/v1/withdrawals/{id}/confirm —
        // withdrawal confirmation belongs to a rail adapter, and no
        // rail adapter exists. Any such path falls through to 404.
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: WalletConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let ledger = rebuild_ledger(&loaded);
    let shared = Arc::new(Shared {
        state: Mutex::new(State { ledger, data: loaded }),
        store,
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Wallet", "il-wallet-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_formats_known_timestamps() {
        assert_eq!(iso8601_from_unix(0), "1970-01-01T00:00:00Z");
        // 2026-11-17T16:44:05Z is 1794953045? Verified by construction
        // below instead: a round value with a known civil date.
        assert_eq!(iso8601_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_from_unix(1_735_689_600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn rebuild_replays_to_same_balances_and_ids() {
        let mut data = StoreData::default();
        data.accounts.push(AccountRecord { id: "a-main".into(), owner: "alice".into() });
        data.accounts.push(AccountRecord { id: "b-main".into(), owner: "bob".into() });
        data.ops.push(LedgerOp::Deposit {
            at: 10,
            account: "a-main".into(),
            asset: "USD-FEDNOW".into(),
            amount_scaled: "10000".into(),
            memo: "funding".into(),
            idempotency_key: Some("deposit:dep-1".into()),
        });
        data.ops.push(LedgerOp::Transfer {
            at: 11,
            from: "a-main".into(),
            to: "b-main".into(),
            asset: "USD-FEDNOW".into(),
            amount_scaled: "2500".into(),
            memo: "pay".into(),
            idempotency_key: Some("pay-1".into()),
        });
        let ledger = rebuild_ledger(&data);
        assert_eq!(ledger.balance("a-main", "USD-FEDNOW"), 7_500);
        assert_eq!(ledger.balance("b-main", "USD-FEDNOW"), 2_500);
        assert_eq!(ledger.journal().len(), 2);
        assert_eq!(ledger.journal()[1].id, 2);
        assert!(ledger.snapshot_matches_replay());
    }
}
