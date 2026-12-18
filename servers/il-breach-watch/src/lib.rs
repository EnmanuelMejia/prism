//! `il-breach-watch` -- Interstitium Breach Watch: the Dark Web
//! Monitoring / continuous breach-watch service (spec G-S2; row
//! P-10, shared with section 2.0).
//!
//! Implemented in this slice (Prism acceleration lane L-32,
//! 2026-11-17):
//!
//! - **Watched identifiers** -- `{ id, account_id, kind, value,
//!   state, created_at }` with `kind in { email, domain, phone }`
//!   and `state in { active, paused }`. Values are normalized at
//!   write time (email and domain lowercased and trimmed; phone
//!   reduced to digits with an optional leading `+`). Per-account
//!   CRUD with the suite isolation rule: another account's watch id
//!   is indistinguishable from nonexistent -- 404, never 403. A
//!   second watch for the same account on the same normalized value
//!   is refused `409 duplicate_watch`.
//! - **Breach corpus + matching** -- a [`BreachRecord`] is
//!   `{ id, source, breach_name, breach_date, data_classes,
//!   affected_identifier, severity?, reference? }`, imported only
//!   through the feed seam (below). Findings are DERIVED by the
//!   pure matcher [`matches_for`], never stored as editable rows:
//!   delete a watch and its findings disappear even though the
//!   corpus record remains. The matching rule, exactly:
//!     * an **email** watch matches a record whose normalized
//!       `affected_identifier` equals the watch value;
//!     * a **domain** watch matches a record whose
//!       `affected_identifier` is an email address at that domain
//!       (the part after the final `@` equals the watch value) --
//!       a domain watch does NOT match a bare-domain affected
//!       identifier, and an email watch does NOT match other
//!       addresses at its domain;
//!     * a **phone** watch matches a record whose
//!       `affected_identifier`, phone-normalized the same way,
//!       equals the watch value.
//!   Only `active` watches produce findings; a `paused` watch is
//!   suspended monitoring. One finding is emitted per (breach
//!   record, affected identifier); when several of the account's
//!   watches match the same record, the finding lists all of their
//!   ids in `watch_ids`.
//! - **Feed seam** -- trait [`BreachFeed`] (`name` + `fetch`). The
//!   production implementation is [`NotWiredFeed`]: no real breach
//!   feed (e.g. HIBP, per spec G-S2) is wired, because that is
//!   owner-gated API-key territory and no key was provided or
//!   signed up for in this lane. A production sync attempt records
//!   a [`SyncAttempt`] with outcome `not_wired`, imports NOTHING,
//!   and answers `409 feed_not_wired`. The corpus therefore starts
//!   EMPTY in production and no breach data is fabricated anywhere
//!   in this service; tests seed the corpus only through a test
//!   double feed named as such. `POST /api/v1/sync` drives one
//!   attempt; `GET /api/v1/sync-attempts` shows the honest history
//!   (attempts are append-only and survive restarts).
//! - **Acknowledgement** -- the only stored finding-adjacent state
//!   is `{ account_id, breach_id, identifier, acked_at }`, created
//!   by `POST /api/v1/findings/ack` for a finding the matcher
//!   currently derives for the caller (acking anything else is
//!   404). Acking is idempotent. `GET /api/v1/findings` returns
//!   matcher output over the current corpus with ack state folded
//!   in; `GET /api/v1/findings?unacked=true` filters to unacked
//!   findings only.
//!
//! Relationship to the vault health model: these breach records
//! and derived findings are the feed a password-health report
//! (spec P-9) would consume for its exposed/compromised side; this
//! service keeps the honest distinction such a report needs --
//! "checked, nothing found" (sync imported, zero findings) is a
//! different state from "not checked" (no successful sync; the
//! production feed is not wired), and neither is ever rounded up
//! into the other.
//!
//! Auth: Bearer tokens, the suite pattern -- validated against the
//! auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against
//! configured token->identity pairs (`IL_BREACH_WATCH_TOKENS`).
//! The Bearer identity IS the account. Missing/invalid token ->
//! 401. Errors are typed JSON `{error, code}` everywhere.
//!
//! Persistence: `il-platform`'s JSON document store -- one snapshot
//! of every account's watches, the imported corpus, acks and sync
//! attempts, atomically rewritten per mutation; a restart restores
//! the exact state.
//!
//! Default bind: `127.0.0.1:8746` (`IL_BREACH_WATCH_ADDR`,
//! `IL_BREACH_WATCH_DB`, `IL_BREACH_WATCH_TOKENS`).

use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Auth (suite Bearer tokens, token -> identity)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<(String, String)>,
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
        for entry in std::env::var("IL_BREACH_WATCH_TOKENS")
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

#[derive(Debug, Clone)]
pub struct BreachConfig {
    pub auth: ServiceAuth,
}

impl BreachConfig {
    pub fn from_env() -> BreachConfig {
        BreachConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Model: watched identifiers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    Email,
    Domain,
    Phone,
}

impl WatchKind {
    fn parse(s: &str) -> Option<WatchKind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "email" => Some(WatchKind::Email),
            "domain" => Some(WatchKind::Domain),
            "phone" => Some(WatchKind::Phone),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchState {
    Active,
    Paused,
}

impl WatchState {
    fn parse(s: &str) -> Option<WatchState> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Some(WatchState::Active),
            "paused" => Some(WatchState::Paused),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Watch {
    pub id: String,
    pub account_id: String,
    pub kind: WatchKind,
    /// Normalized value (see `normalize_watch_value`).
    pub value: String,
    pub state: WatchState,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Model: breach corpus, sync attempts, acks, findings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreachRecord {
    pub id: String,
    /// Feed name this record was imported from.
    pub source: String,
    pub breach_name: String,
    /// Breach date as reported by the feed (ISO date string).
    pub breach_date: String,
    #[serde(default)]
    pub data_classes: Vec<String>,
    /// The identifier the feed reports as affected; stored
    /// normalized (trimmed, lowercased).
    pub affected_identifier: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOutcome {
    NotWired,
    Imported,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncAttempt {
    pub at: i64,
    pub feed: String,
    pub outcome: SyncOutcome,
    /// Records newly imported by this attempt (0 unless Imported).
    pub imported: usize,
}

/// The only stored finding-adjacent state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingAck {
    pub account_id: String,
    pub breach_id: String,
    /// Affected identifier of the finding (normalized).
    pub identifier: String,
    pub acked_at: i64,
}

/// A derived finding: matcher output, never a stored editable row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub breach_id: String,
    pub source: String,
    pub breach_name: String,
    pub breach_date: String,
    pub data_classes: Vec<String>,
    pub severity: Option<String>,
    pub reference: Option<String>,
    /// The affected identifier that matched (normalized).
    pub identifier: String,
    /// All of the account's active watches that matched this record.
    pub watch_ids: Vec<String>,
    pub acked: bool,
    pub acked_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// Feed seam
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    /// The feed is not wired in this deployment.
    NotWired,
    /// The feed was reached but failed; carries a client-safe note.
    Failed(String),
}

pub trait BreachFeed: Send + Sync {
    fn name(&self) -> &str;
    fn fetch(&self) -> Result<Vec<BreachRecord>, FeedError>;
}

/// Production feed: NOT WIRED. A real breach corpus (spec G-S2
/// names Have I Been Pwned) requires an owner-gated API key / domain
/// authorization; none was provided to this lane and nothing was
/// signed up for. Every fetch therefore reports `NotWired` and no
/// breach data exists in production until a real adapter replaces
/// this type behind the same trait.
pub struct NotWiredFeed;

impl BreachFeed for NotWiredFeed {
    fn name(&self) -> &str {
        "not-wired"
    }
    fn fetch(&self) -> Result<Vec<BreachRecord>, FeedError> {
        Err(FeedError::NotWired)
    }
}

// ---------------------------------------------------------------------------
// Normalization + validation
// ---------------------------------------------------------------------------

/// Phone normalization: digits only, preserving one leading `+`.
pub fn normalize_phone(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::new();
    if trimmed.starts_with('+') {
        out.push('+');
    }
    for c in trimmed.chars() {
        if c.is_ascii_digit() {
            out.push(c);
        }
    }
    out
}

/// Normalize a watch value by kind; `None` if the value is not a
/// valid shape for that kind.
pub fn normalize_watch_value(kind: WatchKind, raw: &str) -> Option<String> {
    match kind {
        WatchKind::Email => {
            let v = raw.trim().to_ascii_lowercase();
            if valid_email_shape(&v) {
                Some(v)
            } else {
                None
            }
        }
        WatchKind::Domain => {
            let v = raw.trim().to_ascii_lowercase();
            if valid_domain(&v) {
                Some(v)
            } else {
                None
            }
        }
        WatchKind::Phone => {
            let v = normalize_phone(raw);
            let digits = v.chars().filter(|c| c.is_ascii_digit()).count();
            if digits >= 7 {
                Some(v)
            } else {
                None
            }
        }
    }
}

/// Normalize a corpus affected identifier for storage/matching.
pub fn normalize_identifier(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Minimal email shape: one `@`, non-empty local/domain, a dot in
/// the domain, no whitespace. Shape only.
pub fn valid_email_shape(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else { return false };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn valid_domain(s: &str) -> bool {
    let s = s.trim().to_ascii_lowercase();
    s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

// ---------------------------------------------------------------------------
// Matcher (pure)
// ---------------------------------------------------------------------------

fn watch_matches(watch: &Watch, record: &BreachRecord) -> bool {
    let affected = normalize_identifier(&record.affected_identifier);
    match watch.kind {
        WatchKind::Email => affected == watch.value,
        WatchKind::Domain => match affected.rsplit_once('@') {
            // Domain watches match email-shaped affected identifiers
            // at that domain only (documented rule).
            Some((local, domain)) => !local.is_empty() && domain == watch.value,
            None => false,
        },
        WatchKind::Phone => normalize_phone(&affected) == watch.value,
    }
}

/// Derive `account`'s findings: join the account's ACTIVE watches
/// against the corpus on normalized identifier equality (the rule
/// documented at the top of this file), folding in ack state.
/// Deterministic: corpus order is preserved.
pub fn matches_for(
    watches: &[Watch],
    corpus: &[BreachRecord],
    acks: &[FindingAck],
    account: &str,
) -> Vec<Finding> {
    let active: Vec<&Watch> = watches
        .iter()
        .filter(|w| w.account_id == account && w.state == WatchState::Active)
        .collect();
    let mut out = Vec::new();
    for record in corpus {
        let watch_ids: Vec<String> = active
            .iter()
            .filter(|w| watch_matches(w, record))
            .map(|w| w.id.clone())
            .collect();
        if watch_ids.is_empty() {
            continue;
        }
        let identifier = normalize_identifier(&record.affected_identifier);
        let ack = acks.iter().find(|a| {
            a.account_id == account && a.breach_id == record.id && a.identifier == identifier
        });
        out.push(Finding {
            breach_id: record.id.clone(),
            source: record.source.clone(),
            breach_name: record.breach_name.clone(),
            breach_date: record.breach_date.clone(),
            data_classes: record.data_classes.clone(),
            severity: record.severity.clone(),
            reference: record.reference.clone(),
            identifier,
            watch_ids,
            acked: ack.is_some(),
            acked_at: ack.map(|a| a.acked_at),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    watches: Vec<Watch>,
    corpus: Vec<BreachRecord>,
    acks: Vec<FindingAck>,
    sync_attempts: Vec<SyncAttempt>,
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
    feed: Arc<dyn BreachFeed>,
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
// Handler helpers
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn auth(config: &BreachConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

fn query_flag(query: &str, key: &str) -> bool {
    query.split('&').any(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        k == key && v == "true"
    })
}

fn find_watch<'a>(data: &'a StoreData, account: &str, id: &str) -> Option<&'a Watch> {
    data.watches.iter().find(|w| w.id == id && w.account_id == account)
}

// ---------------------------------------------------------------------------
// Handlers: watches
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateWatchRequest {
    kind: String,
    value: String,
    #[serde(default)]
    state: Option<String>,
}

fn create_watch(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateWatchRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(kind) = WatchKind::parse(&req.kind) else {
        return typed(400, "invalid_watch_kind", "kind must be email, domain or phone");
    };
    let Some(value) = normalize_watch_value(kind, &req.value) else {
        return typed(400, "invalid_watch_value", "value is not a valid shape for its kind");
    };
    let state = match req.state.as_deref() {
        None => WatchState::Active,
        Some(s) => match WatchState::parse(s) {
            Some(st) => st,
            None => return typed(400, "invalid_watch_state", "state must be active or paused"),
        },
    };
    let mut data = shared.data.lock().unwrap();
    if data
        .watches
        .iter()
        .any(|w| w.account_id == caller && w.value == value)
    {
        return typed(409, "duplicate_watch", "a watch on this value already exists");
    }
    let watch = Watch {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: caller,
        kind,
        value,
        state,
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&watch).unwrap();
    data.watches.push(watch);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_watches(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let watches: Vec<Value> = data
        .watches
        .iter()
        .filter(|w| w.account_id == caller)
        .map(|w| serde_json::to_value(w).unwrap())
        .collect();
    Response::json(200, json!({ "watches": watches }))
}

fn get_watch(shared: &Shared, config: &BreachConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match find_watch(&data, &caller, id) {
        Some(w) => Response::json(200, serde_json::to_value(w).unwrap()),
        None => not_found("watch"),
    }
}

#[derive(Deserialize)]
struct UpdateWatchRequest {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

fn update_watch(shared: &Shared, config: &BreachConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateWatchRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data.watches.iter().position(|w| w.id == id && w.account_id == caller) else {
        return not_found("watch");
    };
    let mut watch = data.watches[idx].clone();
    if let Some(k) = &req.kind {
        match WatchKind::parse(k) {
            Some(kind) => watch.kind = kind,
            None => return typed(400, "invalid_watch_kind", "kind must be email, domain or phone"),
        }
    }
    if let Some(v) = &req.value {
        match normalize_watch_value(watch.kind, v) {
            Some(value) => watch.value = value,
            None => {
                return typed(400, "invalid_watch_value", "value is not a valid shape for its kind")
            }
        }
    } else if req.kind.is_some() {
        // Kind changed without a new value: re-validate the stored
        // value under the new kind.
        match normalize_watch_value(watch.kind, &watch.value.clone()) {
            Some(value) => watch.value = value,
            None => {
                return typed(400, "invalid_watch_value", "existing value is not valid for the new kind")
            }
        }
    }
    if let Some(s) = &req.state {
        match WatchState::parse(s) {
            Some(st) => watch.state = st,
            None => return typed(400, "invalid_watch_state", "state must be active or paused"),
        }
    }
    if data
        .watches
        .iter()
        .any(|w| w.account_id == caller && w.id != id && w.value == watch.value)
    {
        return typed(409, "duplicate_watch", "a watch on this value already exists");
    }
    data.watches[idx] = watch.clone();
    shared.persist(&data);
    Response::json(200, serde_json::to_value(&watch).unwrap())
}

fn delete_watch(shared: &Shared, config: &BreachConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data.watches.iter().position(|w| w.id == id && w.account_id == caller) else {
        return not_found("watch");
    };
    data.watches.remove(idx);
    shared.persist(&data);
    Response::json(200, json!({ "deleted": true, "id": id }))
}

// ---------------------------------------------------------------------------
// Handlers: corpus, sync, findings, acks
// ---------------------------------------------------------------------------

fn list_corpus(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    if let Err(resp) = auth(config, request) {
        return resp;
    }
    let data = shared.data.lock().unwrap();
    let records: Vec<Value> = data
        .corpus
        .iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect();
    Response::json(200, json!({ "corpus": records, "count": records.len() }))
}

fn sync(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    if let Err(resp) = auth(config, request) {
        return resp;
    }
    let feed_name = shared.feed.name().to_string();
    match shared.feed.fetch() {
        Err(FeedError::NotWired) => {
            let attempt = SyncAttempt {
                at: now_unix(),
                feed: feed_name.clone(),
                outcome: SyncOutcome::NotWired,
                imported: 0,
            };
            let mut data = shared.data.lock().unwrap();
            data.sync_attempts.push(attempt);
            shared.persist(&data);
            typed(
                409,
                "feed_not_wired",
                "no breach feed is wired in this deployment; nothing was imported",
            )
        }
        Err(FeedError::Failed(note)) => {
            let attempt = SyncAttempt {
                at: now_unix(),
                feed: feed_name,
                outcome: SyncOutcome::Failed,
                imported: 0,
            };
            let mut data = shared.data.lock().unwrap();
            data.sync_attempts.push(attempt);
            shared.persist(&data);
            typed(502, "feed_failed", format!("breach feed failed: {note}"))
        }
        Ok(records) => {
            let mut data = shared.data.lock().unwrap();
            let mut imported = 0usize;
            for mut record in records {
                record.affected_identifier = normalize_identifier(&record.affected_identifier);
                if data.corpus.iter().any(|r| r.id == record.id) {
                    continue;
                }
                data.corpus.push(record);
                imported += 1;
            }
            let corpus_size = data.corpus.len();
            data.sync_attempts.push(SyncAttempt {
                at: now_unix(),
                feed: feed_name.clone(),
                outcome: SyncOutcome::Imported,
                imported,
            });
            shared.persist(&data);
            Response::json(
                200,
                json!({ "feed": feed_name, "imported": imported, "corpus_size": corpus_size }),
            )
        }
    }
}

fn list_sync_attempts(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    if let Err(resp) = auth(config, request) {
        return resp;
    }
    let data = shared.data.lock().unwrap();
    let attempts: Vec<Value> = data
        .sync_attempts
        .iter()
        .map(|a| serde_json::to_value(a).unwrap())
        .collect();
    Response::json(200, json!({ "sync_attempts": attempts }))
}

fn list_findings(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let unacked_only = query_flag(&request.query, "unacked");
    let data = shared.data.lock().unwrap();
    let mut findings = matches_for(&data.watches, &data.corpus, &data.acks, &caller);
    let unacked_count = findings.iter().filter(|f| !f.acked).count();
    if unacked_only {
        findings.retain(|f| !f.acked);
    }
    let values: Vec<Value> = findings.iter().map(|f| serde_json::to_value(f).unwrap()).collect();
    Response::json(
        200,
        json!({ "findings": values, "count": values.len(), "unacked_count": unacked_count }),
    )
}

#[derive(Deserialize)]
struct AckRequest {
    breach_id: String,
    identifier: String,
}

fn ack_finding(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AckRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let identifier = normalize_identifier(&req.identifier);
    let mut data = shared.data.lock().unwrap();
    // Acking is defined only over findings the matcher currently
    // derives for THIS account; anything else is 404.
    let findings = matches_for(&data.watches, &data.corpus, &data.acks, &caller);
    if !findings
        .iter()
        .any(|f| f.breach_id == req.breach_id && f.identifier == identifier)
    {
        return not_found("finding");
    }
    if let Some(existing) = data
        .acks
        .iter()
        .find(|a| a.account_id == caller && a.breach_id == req.breach_id && a.identifier == identifier)
    {
        return Response::json(200, serde_json::to_value(existing.clone()).unwrap());
    }
    let ack = FindingAck {
        account_id: caller,
        breach_id: req.breach_id,
        identifier,
        acked_at: now_unix(),
    };
    let view = serde_json::to_value(&ack).unwrap();
    data.acks.push(ack);
    shared.persist(&data);
    Response::json(201, view)
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Breach Watch</title></head>
<body>
<h1>Interstitium Breach Watch</h1>
<p>Dark Web Monitoring: watched identifiers, a breach corpus
imported through a feed seam, derived findings and acknowledgements.
An Interstitium Labs product.</p>
<p>The production breach feed is not wired in this deployment: a
sync attempt records that honestly and imports nothing. No breach
data is fabricated by this service.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &BreachConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-breach-watch", "Interstitium Breach Watch", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "watches"]) => list_watches(shared, config, request),
        ("POST", ["api", "v1", "watches"]) => create_watch(shared, config, request),
        ("GET", ["api", "v1", "watches", id]) => get_watch(shared, config, request, id),
        ("PATCH", ["api", "v1", "watches", id]) => update_watch(shared, config, request, id),
        ("PUT", ["api", "v1", "watches", id]) => update_watch(shared, config, request, id),
        ("DELETE", ["api", "v1", "watches", id]) => delete_watch(shared, config, request, id),
        ("GET", ["api", "v1", "corpus"]) => list_corpus(shared, config, request),
        ("POST", ["api", "v1", "sync"]) => sync(shared, config, request),
        ("GET", ["api", "v1", "sync-attempts"]) => list_sync_attempts(shared, config, request),
        ("GET", ["api", "v1", "findings"]) => list_findings(shared, config, request),
        ("POST", ["api", "v1", "findings", "ack"]) => ack_finding(shared, config, request),
        _ => typed(404, "not_found", "not found"),
    }
}

pub fn serve(listener: TcpListener, store_path: &Path, config: BreachConfig) {
    serve_with_feed(listener, store_path, config, Arc::new(NotWiredFeed))
}

/// Serve with an injected [`BreachFeed`] -- the seam tests drive
/// with a test double, and a future real feed adapter (owner-gated
/// API key) plugs into.
pub fn serve_with_feed(
    listener: TcpListener,
    store_path: &Path,
    config: BreachConfig,
    feed: Arc<dyn BreachFeed>,
) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store, feed });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Breach Watch", "il-breach-watch", addr)
}

// ---------------------------------------------------------------------------
// Unit tests: the pure matcher + normalization discipline
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn watch(kind: WatchKind, value: &str, state: WatchState) -> Watch {
        Watch {
            id: format!("w-{value}"),
            account_id: "alice@example.com".to_string(),
            kind,
            value: value.to_string(),
            state,
            created_at: 1,
        }
    }

    fn record(id: &str, affected: &str) -> BreachRecord {
        BreachRecord {
            id: id.to_string(),
            source: "test-double".to_string(),
            breach_name: format!("Breach {id}"),
            breach_date: "2024-01-01".to_string(),
            data_classes: vec!["email addresses".to_string()],
            affected_identifier: affected.to_string(),
            severity: None,
            reference: None,
        }
    }

    #[test]
    fn matcher_email_exact_domain_rule_and_phone() {
        let watches = vec![
            watch(WatchKind::Email, "alice@example.com", WatchState::Active),
            watch(WatchKind::Domain, "shop.example.com", WatchState::Active),
            watch(WatchKind::Phone, "+15551234567", WatchState::Active),
        ];
        let corpus = vec![
            record("b1", "Alice@Example.com"),
            record("b2", "victim@shop.example.com"),
            record("b3", "other@shop.example.com.evil.test"),
            record("b4", "shop.example.com"),
            record("b5", "+1 (555) 123-4567"),
            record("b6", "alice@example.com.evil.test"),
        ];
        let findings = matches_for(&watches, &corpus, &[], "alice@example.com");
        let ids: Vec<&str> = findings.iter().map(|f| f.breach_id.as_str()).collect();
        // b1 email exact (case-insensitive), b2 domain rule,
        // b5 phone normalization. b3 wrong domain suffix, b4 bare
        // domain is not an email at the domain, b6 not exact.
        assert_eq!(ids, vec!["b1", "b2", "b5"]);
    }

    #[test]
    fn matcher_paused_and_other_account_watches_produce_nothing() {
        let mut other = watch(WatchKind::Email, "alice@example.com", WatchState::Active);
        other.account_id = "bob@example.com".to_string();
        let watches = vec![
            watch(WatchKind::Email, "alice@example.com", WatchState::Paused),
            other,
        ];
        let corpus = vec![record("b1", "alice@example.com")];
        assert!(matches_for(&watches, &corpus, &[], "alice@example.com").is_empty());
        assert_eq!(matches_for(&watches, &corpus, &[], "bob@example.com").len(), 1);
    }

    #[test]
    fn normalization_rules() {
        assert_eq!(
            normalize_watch_value(WatchKind::Email, " Alice@Example.COM "),
            Some("alice@example.com".to_string())
        );
        assert_eq!(normalize_watch_value(WatchKind::Email, "nope"), None);
        assert_eq!(
            normalize_watch_value(WatchKind::Domain, "Shop.Example.com"),
            Some("shop.example.com".to_string())
        );
        assert_eq!(
            normalize_watch_value(WatchKind::Phone, "+1 (555) 123-4567"),
            Some("+15551234567".to_string())
        );
        assert_eq!(normalize_watch_value(WatchKind::Phone, "123"), None);
    }
}
