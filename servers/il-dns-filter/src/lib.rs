//! `il-dns-filter` -- Interstitium DNS Filter: the NetShield-class
//! DNS filtering service (spec row V-7; gap register G-V2).
//!
//! Spec row V-7, verbatim: "**NetShield** (DNS ad/tracker/malware
//! blocking, levels) | Custom Rust DNS filter on hickory-dns with
//! curated lists + level config (G-V2, M) | CUSTOM".
//!
//! Implemented in this slice (Prism acceleration lane L-34,
//! 2026-11-17) -- the filtering DECISION CORE and its control
//! plane, NOT a DNS resolver:
//!
//! - **Filter profiles** -- `{ id, account_id, name, mode,
//!   created_at }` with `mode in { off, blocklists,
//!   blocklists_and_custom }` (the row's "levels"). Per-account
//!   CRUD with the suite isolation rule: another account's profile
//!   id is indistinguishable from nonexistent -- 404, never 403.
//! - **Blocklist subscriptions as records** -- `{ id, profile_id,
//!   list_id, enabled, created_at }`. `list_id` values are NAMED
//!   public list identifiers carried as data (e.g. `"oisd-basic"`,
//!   `"hagezi-pro"`); this service does NOT fetch any list.
//! - **Custom rules** -- `{ id, profile_id, domain, wildcard,
//!   action, created_at }` with `action in { block, allow }`.
//!   Domains are normalized at write time (lowercase, trailing
//!   dot stripped). A second rule for the same profile on the
//!   same normalized domain with the same wildcard flag is
//!   refused `409 duplicate_rule`, whatever its action -- an
//!   exact/wildcard pair for one domain carries one action only,
//!   so precedence never has to break a same-key tie.
//! - **List membership as data** -- a [`ListMembership`] store
//!   `{ list_id, domain }` that ONLY the sync seam (below) fills.
//! - **Feed seam** -- trait [`ListFeed`] (`name` + `fetch`). The
//!   production implementation is [`NotWiredListFeed`]: no list
//!   feed is wired, no list is fetched, a production sync attempt
//!   records a [`SyncAttempt`] with outcome `not_wired`, imports
//!   NOTHING, and answers `409 list_feed_not_wired`. No list
//!   content is fabricated anywhere in this service; tests seed
//!   membership only through a test double feed named as such.
//!   `POST /api/v1/sync` drives one attempt; `GET
//!   /api/v1/sync-attempts` shows the honest history.
//! - **Decision core (pure)** -- [`decide`] is the deliverable:
//!   `decide(profile, subscriptions, rules, membership,
//!   query_domain) -> Decision`. Precedence, exactly:
//!     1. profile `off` -> Allow, reason `profile_off` (nothing
//!        blocks; filtering is disabled);
//!     2. in `blocklists_and_custom` mode only, a matching custom
//!        ALLOW rule -> Allow, reason `custom_rule`;
//!     3. in `blocklists_and_custom` mode only, a matching custom
//!        BLOCK rule -> Block, reason `custom_rule`;
//!     4. membership of the normalized query domain in any
//!        ENABLED subscribed list -> Block, reason
//!        `list_membership` with that `list_id`;
//!     5. otherwise -> Allow, reason `no_match`.
//!   Precedence is by CLASS, not specificity: a wildcard allow
//!   beats an exact block, and any custom allow beats list
//!   membership. Custom rules are stored records in every mode
//!   but are APPLIED only in `blocklists_and_custom` mode; in
//!   `blocklists` mode the decision uses list membership alone.
//!   Matching, exactly:
//!     * the query domain is normalized (trimmed, lowercased,
//!       one trailing dot stripped) before any matching;
//!     * an exact custom rule matches only the identical
//!       normalized domain;
//!     * a wildcard custom rule for `example.com` (stored with
//!       `wildcard = true`, conceptually `*.example.com`)
//!       matches any subdomain -- `a.example.com` and
//!       `a.b.example.com` -- but NOT `example.com` itself;
//!     * list membership is EXACT match only: a membership entry
//!       for `ads.example.com` does not block
//!       `sub.ads.example.com`. Wildcard semantics belong to
//!       custom rules alone (documented, unit-tested).
//! - **Query log as data** -- [`record_decision`] appends the
//!   computed decision for a profile to a bounded per-profile
//!   log, capped at [`QUERY_LOG_CAP`] entries per profile (the
//!   last 1,000; oldest dropped first), exposed read-only at
//!   `GET /api/v1/profiles/{id}/query-log`. A decision is
//!   recorded ONLY when a caller invokes the record endpoint
//!   (`POST /api/v1/profiles/{id}/record-decision`); the pure
//!   decide endpoint records nothing.
//!
//! What this service is NOT: it does NOT intercept, answer or
//! forward real DNS traffic. There is no hickory-dns resolver,
//! no UDP/53 listener and no VPN integration in this slice; the
//! decision core is the seam a future resolver data plane (the
//! row's hickory-dns half) and the VPN profile tooling (V-8:
//! tunnel DNS = this filter) call. The stub description's
//! "on hickory-dns" wording is kept verbatim in Cargo.toml as
//! the row's target architecture, not as a claim about this
//! slice.
//!
//! Auth: Bearer tokens, the suite pattern -- validated against
//! the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against
//! configured token->identity pairs (`IL_DNS_FILTER_TOKENS`).
//! The Bearer identity IS the account. Missing/invalid token ->
//! 401. Errors are typed JSON `{error, code}` everywhere.
//!
//! Persistence: `il-platform`'s JSON document store -- one
//! snapshot of every account's profiles, subscriptions, rules,
//! imported membership, sync attempts and query logs, atomically
//! rewritten per mutation; a restart restores the exact state.
//!
//! Default bind: `127.0.0.1:8749` (`IL_DNS_FILTER_ADDR`,
//! `IL_DNS_FILTER_DB`, `IL_DNS_FILTER_TOKENS`).

use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Per-profile query-log cap: the last 1,000 recorded decisions.
pub const QUERY_LOG_CAP: usize = 1_000;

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
        for entry in std::env::var("IL_DNS_FILTER_TOKENS").unwrap_or_default().split(',') {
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
pub struct DnsConfig {
    pub auth: ServiceAuth,
}

impl DnsConfig {
    pub fn from_env() -> DnsConfig {
        DnsConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Model: profiles, subscriptions, custom rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterMode {
    Off,
    Blocklists,
    BlocklistsAndCustom,
}

impl FilterMode {
    fn parse(s: &str) -> Option<FilterMode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(FilterMode::Off),
            "blocklists" => Some(FilterMode::Blocklists),
            "blocklists_and_custom" => Some(FilterMode::BlocklistsAndCustom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterProfile {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub mode: FilterMode,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistSubscription {
    pub id: String,
    pub profile_id: String,
    /// Named public list identifier, carried as data only
    /// (e.g. "oisd-basic", "hagezi-pro"). Never fetched here.
    pub list_id: String,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    Allow,
}

impl RuleAction {
    fn parse(s: &str) -> Option<RuleAction> {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => Some(RuleAction::Block),
            "allow" => Some(RuleAction::Allow),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub profile_id: String,
    /// Normalized domain (lowercase, no trailing dot).
    pub domain: String,
    /// True = `*.domain` (subdomains only, never the apex).
    pub wildcard: bool,
    pub action: RuleAction,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Model: list membership, sync attempts, decisions, query log
// ---------------------------------------------------------------------------

/// One membership fact, filled ONLY through the feed seam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMembership {
    pub list_id: String,
    /// Normalized domain.
    pub domain: String,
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
    pub imported: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    /// Profile mode is off: filtering disabled, query allowed.
    ProfileOff,
    /// A custom rule decided (allow or block, per `outcome`).
    CustomRule,
    /// An enabled subscribed list contains the domain.
    ListMembership,
    /// Nothing matched: query allowed.
    NoMatch,
}

/// The decision core's output: a flat, API-friendly record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub outcome: Outcome,
    pub reason: DecisionReason,
    /// The list that blocked, when `reason == ListMembership`.
    #[serde(default)]
    pub list_id: Option<String>,
    /// The normalized query domain the decision was made for.
    pub domain: String,
}

impl Decision {
    fn allow(reason: DecisionReason, domain: &str) -> Decision {
        Decision { outcome: Outcome::Allow, reason, list_id: None, domain: domain.to_string() }
    }
    fn block(reason: DecisionReason, list_id: Option<String>, domain: &str) -> Decision {
        Decision { outcome: Outcome::Block, reason, list_id, domain: domain.to_string() }
    }
}

/// One recorded decision in a profile's bounded query log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogEntry {
    pub profile_id: String,
    /// Normalized query domain.
    pub domain: String,
    pub outcome: Outcome,
    pub reason: DecisionReason,
    #[serde(default)]
    pub list_id: Option<String>,
    pub at: i64,
}

// ---------------------------------------------------------------------------
// Feed seam
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    NotWired,
    Failed(String),
}

pub trait ListFeed: Send + Sync {
    fn name(&self) -> &str;
    fn fetch(&self) -> Result<Vec<ListMembership>, FeedError>;
}

/// Production feed: NOT WIRED. No blocklist is fetched in this
/// deployment -- list fetching / a list-update job (G-V2) is a
/// future adapter behind this same trait. Every fetch therefore
/// reports `NotWired` and no list content exists in production
/// until a real adapter replaces this type.
pub struct NotWiredListFeed;

impl ListFeed for NotWiredListFeed {
    fn name(&self) -> &str {
        "not-wired"
    }
    fn fetch(&self) -> Result<Vec<ListMembership>, FeedError> {
        Err(FeedError::NotWired)
    }
}

// ---------------------------------------------------------------------------
// Normalization + validation
// ---------------------------------------------------------------------------

/// Normalize a domain: trim, lowercase, strip ONE trailing dot.
/// `None` if the result is not a valid domain shape.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut v = raw.trim().to_ascii_lowercase();
    if v.ends_with('.') {
        v.pop();
    }
    if valid_domain(&v) {
        Some(v)
    } else {
        None
    }
}

/// Normalize without validating (for membership storage, where
/// the feed's entries are folded to the same canonical form the
/// matcher compares against).
pub fn fold_domain(raw: &str) -> String {
    let mut v = raw.trim().to_ascii_lowercase();
    if v.ends_with('.') {
        v.pop();
    }
    v
}

fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn valid_list_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ---------------------------------------------------------------------------
// Decision core (pure)
// ---------------------------------------------------------------------------

fn rule_matches(rule: &CustomRule, normalized_query: &str) -> bool {
    if rule.wildcard {
        // `*.example.com`: any proper subdomain, never the apex.
        normalized_query.len() > rule.domain.len() + 1
            && normalized_query.ends_with(&rule.domain)
            && normalized_query.as_bytes()[normalized_query.len() - rule.domain.len() - 1] == b'.'
    } else {
        normalized_query == rule.domain
    }
}

/// The pure decision function documented at the top of this
/// file. Inputs are the profile's own records; membership is the
/// global store the feed seam fills. Deterministic: rules and
/// subscriptions are consulted in slice order within each
/// precedence class.
pub fn decide(
    profile: &FilterProfile,
    subscriptions: &[BlocklistSubscription],
    rules: &[CustomRule],
    membership: &[ListMembership],
    query_domain: &str,
) -> Decision {
    let domain = fold_domain(query_domain);
    if profile.mode == FilterMode::Off {
        return Decision::allow(DecisionReason::ProfileOff, &domain);
    }
    if profile.mode == FilterMode::BlocklistsAndCustom {
        let own: Vec<&CustomRule> =
            rules.iter().filter(|r| r.profile_id == profile.id).collect();
        if own.iter().any(|r| r.action == RuleAction::Allow && rule_matches(r, &domain)) {
            return Decision::allow(DecisionReason::CustomRule, &domain);
        }
        if own.iter().any(|r| r.action == RuleAction::Block && rule_matches(r, &domain)) {
            return Decision::block(DecisionReason::CustomRule, None, &domain);
        }
    }
    for sub in subscriptions
        .iter()
        .filter(|s| s.profile_id == profile.id && s.enabled)
    {
        if membership
            .iter()
            .any(|m| m.list_id == sub.list_id && m.domain == domain)
        {
            return Decision::block(
                DecisionReason::ListMembership,
                Some(sub.list_id.clone()),
                &domain,
            );
        }
    }
    Decision::allow(DecisionReason::NoMatch, &domain)
}

/// Append `decision` for `domain` to `log` (the whole store's
/// log), enforcing the per-profile cap of [`QUERY_LOG_CAP`]:
/// when a profile exceeds the cap its oldest entries drop first.
pub fn record_decision(
    log: &mut Vec<QueryLogEntry>,
    profile_id: &str,
    domain: &str,
    decision: &Decision,
    at: i64,
) -> QueryLogEntry {
    let entry = QueryLogEntry {
        profile_id: profile_id.to_string(),
        domain: fold_domain(domain),
        outcome: decision.outcome,
        reason: decision.reason,
        list_id: decision.list_id.clone(),
        at,
    };
    log.push(entry.clone());
    let count = log.iter().filter(|e| e.profile_id == profile_id).count();
    if count > QUERY_LOG_CAP {
        let mut excess = count - QUERY_LOG_CAP;
        log.retain(|e| {
            if e.profile_id == profile_id && excess > 0 {
                excess -= 1;
                false
            } else {
                true
            }
        });
    }
    entry
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    profiles: Vec<FilterProfile>,
    subscriptions: Vec<BlocklistSubscription>,
    rules: Vec<CustomRule>,
    membership: Vec<ListMembership>,
    sync_attempts: Vec<SyncAttempt>,
    query_log: Vec<QueryLogEntry>,
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
    feed: Arc<dyn ListFeed>,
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

fn auth(config: &DnsConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

fn find_profile<'a>(data: &'a StoreData, account: &str, id: &str) -> Option<&'a FilterProfile> {
    data.profiles.iter().find(|p| p.id == id && p.account_id == account)
}

fn decide_for(data: &StoreData, profile: &FilterProfile, domain: &str) -> Decision {
    decide(profile, &data.subscriptions, &data.rules, &data.membership, domain)
}

// ---------------------------------------------------------------------------
// Handlers: profiles
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateProfileRequest {
    name: String,
    mode: String,
}

fn create_profile(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateProfileRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return typed(400, "invalid_profile_name", "name must not be empty");
    }
    let Some(mode) = FilterMode::parse(&req.mode) else {
        return typed(
            400,
            "invalid_filter_mode",
            "mode must be off, blocklists or blocklists_and_custom",
        );
    };
    let profile = FilterProfile {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: caller,
        name,
        mode,
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&profile).unwrap();
    let mut data = shared.data.lock().unwrap();
    data.profiles.push(profile);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_profiles(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let profiles: Vec<Value> = data
        .profiles
        .iter()
        .filter(|p| p.account_id == caller)
        .map(|p| serde_json::to_value(p).unwrap())
        .collect();
    Response::json(200, json!({ "profiles": profiles }))
}

fn get_profile(shared: &Shared, config: &DnsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match find_profile(&data, &caller, id) {
        Some(p) => Response::json(200, serde_json::to_value(p).unwrap()),
        None => not_found("profile"),
    }
}

#[derive(Deserialize)]
struct UpdateProfileRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

fn update_profile(shared: &Shared, config: &DnsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateProfileRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data.profiles.iter().position(|p| p.id == id && p.account_id == caller)
    else {
        return not_found("profile");
    };
    let mut profile = data.profiles[idx].clone();
    if let Some(n) = &req.name {
        let name = n.trim().to_string();
        if name.is_empty() {
            return typed(400, "invalid_profile_name", "name must not be empty");
        }
        profile.name = name;
    }
    if let Some(m) = &req.mode {
        match FilterMode::parse(m) {
            Some(mode) => profile.mode = mode,
            None => {
                return typed(
                    400,
                    "invalid_filter_mode",
                    "mode must be off, blocklists or blocklists_and_custom",
                )
            }
        }
    }
    data.profiles[idx] = profile.clone();
    shared.persist(&data);
    Response::json(200, serde_json::to_value(&profile).unwrap())
}

fn delete_profile(shared: &Shared, config: &DnsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data.profiles.iter().position(|p| p.id == id && p.account_id == caller)
    else {
        return not_found("profile");
    };
    data.profiles.remove(idx);
    // The profile's subscriptions, rules and log go with it.
    data.subscriptions.retain(|s| s.profile_id != id);
    data.rules.retain(|r| r.profile_id != id);
    data.query_log.retain(|e| e.profile_id != id);
    shared.persist(&data);
    Response::json(200, json!({ "deleted": true, "id": id }))
}

// ---------------------------------------------------------------------------
// Handlers: subscriptions + custom rules (scoped to a profile)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateSubscriptionRequest {
    list_id: String,
    #[serde(default)]
    enabled: Option<bool>,
}

fn create_subscription(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateSubscriptionRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let list_id = req.list_id.trim().to_string();
    if !valid_list_id(&list_id) {
        return typed(400, "invalid_list_id", "list_id must be a named list identifier");
    }
    let mut data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    if data
        .subscriptions
        .iter()
        .any(|s| s.profile_id == profile_id && s.list_id == list_id)
    {
        return typed(409, "duplicate_subscription", "profile already subscribes to this list");
    }
    let sub = BlocklistSubscription {
        id: uuid::Uuid::new_v4().to_string(),
        profile_id: profile_id.to_string(),
        list_id,
        enabled: req.enabled.unwrap_or(true),
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&sub).unwrap();
    data.subscriptions.push(sub);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_subscriptions(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let subs: Vec<Value> = data
        .subscriptions
        .iter()
        .filter(|s| s.profile_id == profile_id)
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
    Response::json(200, json!({ "subscriptions": subs }))
}

#[derive(Deserialize)]
struct UpdateSubscriptionRequest {
    #[serde(default)]
    enabled: Option<bool>,
}

fn update_subscription(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
    sub_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateSubscriptionRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let Some(idx) = data
        .subscriptions
        .iter()
        .position(|s| s.id == sub_id && s.profile_id == profile_id)
    else {
        return not_found("subscription");
    };
    if let Some(enabled) = req.enabled {
        data.subscriptions[idx].enabled = enabled;
    }
    let view = serde_json::to_value(&data.subscriptions[idx]).unwrap();
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_subscription(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
    sub_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let Some(idx) = data
        .subscriptions
        .iter()
        .position(|s| s.id == sub_id && s.profile_id == profile_id)
    else {
        return not_found("subscription");
    };
    data.subscriptions.remove(idx);
    shared.persist(&data);
    Response::json(200, json!({ "deleted": true, "id": sub_id }))
}

#[derive(Deserialize)]
struct CreateRuleRequest {
    domain: String,
    #[serde(default)]
    wildcard: bool,
    action: String,
}

fn create_rule(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateRuleRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(domain) = normalize_domain(&req.domain) else {
        return typed(400, "invalid_rule_domain", "domain is not a valid domain shape");
    };
    let Some(action) = RuleAction::parse(&req.action) else {
        return typed(400, "invalid_rule_action", "action must be block or allow");
    };
    let mut data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    if data.rules.iter().any(|r| {
        r.profile_id == profile_id && r.domain == domain && r.wildcard == req.wildcard
    }) {
        return typed(
            409,
            "duplicate_rule",
            "a rule for this domain and wildcard flag already exists on the profile",
        );
    }
    let rule = CustomRule {
        id: uuid::Uuid::new_v4().to_string(),
        profile_id: profile_id.to_string(),
        domain,
        wildcard: req.wildcard,
        action,
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&rule).unwrap();
    data.rules.push(rule);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_rules(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let rules: Vec<Value> = data
        .rules
        .iter()
        .filter(|r| r.profile_id == profile_id)
        .map(|r| serde_json::to_value(r).unwrap())
        .collect();
    Response::json(200, json!({ "rules": rules }))
}

fn delete_rule(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
    rule_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let Some(idx) = data
        .rules
        .iter()
        .position(|r| r.id == rule_id && r.profile_id == profile_id)
    else {
        return not_found("rule");
    };
    data.rules.remove(idx);
    shared.persist(&data);
    Response::json(200, json!({ "deleted": true, "id": rule_id }))
}

// ---------------------------------------------------------------------------
// Handlers: decide, record-decision, query log
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DecideRequest {
    domain: String,
}

fn decide_endpoint(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DecideRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(domain) = normalize_domain(&req.domain) else {
        return typed(400, "invalid_query_domain", "domain is not a valid domain shape");
    };
    let data = shared.data.lock().unwrap();
    let Some(profile) = find_profile(&data, &caller, profile_id).cloned() else {
        return not_found("profile");
    };
    // Pure: this endpoint records NOTHING in the query log.
    let decision = decide_for(&data, &profile, &domain);
    Response::json(200, serde_json::to_value(&decision).unwrap())
}

fn record_decision_endpoint(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: DecideRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(domain) = normalize_domain(&req.domain) else {
        return typed(400, "invalid_query_domain", "domain is not a valid domain shape");
    };
    let mut data = shared.data.lock().unwrap();
    let Some(profile) = find_profile(&data, &caller, profile_id).cloned() else {
        return not_found("profile");
    };
    let decision = decide_for(&data, &profile, &domain);
    let entry = record_decision(&mut data.query_log, profile_id, &domain, &decision, now_unix());
    let view = serde_json::to_value(&entry).unwrap();
    shared.persist(&data);
    Response::json(201, view)
}

fn list_query_log(
    shared: &Shared,
    config: &DnsConfig,
    request: &Request,
    profile_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if find_profile(&data, &caller, profile_id).is_none() {
        return not_found("profile");
    }
    let entries: Vec<Value> = data
        .query_log
        .iter()
        .filter(|e| e.profile_id == profile_id)
        .map(|e| serde_json::to_value(e).unwrap())
        .collect();
    Response::json(
        200,
        json!({ "query_log": entries, "count": entries.len(), "cap": QUERY_LOG_CAP }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: membership, sync, sync attempts
// ---------------------------------------------------------------------------

fn list_membership(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
    if let Err(resp) = auth(config, request) {
        return resp;
    }
    let data = shared.data.lock().unwrap();
    let entries: Vec<Value> = data
        .membership
        .iter()
        .map(|m| serde_json::to_value(m).unwrap())
        .collect();
    Response::json(200, json!({ "membership": entries, "count": entries.len() }))
}

fn sync(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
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
                "list_feed_not_wired",
                "no blocklist feed is wired in this deployment; nothing was imported",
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
            typed(502, "list_feed_failed", format!("blocklist feed failed: {note}"))
        }
        Ok(entries) => {
            let mut data = shared.data.lock().unwrap();
            let mut imported = 0usize;
            for entry in entries {
                let folded = ListMembership {
                    list_id: entry.list_id,
                    domain: fold_domain(&entry.domain),
                };
                if data.membership.contains(&folded) {
                    continue;
                }
                data.membership.push(folded);
                imported += 1;
            }
            let membership_size = data.membership.len();
            data.sync_attempts.push(SyncAttempt {
                at: now_unix(),
                feed: feed_name.clone(),
                outcome: SyncOutcome::Imported,
                imported,
            });
            shared.persist(&data);
            Response::json(
                200,
                json!({ "feed": feed_name, "imported": imported, "membership_size": membership_size }),
            )
        }
    }
}

fn list_sync_attempts(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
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

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium DNS Filter</title></head>
<body>
<h1>Interstitium DNS Filter</h1>
<p>NetShield-class filtering decision core: filter profiles,
blocklist subscriptions as records, custom rules, list membership
as data, and a bounded query log. An Interstitium Labs product.</p>
<p>This service does NOT intercept or answer real DNS traffic and
no blocklist feed is wired in this deployment: a sync attempt
records that honestly and imports nothing. No list content is
fabricated by this service.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &DnsConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-dns-filter", "Interstitium DNS Filter", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "profiles"]) => list_profiles(shared, config, request),
        ("POST", ["api", "v1", "profiles"]) => create_profile(shared, config, request),
        ("GET", ["api", "v1", "profiles", id]) => get_profile(shared, config, request, id),
        ("PATCH", ["api", "v1", "profiles", id]) => update_profile(shared, config, request, id),
        ("PUT", ["api", "v1", "profiles", id]) => update_profile(shared, config, request, id),
        ("DELETE", ["api", "v1", "profiles", id]) => delete_profile(shared, config, request, id),
        ("GET", ["api", "v1", "profiles", id, "subscriptions"]) => {
            list_subscriptions(shared, config, request, id)
        }
        ("POST", ["api", "v1", "profiles", id, "subscriptions"]) => {
            create_subscription(shared, config, request, id)
        }
        ("PATCH", ["api", "v1", "profiles", id, "subscriptions", sub]) => {
            update_subscription(shared, config, request, id, sub)
        }
        ("PUT", ["api", "v1", "profiles", id, "subscriptions", sub]) => {
            update_subscription(shared, config, request, id, sub)
        }
        ("DELETE", ["api", "v1", "profiles", id, "subscriptions", sub]) => {
            delete_subscription(shared, config, request, id, sub)
        }
        ("GET", ["api", "v1", "profiles", id, "rules"]) => list_rules(shared, config, request, id),
        ("POST", ["api", "v1", "profiles", id, "rules"]) => {
            create_rule(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "profiles", id, "rules", rule]) => {
            delete_rule(shared, config, request, id, rule)
        }
        ("POST", ["api", "v1", "profiles", id, "decide"]) => {
            decide_endpoint(shared, config, request, id)
        }
        ("POST", ["api", "v1", "profiles", id, "record-decision"]) => {
            record_decision_endpoint(shared, config, request, id)
        }
        ("GET", ["api", "v1", "profiles", id, "query-log"]) => {
            list_query_log(shared, config, request, id)
        }
        ("GET", ["api", "v1", "membership"]) => list_membership(shared, config, request),
        ("POST", ["api", "v1", "sync"]) => sync(shared, config, request),
        ("GET", ["api", "v1", "sync-attempts"]) => list_sync_attempts(shared, config, request),
        _ => typed(404, "not_found", "not found"),
    }
}

pub fn serve(listener: TcpListener, store_path: &Path, config: DnsConfig) {
    serve_with_feed(listener, store_path, config, Arc::new(NotWiredListFeed))
}

/// Serve with an injected [`ListFeed`] -- the seam tests drive
/// with a test double, and a future real list adapter (list
/// fetching / update job) plugs into.
pub fn serve_with_feed(
    listener: TcpListener,
    store_path: &Path,
    config: DnsConfig,
    feed: Arc<dyn ListFeed>,
) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store, feed });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium DNS Filter", "il-dns-filter", addr)
}

// ---------------------------------------------------------------------------
// Unit tests: the pure decision core + normalization + log cap
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(mode: FilterMode) -> FilterProfile {
        FilterProfile {
            id: "p1".to_string(),
            account_id: "alice@example.com".to_string(),
            name: "test".to_string(),
            mode,
            created_at: 1,
        }
    }

    fn sub(list_id: &str, enabled: bool) -> BlocklistSubscription {
        BlocklistSubscription {
            id: format!("s-{list_id}"),
            profile_id: "p1".to_string(),
            list_id: list_id.to_string(),
            enabled,
            created_at: 1,
        }
    }

    fn rule(domain: &str, wildcard: bool, action: RuleAction) -> CustomRule {
        CustomRule {
            id: format!("r-{domain}-{wildcard}"),
            profile_id: "p1".to_string(),
            domain: domain.to_string(),
            wildcard,
            action,
            created_at: 1,
        }
    }

    fn member(list_id: &str, domain: &str) -> ListMembership {
        ListMembership { list_id: list_id.to_string(), domain: domain.to_string() }
    }

    #[test]
    fn decide_precedence_allow_beats_block_beats_list() {
        let p = profile(FilterMode::BlocklistsAndCustom);
        let subs = vec![sub("oisd-basic", true)];
        let membership = vec![member("oisd-basic", "evil.example.com")];
        // Exact block + wildcard allow: allow wins by CLASS.
        let rules = vec![
            rule("evil.example.com", false, RuleAction::Block),
            rule("example.com", true, RuleAction::Allow),
        ];
        let d = decide(&p, &subs, &rules, &membership, "evil.example.com");
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(d.reason, DecisionReason::CustomRule);
        // Without the allow, the block beats list membership.
        let rules = vec![rule("evil.example.com", false, RuleAction::Block)];
        let d = decide(&p, &subs, &rules, &membership, "evil.example.com");
        assert_eq!(d.outcome, Outcome::Block);
        assert_eq!(d.reason, DecisionReason::CustomRule);
        // Without any custom rule, list membership blocks.
        let d = decide(&p, &subs, &[], &membership, "evil.example.com");
        assert_eq!(d.outcome, Outcome::Block);
        assert_eq!(d.reason, DecisionReason::ListMembership);
        assert_eq!(d.list_id.as_deref(), Some("oisd-basic"));
    }

    #[test]
    fn decide_wildcard_subdomain_not_apex_and_off_and_blocklists_mode() {
        let p = profile(FilterMode::BlocklistsAndCustom);
        let rules = vec![rule("example.com", true, RuleAction::Block)];
        assert_eq!(decide(&p, &[], &rules, &[], "a.example.com").outcome, Outcome::Block);
        assert_eq!(decide(&p, &[], &rules, &[], "a.b.example.com").outcome, Outcome::Block);
        let apex = decide(&p, &[], &rules, &[], "example.com");
        assert_eq!(apex.outcome, Outcome::Allow);
        assert_eq!(apex.reason, DecisionReason::NoMatch);

        // Off: nothing blocks, reason profile_off.
        let off = profile(FilterMode::Off);
        let d = decide(&off, &[], &rules, &[], "a.example.com");
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(d.reason, DecisionReason::ProfileOff);

        // Blocklists mode: custom rules are NOT applied.
        let bl = profile(FilterMode::Blocklists);
        let d = decide(&bl, &[], &rules, &[], "a.example.com");
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(d.reason, DecisionReason::NoMatch);

        // Disabled subscription never blocks.
        let subs = vec![sub("oisd-basic", false)];
        let membership = vec![member("oisd-basic", "ads.example.com")];
        let d = decide(&p, &subs, &[], &membership, "ads.example.com");
        assert_eq!(d.outcome, Outcome::Allow);
    }

    #[test]
    fn decide_normalizes_and_membership_is_exact_only() {
        let p = profile(FilterMode::Blocklists);
        let subs = vec![sub("hagezi-pro", true)];
        let membership = vec![member("hagezi-pro", "ads.example.com")];
        let d = decide(&p, &subs, &[], &membership, " ADS.Example.COM. ");
        assert_eq!(d.outcome, Outcome::Block);
        assert_eq!(d.domain, "ads.example.com");
        // Exact only: a subdomain of a listed domain is allowed.
        let d = decide(&p, &subs, &[], &membership, "sub.ads.example.com");
        assert_eq!(d.outcome, Outcome::Allow);
        assert_eq!(normalize_domain("Example.COM."), Some("example.com".to_string()));
        assert_eq!(normalize_domain("not a domain"), None);
    }

    #[test]
    fn query_log_cap_is_per_profile() {
        let mut log: Vec<QueryLogEntry> = Vec::new();
        let d = Decision::allow(DecisionReason::NoMatch, "x.example.com");
        for i in 0..(QUERY_LOG_CAP + 5) {
            record_decision(&mut log, "p1", &format!("d{i}.example.com"), &d, i as i64);
        }
        record_decision(&mut log, "p2", "other.example.com", &d, 99999);
        let p1: Vec<&QueryLogEntry> = log.iter().filter(|e| e.profile_id == "p1").collect();
        assert_eq!(p1.len(), QUERY_LOG_CAP);
        // Oldest five dropped; first retained is d5.
        assert_eq!(p1[0].domain, "d5.example.com");
        assert_eq!(log.iter().filter(|e| e.profile_id == "p2").count(), 1);
    }
}
