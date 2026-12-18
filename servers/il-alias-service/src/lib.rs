//! `il-alias-service` — Interstitium Aliases: the hide-my-email /
//! alias service (spec G-M2; rows M-4 and M-23).
//!
//! Implemented in this slice (Prism acceleration lane L-29, 2026-11-17):
//!
//! - **Alias model + lifecycle** — an alias is
//!   `{ id, account_id, address, kind, target, state, label, created_at,
//!   updated_at, forward_count, reply_count, send_count }` with
//!   `kind ∈ { hide_my_email, custom_domain, plus_address }` and
//!   `state ∈ { active, disabled, deleted }`. Create (generated local
//!   part with collision retry for hide-my-email; explicit local part
//!   for custom-domain and plus addresses), disable / enable, delete
//!   as a TOMBSTONE (the record stays, in `deleted` state, so the
//!   resolver can distinguish it from an address that never existed),
//!   label updates, and list with a `state` filter.
//! - **Targets** — an alias forwards to ONE real mailbox address of
//!   the SAME account. The account's own addresses are its Bearer
//!   identity when that identity is email-shaped, plus addresses the
//!   account registers via `POST /api/v1/addresses`. Shape is
//!   validated (`400 invalid_target`); a target that is another
//!   account's identity or registered address is refused
//!   (`403 cross_account_target`); a target owned by nobody is
//!   refused (`400 target_not_owned`).
//! - **Custom domains** — `DomainRecord { id, account_id, domain,
//!   state: unverified | verified, verification_token_hash, … }`
//!   with the org service's proof discipline: a verification token is
//!   issued exactly once (on add / rotate), only its SHA-256 hash
//!   (via `il-platform`'s `session_hash`) is stored, and proof goes
//!   through the [`DomainProver`] seam. The production prover is
//!   [`NotWiredDomainProver`], so a token-correct verify returns
//!   `409 domain_proof_not_wired` and the domain stays `unverified`.
//!   Aliases on an unverified custom domain CAN be created as records
//!   (they are created in `disabled` state) but CANNOT be activated:
//!   enabling one returns `409 domain_unverified`. Hide-my-email
//!   aliases on the service domain activate immediately.
//! - **Routing decision core** — [`resolve_alias`], a pure function
//!   over the stored records: `Forward { target }` or
//!   `Reject { reason }` with `reason ∈ { unknown_alias,
//!   alias_disabled, alias_deleted, domain_unverified }`. This is
//!   the seam a mail-delivery layer would call.
//! - **Custom-domain DNS plan + evaluation (§2.0 row 4, service
//!   side; driver run 2026-12-03)** — `domain_dns_plan` emits the
//!   records a custom domain must publish (MX, SPF, DKIM CNAME,
//!   DMARC, and the ownership TXT when the caller holds the raw
//!   token) from caller-supplied deployment values, with typed
//!   refusals; `evaluate_domain_dns` judges observed records
//!   against the plan (present / missing / mismatched, MX priority
//!   included). The live DNS lookup stays a seam: nothing here
//!   resolves, and no domain is ever claimed live from this code.
//! - **Counters as data** — `forward_count` / `reply_count` /
//!   `send_count` change ONLY through [`record_forward`] (exposed as
//!   the authenticated `POST /api/v1/aliases/{id}/record-forward`
//!   seam, body `{ "kind": "forward" | "reply" | "send" }`, default
//!   `forward`). Nothing else increments them; no counts are
//!   fabricated.
//!
//! Honesty bounds: this service does NOT deliver mail. There is no
//! SMTP, no MTA hookup, no envelope rewriting and no reply-from-alias
//! sending here — the resolver is the deliverable seam, documented
//! as such. `il-mail-core` types were reviewed and do not model
//! aliases (its model is mailboxes/messages), so no mail-core type
//! is forced into this service; the dependency is retained from the
//! stub for the future delivery seam.
//!
//! Auth: Bearer tokens, the suite pattern — validated against the
//! auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against configured
//! token→identity pairs (`IL_ALIAS_SERVICE_TOKENS`). The Bearer
//! identity IS the account: another account's alias/domain id is
//! indistinguishable from nonexistent — 404, never 403 (the one 403
//! in this service is the cross-account TARGET refusal at create
//! time, which names no other account's records). Missing/invalid
//! token → 401. Errors are typed JSON `{error, code}` everywhere.
//!
//! Persistence: `il-platform`'s JSON document store — one snapshot
//! of every account's aliases, domains and own-addresses, atomically
//! rewritten per mutation; a restart restores the exact state.
//!
//! Default bind: `127.0.0.1:8744` (`IL_ALIAS_SERVICE_ADDR`,
//! `IL_ALIAS_SERVICE_DB`, `IL_ALIAS_SERVICE_TOKENS`,
//! `IL_ALIAS_SERVICE_DOMAIN` — the hide-my-email alias domain,
//! default `alias.interstitiumlabs.dev`).

use il_platform::{
    health_json, new_session_token, now_unix, session_hash, JsonStore, PlatformError, Request,
    Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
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
        for entry in std::env::var("IL_ALIAS_SERVICE_TOKENS")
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

    /// Identities this auth config knows about (the configured
    /// token→identity pairs). Used to recognise a target address
    /// that belongs to another known account.
    pub fn known_identities(&self) -> Vec<String> {
        self.token_hashes
            .iter()
            .map(|(_, id)| id.to_ascii_lowercase())
            .collect()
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
pub struct AliasConfig {
    pub auth: ServiceAuth,
    /// Domain hide-my-email aliases are generated on.
    pub alias_domain: String,
}

impl AliasConfig {
    pub fn from_env() -> AliasConfig {
        AliasConfig {
            auth: ServiceAuth::from_env(),
            alias_domain: std::env::var("IL_ALIAS_SERVICE_DOMAIN")
                .unwrap_or_else(|_| DEFAULT_ALIAS_DOMAIN.to_string())
                .to_ascii_lowercase(),
        }
    }
}

pub const DEFAULT_ALIAS_DOMAIN: &str = "alias.interstitiumlabs.dev";

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasKind {
    HideMyEmail,
    CustomDomain,
    PlusAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasState {
    Active,
    Disabled,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alias {
    pub id: String,
    pub account_id: String,
    /// Full alias address, lowercased.
    pub address: String,
    pub kind: AliasKind,
    /// The real mailbox address this alias forwards to (one of the
    /// account's own addresses — enforced at create time).
    pub target: String,
    pub state: AliasState,
    #[serde(default)]
    pub label: Option<String>,
    /// Counters as DATA: mutated only by `record_forward`.
    #[serde(default)]
    pub forward_count: u64,
    #[serde(default)]
    pub reply_count: u64,
    #[serde(default)]
    pub send_count: u64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainState {
    Unverified,
    Verified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRecord {
    pub id: String,
    pub account_id: String,
    pub domain: String,
    pub state: DomainState,
    /// SHA-256 hash of the verification token; the raw token is
    /// returned exactly once (add / rotate) and never stored.
    pub verification_token_hash: String,
    pub created_at: i64,
    pub verified_at: Option<i64>,
}

impl DomainRecord {
    fn public_json(&self) -> Value {
        json!({
            "id": self.id,
            "account_id": self.account_id,
            "domain": self.domain,
            "state": self.state,
            "created_at": self.created_at,
            "verified_at": self.verified_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Domain proof seam (same discipline as il-org-service)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofResult {
    Proved,
    NotWired,
}

pub trait DomainProver: Send + Sync {
    fn prove(&self, domain: &str, raw_token: &str) -> ProofResult;
}

/// Production prover: the DNS TXT lookup is not wired, so it never
/// proves. A token-correct production verify therefore returns
/// `409 domain_proof_not_wired` and leaves the domain unverified.
pub struct NotWiredDomainProver;

impl DomainProver for NotWiredDomainProver {
    fn prove(&self, _domain: &str, _raw_token: &str) -> ProofResult {
        ProofResult::NotWired
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainVerifyFault {
    TokenMismatch,
}

/// Hash-check the token first (mismatch = typed fault, prover never
/// consulted), then let the prover decide. `Proved` marks the domain
/// verified; `NotWired` leaves it exactly as it was.
pub fn attempt_domain_verification(
    domain: &mut DomainRecord,
    raw_token: &str,
    prover: &dyn DomainProver,
) -> Result<ProofResult, DomainVerifyFault> {
    if session_hash(raw_token) != domain.verification_token_hash {
        return Err(DomainVerifyFault::TokenMismatch);
    }
    match prover.prove(&domain.domain, raw_token) {
        ProofResult::Proved => {
            domain.state = DomainState::Verified;
            domain.verified_at = Some(now_unix());
            Ok(ProofResult::Proved)
        }
        ProofResult::NotWired => Ok(ProofResult::NotWired),
    }
}

// ---------------------------------------------------------------------------
// Custom-domain DNS plan + evaluation (§2.0 row 4, service side)
// ---------------------------------------------------------------------------
//
// The §2.0 row 4 replacement is "Stalwart multi-domain with
// per-domain DKIM/SPF/DMARC; alias service on his domains". The
// core domain set (M-6) and this service's ownership-token records
// already exist; what was missing service-side is the DNS surface:
// the exact records a domain must publish, and a pure evaluation
// of observed records against that plan. The live DNS lookup
// itself stays a seam (as with DomainProver): this code never
// resolves anything and never claims a domain is live — it judges
// records a resolver (or the owner) supplies.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordKind {
    Mx,
    Txt,
    Cname,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub host: String,
    pub kind: DnsRecordKind,
    pub value: String,
    pub priority: Option<u16>,
}

/// Deployment values the DNS plan is built from — all supplied by
/// the caller as data; nothing here invents a mail host or a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainDnsConfig {
    pub mail_host: String,
    pub dkim_selector: String,
    pub dkim_target: String,
    /// DMARC policy: `none` | `quarantine` | `reject`.
    pub dmarc_policy: String,
    /// Raw ownership token, when the caller holds it (it is issued
    /// exactly once, at add / rotate). `None` omits the ownership
    /// TXT record from the plan.
    pub ownership_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainDnsError {
    InvalidDomain(String),
    InvalidMailHost(String),
    InvalidDkimSelector(String),
    InvalidDkimTarget(String),
    InvalidDmarcPolicy(String),
    EmptyOwnershipToken,
}

fn norm_dns_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn norm_dns_value(kind: DnsRecordKind, s: &str) -> String {
    let mut v = s.trim().to_string();
    if kind == DnsRecordKind::Txt && v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v = v[1..v.len() - 1].to_string();
    }
    if kind != DnsRecordKind::Txt {
        v = v.trim_end_matches('.').to_string();
    }
    v.to_ascii_lowercase()
}

fn dns_record_matches(a: &DnsRecord, b: &DnsRecord) -> bool {
    a.kind == b.kind
        && norm_dns_name(&a.host) == norm_dns_name(&b.host)
        && norm_dns_value(a.kind, &a.value) == norm_dns_value(b.kind, &b.value)
        && (a.kind != DnsRecordKind::Mx || a.priority == b.priority)
}

/// The records a custom domain must publish for the suite: MX to
/// the deployment mail host, SPF authorising that MX, a DKIM
/// CNAME for the selector, a DMARC policy record, and — when the
/// caller holds the raw token — the ownership TXT record the
/// DomainProver seam checks. Typed refusals for every bad input.
pub fn domain_dns_plan(
    domain: &str,
    cfg: &DomainDnsConfig,
) -> Result<Vec<DnsRecord>, DomainDnsError> {
    let domain = norm_dns_name(domain);
    if !valid_domain(&domain) {
        return Err(DomainDnsError::InvalidDomain(domain));
    }
    let mail_host = norm_dns_name(&cfg.mail_host);
    if !valid_domain(&mail_host) {
        return Err(DomainDnsError::InvalidMailHost(cfg.mail_host.clone()));
    }
    let selector = cfg.dkim_selector.trim().to_ascii_lowercase();
    if selector.is_empty()
        || !selector
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DomainDnsError::InvalidDkimSelector(
            cfg.dkim_selector.clone(),
        ));
    }
    let dkim_target = norm_dns_name(&cfg.dkim_target);
    if !valid_domain(&dkim_target) {
        return Err(DomainDnsError::InvalidDkimTarget(cfg.dkim_target.clone()));
    }
    let policy = cfg.dmarc_policy.trim().to_ascii_lowercase();
    if !matches!(policy.as_str(), "none" | "quarantine" | "reject") {
        return Err(DomainDnsError::InvalidDmarcPolicy(
            cfg.dmarc_policy.clone(),
        ));
    }
    let mut records = vec![
        DnsRecord {
            host: domain.clone(),
            kind: DnsRecordKind::Mx,
            value: mail_host,
            priority: Some(10),
        },
        DnsRecord {
            host: domain.clone(),
            kind: DnsRecordKind::Txt,
            value: "v=spf1 mx -all".to_string(),
            priority: None,
        },
        DnsRecord {
            host: format!("{selector}._domainkey.{domain}"),
            kind: DnsRecordKind::Cname,
            value: dkim_target,
            priority: None,
        },
        DnsRecord {
            host: format!("_dmarc.{domain}"),
            kind: DnsRecordKind::Txt,
            value: format!("v=DMARC1; p={policy}; rua=mailto:dmarc@{domain}"),
            priority: None,
        },
    ];
    if let Some(token) = &cfg.ownership_token {
        let token = token.trim();
        if token.is_empty() {
            return Err(DomainDnsError::EmptyOwnershipToken);
        }
        records.push(DnsRecord {
            host: format!("_prism-verify.{domain}"),
            kind: DnsRecordKind::Txt,
            value: format!("prism-verify={token}"),
            priority: None,
        });
    }
    Ok(records)
}

/// Outcome of judging observed DNS records against a plan.
/// `mismatched` = a record exists at the expected host+kind but
/// with a different value (or MX priority); `missing` = nothing
/// at that host+kind at all. Extra observed records are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsEvaluation {
    pub present: Vec<DnsRecord>,
    pub missing: Vec<DnsRecord>,
    pub mismatched: Vec<DnsRecord>,
}

impl DnsEvaluation {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.mismatched.is_empty()
    }
}

pub fn evaluate_domain_dns(expected: &[DnsRecord], observed: &[DnsRecord]) -> DnsEvaluation {
    let mut out = DnsEvaluation {
        present: Vec::new(),
        missing: Vec::new(),
        mismatched: Vec::new(),
    };
    for want in expected {
        if observed.iter().any(|o| dns_record_matches(want, o)) {
            out.present.push(want.clone());
        } else if observed.iter().any(|o| {
            o.kind == want.kind && norm_dns_name(&o.host) == norm_dns_name(&want.host)
        }) {
            out.mismatched.push(want.clone());
        } else {
            out.missing.push(want.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Routing decision core (pure)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    UnknownAlias,
    AliasDisabled,
    AliasDeleted,
    DomainUnverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Resolution {
    Forward { target: String, alias_id: String },
    Reject { reason: RejectReason },
}

/// The routing decision a delivery layer would call: given every
/// stored alias + domain record, decide what happens to mail
/// addressed to `alias_address`. Deterministic and pure.
/// Deleted is checked before disabled so a tombstone always reads
/// `alias_deleted`, distinct from `unknown_alias`.
pub fn resolve_in(
    aliases: &[Alias],
    domains: &[DomainRecord],
    alias_address: &str,
) -> Resolution {
    let needle = alias_address.trim().to_ascii_lowercase();
    let Some(alias) = aliases.iter().find(|a| a.address == needle) else {
        return Resolution::Reject { reason: RejectReason::UnknownAlias };
    };
    match alias.state {
        AliasState::Deleted => {
            return Resolution::Reject { reason: RejectReason::AliasDeleted };
        }
        AliasState::Disabled => {
            return Resolution::Reject { reason: RejectReason::AliasDisabled };
        }
        AliasState::Active => {}
    }
    if alias.kind == AliasKind::CustomDomain {
        let domain_part = needle.rsplit('@').next().unwrap_or("");
        let verified = domains.iter().any(|d| {
            d.account_id == alias.account_id
                && d.domain == domain_part
                && d.state == DomainState::Verified
        });
        if !verified {
            return Resolution::Reject { reason: RejectReason::DomainUnverified };
        }
    }
    Resolution::Forward {
        target: alias.target.clone(),
        alias_id: alias.id.clone(),
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    aliases: Vec<Alias>,
    domains: Vec<DomainRecord>,
    /// account_id -> its own real mailbox addresses (beyond the
    /// email-shaped identity itself).
    own_addresses: BTreeMap<String, Vec<String>>,
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
    prover: Arc<dyn DomainProver>,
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

/// Resolve against the whole store (the delivery seam's entry point).
pub fn resolve_alias(data_aliases: &[Alias], data_domains: &[DomainRecord], address: &str) -> Resolution {
    resolve_in(data_aliases, data_domains, address)
}

/// The ONLY counter mutation. `kind` is "forward" | "reply" | "send".
/// Returns the updated alias, or None if (account, alias) is unknown
/// or the alias is deleted (a tombstone takes no traffic counts).
pub fn record_forward_in(
    data: &mut StoreData,
    account: &str,
    alias_id: &str,
    kind: &str,
) -> Option<Alias> {
    let alias = data
        .aliases
        .iter_mut()
        .find(|a| a.id == alias_id && a.account_id == account)?;
    if alias.state == AliasState::Deleted {
        return None;
    }
    match kind {
        "reply" => alias.reply_count += 1,
        "send" => alias.send_count += 1,
        _ => alias.forward_count += 1,
    }
    alias.updated_at = now_unix();
    Some(alias.clone())
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

/// Minimal email shape: one `@`, non-empty local/domain, a dot in
/// the domain, no whitespace. Shape only — deliverability is the
/// mail layer's business, not this service's.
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

fn valid_local_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        && !s.starts_with('.')
        && !s.ends_with('.')
}

fn valid_domain(s: &str) -> bool {
    let s = s.trim().to_ascii_lowercase();
    s.contains('.')
        && s.len() <= 253
        && s.split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
}

/// The account's own addresses: its identity when email-shaped, plus
/// registered addresses.
fn own_addresses_of(data: &StoreData, account: &str) -> Vec<String> {
    let mut out = Vec::new();
    if valid_email_shape(account) {
        out.push(account.to_ascii_lowercase());
    }
    if let Some(extra) = data.own_addresses.get(account) {
        for a in extra {
            if !out.contains(a) {
                out.push(a.clone());
            }
        }
    }
    out
}

/// Generated hide-my-email local part with collision retry against
/// every existing alias address on the service domain.
fn generate_address(data: &StoreData, alias_domain: &str) -> String {
    for _ in 0..16 {
        let local = uuid::Uuid::new_v4().simple().to_string();
        let local = &local[..12];
        let candidate = format!("{local}@{alias_domain}");
        if !data.aliases.iter().any(|a| a.address == candidate) {
            return candidate;
        }
    }
    // Astronomically unlikely fallback: full uuid local part.
    format!("{}@{alias_domain}", uuid::Uuid::new_v4().simple())
}

fn query_param(request: &Request, key: &str) -> Option<String> {
    request
        .query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn auth(config: &AliasConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

fn alias_json(alias: &Alias) -> Value {
    serde_json::to_value(alias).unwrap()
}

fn find_alias<'a>(data: &'a StoreData, account: &str, id: &str) -> Option<&'a Alias> {
    data.aliases
        .iter()
        .find(|a| a.id == id && a.account_id == account)
}

// ---------------------------------------------------------------------------
// Handlers: own addresses
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RegisterAddressRequest {
    address: String,
}

fn register_address(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: RegisterAddressRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let address = req.address.trim().to_ascii_lowercase();
    if !valid_email_shape(&address) {
        return typed(400, "invalid_address", "address is not a valid email shape");
    }
    let mut data = shared.data.lock().unwrap();
    // An address already owned by another account cannot be claimed.
    let others: Vec<String> = data
        .own_addresses
        .iter()
        .filter(|(acct, _)| *acct != &caller)
        .flat_map(|(_, v)| v.clone())
        .collect();
    if others.contains(&address)
        || (valid_email_shape(&address)
            && data
                .own_addresses
                .keys()
                .any(|k| k != &caller && k.to_ascii_lowercase() == address))
    {
        return typed(
            403,
            "cross_account_target",
            "that address belongs to another account",
        );
    }
    let entry = data.own_addresses.entry(caller.clone()).or_default();
    if !entry.contains(&address) {
        entry.push(address.clone());
    }
    let all = own_addresses_of(&data, &caller);
    shared.persist(&data);
    Response::json(201, json!({ "address": address, "own_addresses": all }))
}

fn list_addresses(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    Response::json(
        200,
        json!({ "own_addresses": own_addresses_of(&data, &caller) }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: domains
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AddDomainRequest {
    domain: String,
}

fn add_domain(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AddDomainRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let domain = req.domain.trim().to_ascii_lowercase();
    if !valid_domain(&domain) {
        return typed(400, "invalid_domain", "domain is not a valid domain name");
    }
    let mut data = shared.data.lock().unwrap();
    if data
        .domains
        .iter()
        .any(|d| d.account_id == caller && d.domain == domain)
    {
        return typed(409, "domain_exists", "domain already registered for this account");
    }
    let raw_token = new_session_token();
    let record = DomainRecord {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: caller.clone(),
        domain,
        state: DomainState::Unverified,
        verification_token_hash: session_hash(&raw_token),
        created_at: now_unix(),
        verified_at: None,
    };
    let mut view = record.public_json();
    // The raw token is returned exactly once, here.
    view["verification_token"] = json!(raw_token);
    data.domains.push(record);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_domains(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let domains: Vec<Value> = data
        .domains
        .iter()
        .filter(|d| d.account_id == caller)
        .map(|d| d.public_json())
        .collect();
    Response::json(200, json!({ "domains": domains }))
}

#[derive(Deserialize)]
struct VerifyDomainRequest {
    token: String,
}

fn verify_domain(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: VerifyDomainRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data
        .domains
        .iter()
        .position(|d| d.id == id && d.account_id == caller)
    else {
        return not_found("domain");
    };
    let outcome = attempt_domain_verification(
        &mut data.domains[idx],
        &req.token,
        shared.prover.as_ref(),
    );
    match outcome {
        Err(DomainVerifyFault::TokenMismatch) => typed(
            400,
            "domain_token_mismatch",
            "the supplied token does not match this domain's verification token",
        ),
        Ok(ProofResult::NotWired) => typed(
            409,
            "domain_proof_not_wired",
            "token matched, but the DNS proof channel is not wired in this service (DomainProver seam); the domain remains unverified",
        ),
        Ok(ProofResult::Proved) => {
            let view = data.domains[idx].public_json();
            shared.persist(&data);
            Response::json(200, view)
        }
    }
}

fn rotate_domain_token(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(record) = data
        .domains
        .iter_mut()
        .find(|d| d.id == id && d.account_id == caller)
    else {
        return not_found("domain");
    };
    let raw_token = new_session_token();
    record.verification_token_hash = session_hash(&raw_token);
    record.state = DomainState::Unverified;
    record.verified_at = None;
    let mut view = record.public_json();
    view["verification_token"] = json!(raw_token);
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: aliases
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateAliasRequest {
    kind: String,
    #[serde(default)]
    local_part: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    target: String,
    #[serde(default)]
    label: Option<String>,
    /// `note` is accepted as an alias for `label`.
    #[serde(default)]
    note: Option<String>,
}

fn create_alias(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateAliasRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let kind = match req.kind.as_str() {
        "hide_my_email" => AliasKind::HideMyEmail,
        "custom_domain" => AliasKind::CustomDomain,
        "plus_address" => AliasKind::PlusAddress,
        _ => {
            return typed(
                400,
                "invalid_kind",
                "kind must be hide_my_email, custom_domain or plus_address",
            )
        }
    };
    let target = req.target.trim().to_ascii_lowercase();
    if !valid_email_shape(&target) {
        return typed(400, "invalid_target", "target is not a valid email shape");
    }
    let mut data = shared.data.lock().unwrap();
    // Target ownership: own -> ok; another account's -> 403; nobody's -> 400.
    let own = own_addresses_of(&data, &caller);
    if !own.contains(&target) {
        let owned_by_other = config
            .auth
            .known_identities()
            .iter()
            .any(|id| id != &caller.to_ascii_lowercase() && id == &target)
            || data
            .own_addresses
            .iter()
            .any(|(acct, addrs)| {
                acct != &caller && addrs.iter().any(|a| a == &target)
            })
            || data
                .own_addresses
                .keys()
                .any(|k| k != &caller && k.to_ascii_lowercase() == target)
            || (valid_email_shape(&target)
                && data.aliases.iter().any(|a| {
                    a.account_id != caller && a.address == target
                }));
        if owned_by_other {
            return typed(
                403,
                "cross_account_target",
                "target belongs to another account; an alias may only forward to one of the account's own addresses",
            );
        }
        return typed(
            400,
            "target_not_owned",
            "target is not one of the account's own addresses; register it via POST /api/v1/addresses first",
        );
    }

    let now = now_unix();
    let (address, initial_state) = match kind {
        AliasKind::HideMyEmail => {
            let address = match req
                .local_part
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(local) => {
                    if !valid_local_part(local) {
                        return typed(400, "invalid_local_part", "local part is not valid");
                    }
                    format!("{}@{}", local.to_ascii_lowercase(), config.alias_domain)
                }
                None => generate_address(&data, &config.alias_domain),
            };
            (address, AliasState::Active)
        }
        AliasKind::CustomDomain => {
            let Some(local) = req
                .local_part
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return typed(
                    400,
                    "local_part_required",
                    "custom-domain aliases require an explicit local_part",
                );
            };
            if !valid_local_part(local) {
                return typed(400, "invalid_local_part", "local part is not valid");
            }
            let Some(domain) = req
                .domain
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            else {
                return typed(
                    400,
                    "domain_required",
                    "custom-domain aliases require a domain",
                );
            };
            let Some(record) = data
                .domains
                .iter()
                .find(|d| d.account_id == caller && d.domain == domain)
            else {
                return typed(
                    400,
                    "domain_not_registered",
                    "register the custom domain via POST /api/v1/domains first",
                );
            };
            // Created as a record either way; activation is gated on
            // verification (see module docs).
            let state = if record.state == DomainState::Verified {
                AliasState::Active
            } else {
                AliasState::Disabled
            };
            (format!("{}@{domain}", local.to_ascii_lowercase()), state)
        }
        AliasKind::PlusAddress => {
            let tag = req
                .tag
                .as_deref()
                .or(req.local_part.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(tag) = tag else {
                return typed(
                    400,
                    "tag_required",
                    "plus-address aliases require a tag (or local_part carrying the tag)",
                );
            };
            if !valid_local_part(tag) {
                return typed(400, "invalid_local_part", "tag is not a valid local-part suffix");
            }
            let (base_local, base_domain) = target.split_once('@').unwrap();
            let base_local = base_local.split('+').next().unwrap_or(base_local);
            (
                format!("{base_local}+{}@{base_domain}", tag.to_ascii_lowercase()),
                AliasState::Active,
            )
        }
    };

    if data
        .aliases
        .iter()
        .any(|a| a.address == address && a.state != AliasState::Deleted)
    {
        return typed(409, "address_in_use", "alias address already exists");
    }
    let alias = Alias {
        id: uuid::Uuid::new_v4().to_string(),
        account_id: caller.clone(),
        address,
        kind,
        target,
        state: initial_state,
        label: req.label.or(req.note),
        forward_count: 0,
        reply_count: 0,
        send_count: 0,
        created_at: now,
        updated_at: now,
    };
    let view = alias_json(&alias);
    data.aliases.push(alias);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_aliases(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let state_filter = query_param(request, "state");
    let data = shared.data.lock().unwrap();
    let aliases: Vec<Value> = data
        .aliases
        .iter()
        .filter(|a| a.account_id == caller)
        .filter(|a| match state_filter.as_deref() {
            None | Some("all") => true,
            Some("active") => a.state == AliasState::Active,
            Some("disabled") => a.state == AliasState::Disabled,
            Some("deleted") => a.state == AliasState::Deleted,
            Some(_) => false,
        })
        .map(alias_json)
        .collect();
    Response::json(200, json!({ "aliases": aliases }))
}

fn get_alias(shared: &Shared, config: &AliasConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match find_alias(&data, &caller, id) {
        Some(a) => Response::json(200, alias_json(a)),
        None => not_found("alias"),
    }
}

#[derive(Deserialize, Default)]
struct UpdateAliasRequest {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

fn update_alias(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateAliasRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(alias) = data
        .aliases
        .iter_mut()
        .find(|a| a.id == id && a.account_id == caller)
    else {
        return not_found("alias");
    };
    if let Some(label) = req.label.or(req.note) {
        alias.label = Some(label);
    }
    alias.updated_at = now_unix();
    let view = alias_json(alias);
    shared.persist(&data);
    Response::json(200, view)
}

fn set_alias_state(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
    enable: bool,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(idx) = data
        .aliases
        .iter()
        .position(|a| a.id == id && a.account_id == caller)
    else {
        return not_found("alias");
    };
    if data.aliases[idx].state == AliasState::Deleted {
        return typed(409, "alias_deleted", "a deleted alias cannot change state");
    }
    if enable && data.aliases[idx].kind == AliasKind::CustomDomain {
        let domain_part = data.aliases[idx]
            .address
            .rsplit('@')
            .next()
            .unwrap_or("")
            .to_string();
        let verified = data.domains.iter().any(|d| {
            d.account_id == caller
                && d.domain == domain_part
                && d.state == DomainState::Verified
        });
        if !verified {
            return typed(
                409,
                "domain_unverified",
                "aliases on an unverified custom domain cannot be activated",
            );
        }
    }
    let alias = &mut data.aliases[idx];
    alias.state = if enable {
        AliasState::Active
    } else {
        AliasState::Disabled
    };
    alias.updated_at = now_unix();
    let view = alias_json(alias);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_alias(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(alias) = data
        .aliases
        .iter_mut()
        .find(|a| a.id == id && a.account_id == caller)
    else {
        return not_found("alias");
    };
    // Tombstone: the record stays so resolve() can answer
    // alias_deleted, distinct from unknown_alias.
    alias.state = AliasState::Deleted;
    alias.updated_at = now_unix();
    let view = alias_json(alias);
    shared.persist(&data);
    Response::json(200, view)
}

#[derive(Deserialize, Default)]
struct RecordForwardRequest {
    #[serde(default)]
    kind: Option<String>,
}

fn record_forward_handler(
    shared: &Shared,
    config: &AliasConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: RecordForwardRequest = if request.body.is_empty() {
        RecordForwardRequest::default()
    } else {
        match json_body(request) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    let kind = req.kind.as_deref().unwrap_or("forward");
    if !matches!(kind, "forward" | "reply" | "send") {
        return typed(400, "invalid_kind", "kind must be forward, reply or send");
    }
    let mut data = shared.data.lock().unwrap();
    match record_forward_in(&mut data, &caller, id, kind) {
        Some(alias) => {
            let view = alias_json(&alias);
            shared.persist(&data);
            Response::json(200, view)
        }
        None => not_found("alias"),
    }
}

fn resolve_handler(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let _ = caller;
    let Some(address) = query_param(request, "address") else {
        return typed(400, "address_required", "query parameter address is required");
    };
    let data = shared.data.lock().unwrap();
    let resolution = resolve_alias(&data.aliases, &data.domains, &address);
    Response::json(200, serde_json::to_value(resolution).unwrap())
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Aliases</title></head>
<body>
<h1>Interstitium Aliases</h1>
<p>Hide-my-email and custom-domain alias service: generation,
lifecycle, and the routing decision core a mail-delivery layer
calls. An Interstitium Labs product.</p>
<p>This service performs no mail delivery itself: no SMTP, no MTA
hookup. Its resolver is the seam the delivery layer consumes.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &AliasConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-alias-service",
                "Interstitium Aliases",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("GET", ["api", "v1", "addresses"]) => list_addresses(shared, config, request),
        ("POST", ["api", "v1", "addresses"]) => register_address(shared, config, request),
        ("GET", ["api", "v1", "domains"]) => list_domains(shared, config, request),
        ("POST", ["api", "v1", "domains"]) => add_domain(shared, config, request),
        ("POST", ["api", "v1", "domains", id, "verify"]) => {
            verify_domain(shared, config, request, id)
        }
        ("POST", ["api", "v1", "domains", id, "rotate-token"]) => {
            rotate_domain_token(shared, config, request, id)
        }
        ("GET", ["api", "v1", "aliases"]) => list_aliases(shared, config, request),
        ("POST", ["api", "v1", "aliases"]) => create_alias(shared, config, request),
        ("GET", ["api", "v1", "aliases", id]) => get_alias(shared, config, request, id),
        ("PATCH", ["api", "v1", "aliases", id]) => update_alias(shared, config, request, id),
        ("PUT", ["api", "v1", "aliases", id]) => update_alias(shared, config, request, id),
        ("DELETE", ["api", "v1", "aliases", id]) => delete_alias(shared, config, request, id),
        ("POST", ["api", "v1", "aliases", id, "enable"]) => {
            set_alias_state(shared, config, request, id, true)
        }
        ("POST", ["api", "v1", "aliases", id, "disable"]) => {
            set_alias_state(shared, config, request, id, false)
        }
        ("POST", ["api", "v1", "aliases", id, "record-forward"]) => {
            record_forward_handler(shared, config, request, id)
        }
        ("GET", ["api", "v1", "resolve"]) => resolve_handler(shared, config, request),
        _ => typed(404, "not_found", "not found"),
    }
}

pub fn serve(listener: TcpListener, store_path: &Path, config: AliasConfig) {
    serve_with_prover(
        listener,
        store_path,
        config,
        Arc::new(NotWiredDomainProver),
    );
}

/// Serve with an injected [`DomainProver`] — the seam tests drive
/// with a double, and a future DNS-TXT implementation plugs into.
pub fn serve_with_prover(
    listener: TcpListener,
    store_path: &Path,
    config: AliasConfig,
    prover: Arc<dyn DomainProver>,
) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared {
        data: Mutex::new(loaded),
        store,
        prover,
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Aliases", "il-alias-service", addr)
}

// ---------------------------------------------------------------------------
// Unit tests: the pure resolver + prover discipline
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn alias(address: &str, kind: AliasKind, state: AliasState) -> Alias {
        Alias {
            id: format!("id-{address}"),
            account_id: "alice@example.com".to_string(),
            address: address.to_string(),
            kind,
            target: "alice@example.com".to_string(),
            state,
            label: None,
            forward_count: 0,
            reply_count: 0,
            send_count: 0,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn domain(domain: &str, state: DomainState) -> DomainRecord {
        DomainRecord {
            id: format!("dom-{domain}"),
            account_id: "alice@example.com".to_string(),
            domain: domain.to_string(),
            state,
            verification_token_hash: session_hash("tok"),
            created_at: 1,
            verified_at: None,
        }
    }

    #[test]
    fn resolver_unit_distinct_reasons() {
        let aliases = vec![
            alias("a@alias.interstitiumlabs.dev", AliasKind::HideMyEmail, AliasState::Active),
            alias("b@alias.interstitiumlabs.dev", AliasKind::HideMyEmail, AliasState::Disabled),
            alias("c@alias.interstitiumlabs.dev", AliasKind::HideMyEmail, AliasState::Deleted),
            alias("d@shop.example.com", AliasKind::CustomDomain, AliasState::Active),
        ];
        let domains = vec![domain("shop.example.com", DomainState::Unverified)];
        assert!(matches!(
            resolve_in(&aliases, &domains, "a@alias.interstitiumlabs.dev"),
            Resolution::Forward { .. }
        ));
        assert_eq!(
            resolve_in(&aliases, &domains, "b@alias.interstitiumlabs.dev"),
            Resolution::Reject { reason: RejectReason::AliasDisabled }
        );
        assert_eq!(
            resolve_in(&aliases, &domains, "c@alias.interstitiumlabs.dev"),
            Resolution::Reject { reason: RejectReason::AliasDeleted }
        );
        assert_eq!(
            resolve_in(&aliases, &domains, "nope@alias.interstitiumlabs.dev"),
            Resolution::Reject { reason: RejectReason::UnknownAlias }
        );
        assert_eq!(
            resolve_in(&aliases, &domains, "d@shop.example.com"),
            Resolution::Reject { reason: RejectReason::DomainUnverified }
        );
    }

    #[test]
    fn prover_token_mismatch_never_consults_prover() {
        struct PanicProver;
        impl DomainProver for PanicProver {
            fn prove(&self, _d: &str, _t: &str) -> ProofResult {
                panic!("prover must not be consulted on token mismatch");
            }
        }
        let mut d = domain("shop.example.com", DomainState::Unverified);
        let out = attempt_domain_verification(&mut d, "wrong", &PanicProver);
        assert_eq!(out, Err(DomainVerifyFault::TokenMismatch));
        assert_eq!(d.state, DomainState::Unverified);
    }

    fn dns_cfg() -> DomainDnsConfig {
        DomainDnsConfig {
            mail_host: "mail.interstitiumlabs.dev".to_string(),
            dkim_selector: "prism1".to_string(),
            dkim_target: "prism1.dkim.interstitiumlabs.dev".to_string(),
            dmarc_policy: "reject".to_string(),
            ownership_token: Some("tok123".to_string()),
        }
    }

    #[test]
    fn row4_dns_plan_emits_full_record_set() {
        let plan = domain_dns_plan("Shop.Example.com.", &dns_cfg()).unwrap();
        assert_eq!(plan.len(), 5);
        assert!(plan.iter().any(|r| r.kind == DnsRecordKind::Mx
            && r.host == "shop.example.com"
            && r.value == "mail.interstitiumlabs.dev"
            && r.priority == Some(10)));
        assert!(plan
            .iter()
            .any(|r| r.kind == DnsRecordKind::Txt && r.value == "v=spf1 mx -all"));
        assert!(plan.iter().any(|r| r.kind == DnsRecordKind::Cname
            && r.host == "prism1._domainkey.shop.example.com"));
        assert!(plan.iter().any(|r| r.host == "_dmarc.shop.example.com"
            && r.value.contains("p=reject")));
        assert!(plan.iter().any(|r| r.host == "_prism-verify.shop.example.com"
            && r.value == "prism-verify=tok123"));
        // No token in hand -> no ownership record is planned.
        let mut bare = dns_cfg();
        bare.ownership_token = None;
        assert_eq!(domain_dns_plan("shop.example.com", &bare).unwrap().len(), 4);
    }

    #[test]
    fn row4_dns_plan_refuses_bad_inputs() {
        assert_eq!(
            domain_dns_plan("nodot", &dns_cfg()),
            Err(DomainDnsError::InvalidDomain("nodot".to_string()))
        );
        let mut c = dns_cfg();
        c.mail_host = "bad host".to_string();
        assert!(matches!(
            domain_dns_plan("shop.example.com", &c),
            Err(DomainDnsError::InvalidMailHost(_))
        ));
        let mut c = dns_cfg();
        c.dkim_selector = "bad selector!".to_string();
        assert!(matches!(
            domain_dns_plan("shop.example.com", &c),
            Err(DomainDnsError::InvalidDkimSelector(_))
        ));
        let mut c = dns_cfg();
        c.dkim_target = "nodot".to_string();
        assert!(matches!(
            domain_dns_plan("shop.example.com", &c),
            Err(DomainDnsError::InvalidDkimTarget(_))
        ));
        let mut c = dns_cfg();
        c.dmarc_policy = "destroy".to_string();
        assert!(matches!(
            domain_dns_plan("shop.example.com", &c),
            Err(DomainDnsError::InvalidDmarcPolicy(_))
        ));
        let mut c = dns_cfg();
        c.ownership_token = Some("  ".to_string());
        assert_eq!(
            domain_dns_plan("shop.example.com", &c),
            Err(DomainDnsError::EmptyOwnershipToken)
        );
    }

    #[test]
    fn row4_dns_evaluation_complete_despite_formatting() {
        let plan = domain_dns_plan("shop.example.com", &dns_cfg()).unwrap();
        // Same records, resolver-style formatting: trailing dots,
        // upper-case hosts, quoted TXT.
        let observed: Vec<DnsRecord> = plan
            .iter()
            .map(|r| DnsRecord {
                host: format!("{}.", r.host.to_ascii_uppercase()),
                kind: r.kind,
                value: if r.kind == DnsRecordKind::Txt {
                    format!("\"{}\"", r.value)
                } else {
                    format!("{}.", r.value)
                },
                priority: r.priority,
            })
            .collect();
        let ev = evaluate_domain_dns(&plan, &observed);
        assert!(ev.is_complete(), "{ev:?}");
        assert_eq!(ev.present.len(), 5);
    }

    #[test]
    fn row4_dns_evaluation_missing_and_mismatched_are_distinct() {
        let plan = domain_dns_plan("shop.example.com", &dns_cfg()).unwrap();
        // SPF present but wrong -> mismatched; everything else absent -> missing.
        let observed = vec![DnsRecord {
            host: "shop.example.com".to_string(),
            kind: DnsRecordKind::Txt,
            value: "v=spf1 +all".to_string(),
            priority: None,
        }];
        let ev = evaluate_domain_dns(&plan, &observed);
        assert!(!ev.is_complete());
        assert_eq!(ev.mismatched.len(), 1);
        assert_eq!(ev.mismatched[0].value, "v=spf1 mx -all");
        assert_eq!(ev.missing.len(), 4);
        assert!(ev.present.is_empty());
    }

    #[test]
    fn row4_dns_evaluation_mx_priority_mismatch_counts() {
        let plan = domain_dns_plan("shop.example.com", &dns_cfg()).unwrap();
        let mut observed = plan.clone();
        observed[0].priority = Some(20);
        let ev = evaluate_domain_dns(&plan, &observed);
        assert_eq!(ev.mismatched.len(), 1);
        assert_eq!(ev.mismatched[0].kind, DnsRecordKind::Mx);
    }

    #[test]
    fn row4_dns_evaluation_ignores_extra_records() {
        let plan = domain_dns_plan("shop.example.com", &dns_cfg()).unwrap();
        let mut observed = plan.clone();
        observed.push(DnsRecord {
            host: "shop.example.com".to_string(),
            kind: DnsRecordKind::Txt,
            value: "google-site-verification=xyz".to_string(),
            priority: None,
        });
        assert!(evaluate_domain_dns(&plan, &observed).is_complete());
        assert!(!evaluate_domain_dns(&plan, &[]).is_complete());
    }

    #[test]
    fn email_shape_validation() {
        assert!(valid_email_shape("alice@example.com"));
        assert!(!valid_email_shape("alice"));
        assert!(!valid_email_shape("alice@example"));
        assert!(!valid_email_shape("@example.com"));
        assert!(!valid_email_shape("a b@example.com"));
    }
}
