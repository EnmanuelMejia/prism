//! `il-org-service` — Interstitium Org: the organization / enterprise
//! plane service (spec §2.9, rows E-1..E-17; gap G-O1). Prism
//! acceleration lane L-25, 2026-11-17.
//!
//! What this service IS: the org model and its records — organizations
//! with verified-domain records, members (invite → pending → accept →
//! active, suspend, remove), builtin roles (Owner / Admin / Member)
//! plus custom role records, flat groups with effective-membership
//! resolution, org policy records with a pure evaluation function,
//! SSO configuration records, SCIM-style provisioning configuration
//! records with a group→access mapping resolver, per-member storage
//! quota / privacy-mode / feature-toggle records, admin-action
//! records (password-reset and impersonation *requests*), and an
//! append-only audit log with a CEF/JSON SIEM export shape.
//!
//! What this service is NOT (named remainders, never faked here):
//! - It owns NO credentials. Accounts live in `il-auth-service` /
//!   `il-identity` (an identity has an `id` and a `primary_email`);
//!   members reference accounts by that identity id (`account_id`)
//!   and by invite email. Password resets and impersonation sessions,
//!   if ever executed, are executed by the auth service — this
//!   service records the admin request and the audit entry only, and
//!   says so in the record (`executed: false`).
//! - SSO configs are RECORDS validated for shape. No live IdP
//!   handshake (SAML/OIDC) happens here; a config record is not an
//!   SSO integration.
//! - Provisioning configs are RECORDS plus a pure mapping resolver.
//!   No SCIM 2.0 wire protocol and no live Okta/Entra/Google sync.
//! - Domain verification: the service issues a token and stores only
//!   its hash. Proving the token via DNS TXT is a named seam — the
//!   [`DomainProver`] trait. The production implementation
//!   ([`NotWiredDomainProver`]) returns `NotWired`, so through the
//!   production API a token-correct verify call leaves the domain
//!   UNVERIFIED (409 `domain_proof_not_wired`); tests drive a double
//!   through [`serve_with_prover`] / [`attempt_domain_verification`].
//! - Policies are DATA plus [`evaluate_policy`]. Enforcement inside
//!   other services (auth, VPN, Pass) is those services' remainder;
//!   this service evaluates and its own invite path consumes the
//!   evaluation.
//!
//! Rules implemented and stated here:
//! - Exactly one Owner per org. Ownership transfers only to an
//!   ACTIVE member; the old owner becomes Admin. The Owner member
//!   cannot be removed, suspended, or re-roled (`last_owner_protected`
//!   / `owner_immutable` typed errors) — transfer first.
//! - Unverified domains cannot be used for member auto-join:
//!   `evaluate_policy` denies `auto_join` for an unverified domain
//!   with rule `domain_not_verified`, and denies invites under
//!   `restrict_invites_to_verified_domains` for unverified domains.
//! - Tenant isolation by 404: a caller who is not an ACTIVE member
//!   of an org cannot distinguish it from a nonexistent org (404).
//!   An active member who is not an admin gets 403 on admin ops.
//! - The audit log is append-only in the API: there is no delete or
//!   update endpoint for it, and every mutation appends
//!   `{seq, at, actor, action, target, details}` in order.
//!
//! Auth: Bearer tokens, the suite pattern (as `il-mail-portal` /
//! `il-drive-service`) — validated against the auth service's
//! introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured, and/or against configured token→identity pairs
//! (`IL_ORG_SERVICE_TOKENS`, comma-separated `token=identity`;
//! a bare token maps to `service-token`). The Bearer identity IS the
//! auth-service account (identity) id it acts as.
//!
//! Errors: typed JSON `{error, code}` everywhere, auth included
//! (401 `unauthorized`). Persistence: `il-platform` JsonStore — one
//! snapshot of every org, atomically rewritten per mutation.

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

/// Bearer-token validation mapping each accepted token to the
/// auth-service identity (account) id it acts as. Only SHA-256 hashes
/// of tokens are held.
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
        for entry in std::env::var("IL_ORG_SERVICE_TOKENS")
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
/// (same mechanism as `il-mail-portal` / `il-pass-service`).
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

pub struct OrgConfig {
    pub auth: ServiceAuth,
}

impl OrgConfig {
    pub fn from_env() -> OrgConfig {
        OrgConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Domain model
// ---------------------------------------------------------------------------

/// A domain claimed by an org. Only the hash of the verification
/// token is stored; the raw token is returned exactly once, when the
/// domain is added or its token is rotated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Domain {
    pub name: String,
    pub verified: bool,
    pub verification_token_hash: String,
    pub added_at: i64,
    pub verified_at: Option<i64>,
}

/// Outcome of asking a [`DomainProver`] to prove a domain token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofResult {
    /// The prover found the token where DNS TXT would carry it.
    Proved,
    /// The prover is not wired to a real proof channel.
    NotWired,
}

/// The DNS-TXT proof seam. Production DNS checking is NOT wired in
/// this service; implementations prove (or refuse to prove) that the
/// raw token is published for the domain.
pub trait DomainProver: Send + Sync {
    fn prove(&self, domain: &str, raw_token: &str) -> ProofResult;
}

/// Production prover: the DNS TXT lookup is a named seam and is not
/// wired, so it never proves. A token-correct verify call through the
/// production API therefore leaves the domain unverified.
pub struct NotWiredDomainProver;

impl DomainProver for NotWiredDomainProver {
    fn prove(&self, _domain: &str, _raw_token: &str) -> ProofResult {
        ProofResult::NotWired
    }
}

/// Why a domain verification attempt failed before the prover ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainVerifyFault {
    TokenMismatch,
}

/// Attempt to verify `domain` with `raw_token` under `prover`:
/// the token must hash-match the stored hash first (mismatch is a
/// typed fault and the prover is never consulted); then the prover
/// decides. `Proved` marks the domain verified; `NotWired` leaves it
/// exactly as it was.
pub fn attempt_domain_verification(
    domain: &mut Domain,
    raw_token: &str,
    prover: &dyn DomainProver,
) -> Result<ProofResult, DomainVerifyFault> {
    if session_hash(raw_token) != domain.verification_token_hash {
        return Err(DomainVerifyFault::TokenMismatch);
    }
    match prover.prove(&domain.name, raw_token) {
        ProofResult::Proved => {
            domain.verified = true;
            domain.verified_at = Some(now_unix());
            Ok(ProofResult::Proved)
        }
        ProofResult::NotWired => Ok(ProofResult::NotWired),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    /// Auth-service identity id, set on accept (or at invite time
    /// when the admin names the account directly). Never a credential.
    pub account_id: Option<String>,
    pub email: String,
    /// Builtin role name ("Owner" / "Admin" / "Member"); a custom
    /// role assignment is carried by `custom_role_id` with role
    /// "Member" as the builtin floor.
    pub role: String,
    pub custom_role_id: Option<String>,
    /// "pending" (invited) | "active" | "suspended".
    pub status: String,
    /// E-3 record: "private" | "non_private". This is the labeled
    /// key-escrow MODE record only — the escrow cryptography itself
    /// is G-O1 remainder in the crypto/auth crates, not this service.
    pub privacy_mode: String,
    /// E-5 record: this member's allocation from the org pool.
    pub storage_quota_bytes: Option<u64>,
    /// E-15/E-16 record class: per-user feature toggles by key
    /// (e.g. "scribe", "lumo") — records the admin console sets;
    /// the feature services consume them (their remainder).
    pub feature_toggles: BTreeMap<String, bool>,
    pub invited_by: Option<String>,
    pub created_at: i64,
    pub joined_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub member_ids: Vec<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRole {
    pub id: String,
    pub name: String,
    pub permissions: Vec<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub id: String,
    pub name: String,
    /// "oidc" | "saml".
    pub provider_kind: String,
    pub issuer: String,
    pub client_id: Option<String>,
    pub metadata_url: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMapping {
    pub external_group: String,
    pub grants: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisioningConfig {
    pub id: String,
    /// "okta" | "entra_id" | "google_workspace".
    pub source_kind: String,
    pub enabled: bool,
    pub group_mappings: Vec<GroupMapping>,
    pub created_at: i64,
}

/// Pure group→access mapping resolution (E-7 record level): the
/// union of grants of every mapping whose external group is in
/// `external_groups`, sorted and deduplicated. A disabled config
/// grants nothing.
pub fn resolve_group_access(config: &ProvisioningConfig, external_groups: &[String]) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let mut grants: Vec<String> = config
        .group_mappings
        .iter()
        .filter(|m| external_groups.iter().any(|g| g == &m.external_group))
        .flat_map(|m| m.grants.iter().cloned())
        .collect();
    grants.sort();
    grants.dedup();
    grants
}

/// An admin action that this service RECORDS but does not execute:
/// credential work belongs to the auth service. `executed` is always
/// false in this service's records, by construction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAction {
    pub id: String,
    /// "password_reset_request" | "impersonation_request".
    pub kind: String,
    pub target_member_id: String,
    pub requested_by: String,
    /// "recorded_not_executed" (reset) | "recorded_not_active"
    /// (impersonation: no session is issued here).
    pub status: String,
    pub executed: bool,
    pub note: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub at: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: Value,
}

/// One CEF line for an audit entry (E-9 SIEM export shape).
pub fn cef_line(entry: &AuditEntry) -> String {
    format!(
        "CEF:0|Interstitium Labs|il-org-service|{}|{}|{}|5|actor={} target={}",
        env!("CARGO_PKG_VERSION"),
        entry.seq,
        entry.action,
        entry.actor.replace(' ', "_"),
        entry.target.replace(' ', "_")
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Org {
    pub id: String,
    pub name: String,
    /// Auth-service identity id of the current Owner member.
    pub owner_account: String,
    pub domains: Vec<Domain>,
    /// E-5 record: total org storage pool member quotas draw from.
    pub storage_pool_bytes: Option<u64>,
    pub members: Vec<Member>,
    pub groups: Vec<Group>,
    pub roles: Vec<CustomRole>,
    /// Policy records as data: key -> JSON value (E-8/E-14 class).
    pub policies: BTreeMap<String, Value>,
    pub sso_configs: Vec<SsoConfig>,
    pub provisioning_configs: Vec<ProvisioningConfig>,
    pub admin_actions: Vec<AdminAction>,
    pub audit: Vec<AuditEntry>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Org {
    fn member_by_account(&self, account: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.account_id.as_deref() == Some(account))
    }

    fn active_member(&self, account: &str) -> Option<&Member> {
        self.member_by_account(account)
            .filter(|m| m.status == "active")
    }

    fn member(&self, member_id: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.id == member_id)
    }

    fn verified_domain_names(&self) -> Vec<String> {
        self.domains
            .iter()
            .filter(|d| d.verified)
            .map(|d| d.name.clone())
            .collect()
    }

    fn audit(&mut self, actor: &str, action: &str, target: &str, details: Value) {
        let seq = self.audit.len() as u64 + 1;
        self.audit.push(AuditEntry {
            seq,
            at: now_unix(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            details,
        });
        self.updated_at = now_unix();
    }
}

/// Admin = Owner or Admin builtin role, or a custom role carrying
/// the `org:admin` (or `*`) permission.
fn is_admin(org: &Org, member: &Member) -> bool {
    if member.role == "Owner" || member.role == "Admin" {
        return true;
    }
    match &member.custom_role_id {
        Some(role_id) => org
            .roles
            .iter()
            .find(|r| &r.id == role_id)
            .map(|r| {
                r.permissions
                    .iter()
                    .any(|p| p == "org:admin" || p == "*")
            })
            .unwrap_or(false),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Policy evaluation (pure)
// ---------------------------------------------------------------------------

/// The action contexts this service can evaluate honestly. Other
/// services' enforcement points are not invented here — they would
/// consume this evaluation (named remainder).
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyContext {
    /// Sharing content outside the org.
    ExternalSharing { external: bool },
    /// Inviting a member with this email domain.
    Invite { email_domain: String },
    /// A member auto-joining via a claimed domain.
    AutoJoin { domain: String, domain_verified: bool },
    /// An authentication attempt.
    Authenticate { has_2fa: bool },
    /// Setting a password of this length.
    PasswordSet { password_length: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny { rule: String },
}

impl PolicyDecision {
    pub fn to_json(&self) -> Value {
        match self {
            PolicyDecision::Allow => json!({ "decision": "allow" }),
            PolicyDecision::Deny { rule } => json!({ "decision": "deny", "rule": rule }),
        }
    }
}

/// Evaluate an org's policy set (key -> value records) against one
/// action context. Rules, in check order per context:
/// - `external_sharing_allowed` == false denies external sharing.
/// - `invite_allowed_domains` (array) denies invites outside it.
/// - `restrict_invites_to_verified_domains` == true denies invites
///   whose domain is not among the org's VERIFIED domains (the
///   caller supplies them via the org overload below).
/// - `auto_join_enabled` != true denies auto-join; an UNVERIFIED
///   domain always denies auto-join (`domain_not_verified`) — the
///   stated rule: unverified domains cannot be used for auto-join.
/// - `require_2fa` == true denies authentication without 2FA.
/// - `password_min_length` (number) denies shorter passwords.
/// Anything not governed by a present policy is allowed.
pub fn evaluate_policy(policies: &BTreeMap<String, Value>, ctx: &PolicyContext) -> PolicyDecision {
    evaluate_policy_with_verified(policies, ctx, &[])
}

/// As [`evaluate_policy`], with the org's verified domain names
/// available for the invite restriction rule.
pub fn evaluate_policy_with_verified(
    policies: &BTreeMap<String, Value>,
    ctx: &PolicyContext,
    verified_domains: &[String],
) -> PolicyDecision {
    let deny = |rule: &str| PolicyDecision::Deny { rule: rule.to_string() };
    match ctx {
        PolicyContext::ExternalSharing { external } => {
            if *external && policies.get("external_sharing_allowed") == Some(&json!(false)) {
                return deny("external_sharing_allowed");
            }
        }
        PolicyContext::Invite { email_domain } => {
            if let Some(Value::Array(allowed)) = policies.get("invite_allowed_domains") {
                let allowed: Vec<&str> = allowed.iter().filter_map(|v| v.as_str()).collect();
                if !allowed.iter().any(|d| d == email_domain) {
                    return deny("invite_allowed_domains");
                }
            }
            if policies.get("restrict_invites_to_verified_domains") == Some(&json!(true))
                && !verified_domains.iter().any(|d| d == email_domain)
            {
                return deny("restrict_invites_to_verified_domains");
            }
        }
        PolicyContext::AutoJoin { domain_verified, .. } => {
            if policies.get("auto_join_enabled") != Some(&json!(true)) {
                return deny("auto_join_enabled");
            }
            if !domain_verified {
                return deny("domain_not_verified");
            }
        }
        PolicyContext::Authenticate { has_2fa } => {
            if policies.get("require_2fa") == Some(&json!(true)) && !has_2fa {
                return deny("require_2fa");
            }
        }
        PolicyContext::PasswordSet { password_length } => {
            if let Some(min) = policies
                .get("password_min_length")
                .and_then(|v| v.as_u64())
            {
                if (*password_length as u64) < min {
                    return deny("password_min_length");
                }
            }
        }
    }
    let _ = ctx;
    PolicyDecision::Allow
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    orgs: BTreeMap<String, Org>,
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

// ---------------------------------------------------------------------------
// Typed errors + helpers
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn bad_request(code: &str, message: impl Into<String>) -> Response {
    typed(400, code, message)
}

fn auth(config: &OrgConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

/// Resolve the org for a caller: nonexistent org and non-member
/// caller are indistinguishable (404, tenant isolation). Returns the
/// org id key on success; the caller re-borrows the org from `data`.
fn require_active_member(org: &Org, caller: &str) -> Result<Member, Response> {
    org.active_member(caller)
        .cloned()
        .ok_or_else(|| not_found("org"))
}

fn require_admin(org: &Org, caller: &str) -> Result<Member, Response> {
    let member = require_active_member(org, caller)?;
    if is_admin(org, &member) {
        Ok(member)
    } else {
        Err(typed(
            403,
            "forbidden_not_admin",
            "this operation requires an org admin (Owner/Admin role)",
        ))
    }
}

fn get_org<'a>(data: &'a mut StoreData, org_id: &str) -> Result<&'a mut Org, Response> {
    data.orgs.get_mut(org_id).ok_or_else(|| not_found("org"))
}

fn valid_email(email: &str) -> bool {
    let email = email.trim();
    match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty() && domain.contains('.') && !domain.contains(' ')
        }
        None => false,
    }
}

fn email_domain(email: &str) -> String {
    email
        .rsplit_once('@')
        .map(|(_, d)| d.trim().to_lowercase())
        .unwrap_or_default()
}

fn valid_domain_name(name: &str) -> bool {
    let name = name.trim().to_lowercase();
    name.len() >= 3
        && name.contains('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !name.starts_with('.')
        && !name.ends_with('.')
}

fn is_https_url(url: &str) -> bool {
    match url.trim().strip_prefix("https://") {
        Some(rest) => {
            let host = rest.split('/').next().unwrap_or("");
            host.contains('.') && !host.contains(' ') && !host.is_empty()
        }
        None => false,
    }
}

fn fresh_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ---------------------------------------------------------------------------
// JSON views (domain token hashes never leave the service)
// ---------------------------------------------------------------------------

fn domain_json(domain: &Domain) -> Value {
    json!({
        "name": domain.name,
        "verified": domain.verified,
        "added_at": domain.added_at,
        "verified_at": domain.verified_at,
    })
}

fn org_json(org: &Org) -> Value {
    json!({
        "id": org.id,
        "name": org.name,
        "owner_account": org.owner_account,
        "domains": org.domains.iter().map(domain_json).collect::<Vec<_>>(),
        "storage_pool_bytes": org.storage_pool_bytes,
        "members": serde_json::to_value(&org.members).unwrap(),
        "groups": serde_json::to_value(&org.groups).unwrap(),
        "roles": serde_json::to_value(&org.roles).unwrap(),
        "policies": serde_json::to_value(&org.policies).unwrap(),
        "sso_configs": serde_json::to_value(&org.sso_configs).unwrap(),
        "provisioning_configs": serde_json::to_value(&org.provisioning_configs).unwrap(),
        "created_at": org.created_at,
        "updated_at": org.updated_at,
    })
}

fn org_summary_json(org: &Org) -> Value {
    json!({
        "id": org.id,
        "name": org.name,
        "owner_account": org.owner_account,
        "member_count": org.members.iter().filter(|m| m.status == "active").count(),
        "created_at": org.created_at,
    })
}

// ---------------------------------------------------------------------------
// Handlers: orgs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateOrgRequest {
    name: String,
    #[serde(default)]
    storage_pool_bytes: Option<u64>,
}

fn create_org(shared: &Shared, config: &OrgConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateOrgRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.name.trim().is_empty() {
        return bad_request("invalid_name", "org name must not be empty");
    }
    let now = now_unix();
    let org_id = fresh_id();
    let owner_member = Member {
        id: fresh_id(),
        account_id: Some(caller.clone()),
        email: caller.clone(),
        role: "Owner".to_string(),
        custom_role_id: None,
        status: "active".to_string(),
        privacy_mode: "private".to_string(),
        storage_quota_bytes: None,
        feature_toggles: BTreeMap::new(),
        invited_by: None,
        created_at: now,
        joined_at: Some(now),
    };
    let mut org = Org {
        id: org_id.clone(),
        name: req.name.trim().to_string(),
        owner_account: caller.clone(),
        domains: Vec::new(),
        storage_pool_bytes: req.storage_pool_bytes,
        members: vec![owner_member],
        groups: Vec::new(),
        roles: Vec::new(),
        policies: BTreeMap::new(),
        sso_configs: Vec::new(),
        provisioning_configs: Vec::new(),
        admin_actions: Vec::new(),
        audit: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    org.audit(&caller, "org_created", &org_id, json!({ "name": org.name }));
    let view = org_json(&org);
    let mut data = shared.data.lock().unwrap();
    data.orgs.insert(org_id, org);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_orgs(shared: &Shared, config: &OrgConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let orgs: Vec<Value> = data
        .orgs
        .values()
        .filter(|o| {
            o.members
                .iter()
                .any(|m| m.account_id.as_deref() == Some(caller.as_str()) && m.status != "suspended")
        })
        .map(org_summary_json)
        .collect();
    Response::json(200, json!({ "orgs": orgs }))
}

fn get_org_handler(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(200, org_json(org))
}

#[derive(Deserialize, Default)]
struct UpdateOrgRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    storage_pool_bytes: Option<Option<u64>>,
}

fn update_org(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateOrgRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if let Some(name) = &req.name {
        if name.trim().is_empty() {
            return bad_request("invalid_name", "org name must not be empty");
        }
        org.name = name.trim().to_string();
    }
    if let Some(pool) = req.storage_pool_bytes {
        org.storage_pool_bytes = pool;
    }
    org.audit(&caller, "org_updated", org_id, json!({ "name": org.name }));
    let view = org_json(org);
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: domains
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AddDomainRequest {
    name: String,
}

fn add_domain(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AddDomainRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let name = req.name.trim().to_lowercase();
    if !valid_domain_name(&name) {
        return bad_request("invalid_domain", "domain name is not a valid DNS name");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if org.domains.iter().any(|d| d.name == name) {
        return typed(409, "domain_conflict", "domain is already claimed by this org");
    }
    // The raw token leaves the service exactly once, in this response.
    let raw_token = new_session_token();
    let domain = Domain {
        name: name.clone(),
        verified: false,
        verification_token_hash: session_hash(&raw_token),
        added_at: now_unix(),
        verified_at: None,
    };
    org.domains.push(domain.clone());
    org.audit(&caller, "domain_added", &name, json!({}));
    shared.persist(&data);
    Response::json(
        201,
        json!({
            "domain": domain_json(&domain),
            "verification_token": raw_token,
            "proof": "publish the verification_token as a DNS TXT record, then call the verify endpoint; the production DNS prover is not wired (named seam), so a production verify leaves the domain unverified",
        }),
    )
}

#[derive(Deserialize)]
struct VerifyDomainRequest {
    token: String,
}

fn verify_domain(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    domain_name: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: VerifyDomainRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let name = domain_name.to_lowercase();
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.domains.iter().position(|d| d.name == name) else {
        return not_found("domain");
    };
    let prover = shared.prover.clone();
    let outcome = {
        let domain = &mut org.domains[idx];
        attempt_domain_verification(domain, &req.token, prover.as_ref())
    };
    match outcome {
        Err(DomainVerifyFault::TokenMismatch) => typed(
            400,
            "domain_token_mismatch",
            "the supplied token does not match the token issued for this domain",
        ),
        Ok(ProofResult::NotWired) => typed(
            409,
            "domain_proof_not_wired",
            "token matched, but the DNS proof channel is not wired in this service (DomainProver seam); the domain remains unverified",
        ),
        Ok(ProofResult::Proved) => {
            let view = domain_json(&org.domains[idx]);
            org.audit(&caller, "domain_verified", &name, json!({}));
            shared.persist(&data);
            Response::json(200, json!({ "domain": view }))
        }
    }
}

fn rotate_domain_token(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    domain_name: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let name = domain_name.to_lowercase();
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(domain) = org.domains.iter_mut().find(|d| d.name == name) else {
        return not_found("domain");
    };
    let raw_token = new_session_token();
    domain.verification_token_hash = session_hash(&raw_token);
    domain.verified = false;
    domain.verified_at = None;
    org.audit(&caller, "domain_token_rotated", &name, json!({}));
    shared.persist(&data);
    Response::json(
        200,
        json!({ "domain": name, "verification_token": raw_token }),
    )
}

fn delete_domain(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    domain_name: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let name = domain_name.to_lowercase();
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if !org.domains.iter().any(|d| d.name == name) {
        return not_found("domain");
    }
    org.domains.retain(|d| d.name != name);
    org.audit(&caller, "domain_removed", &name, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "domain": name, "removed": true }))
}

// ---------------------------------------------------------------------------
// Handlers: members + invites
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct InviteRequest {
    email: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    custom_role_id: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    privacy_mode: Option<String>,
}

fn invite_member(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: InviteRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if !valid_email(&req.email) {
        return bad_request("invalid_email", "invite email is not a valid email address");
    }
    let role = req.role.clone().unwrap_or_else(|| "Member".to_string());
    if role != "Admin" && role != "Member" {
        return bad_request(
            "invalid_role",
            "invites grant Admin or Member (ownership transfers separately; custom roles ride custom_role_id)",
        );
    }
    if let Some(mode) = &req.privacy_mode {
        if mode != "private" && mode != "non_private" {
            return bad_request("invalid_privacy_mode", "privacy_mode is private|non_private");
        }
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if let Some(role_id) = &req.custom_role_id {
        if !org.roles.iter().any(|r| &r.id == role_id) {
            return bad_request("unknown_custom_role", "custom_role_id is not a role of this org");
        }
    }
    let email_lc = req.email.trim().to_lowercase();
    if org
        .members
        .iter()
        .any(|m| m.email.to_lowercase() == email_lc && m.status != "suspended")
    {
        return typed(409, "duplicate_member", "this email is already a member or invitee of the org");
    }
    // The org's own invite policies are consumed here (evaluation is
    // this service's; enforcement in other services is theirs).
    let verified = org.verified_domain_names();
    let decision = evaluate_policy_with_verified(
        &org.policies,
        &PolicyContext::Invite { email_domain: email_domain(&req.email) },
        &verified,
    );
    if let PolicyDecision::Deny { rule } = decision {
        return typed(
            403,
            "policy_denied",
            format!("org policy denies this invite (rule: {rule})"),
        );
    }
    let now = now_unix();
    let member = Member {
        id: fresh_id(),
        account_id: req.account_id.clone(),
        email: req.email.trim().to_string(),
        role,
        custom_role_id: req.custom_role_id.clone(),
        status: "pending".to_string(),
        privacy_mode: req
            .privacy_mode
            .clone()
            .unwrap_or_else(|| "private".to_string()),
        storage_quota_bytes: None,
        feature_toggles: BTreeMap::new(),
        invited_by: Some(caller.clone()),
        created_at: now,
        joined_at: None,
    };
    let view = serde_json::to_value(&member).unwrap();
    let audit_target = member.id.clone();
    let audit_details = json!({ "email": member.email.clone(), "role": member.role.clone() });
    org.members.push(member);
    org.audit(&caller, "member_invited", &audit_target, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn accept_invite(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    let member = &org.members[idx];
    if member.status != "pending" {
        return typed(409, "invite_not_pending", "this invite is not pending");
    }
    // The accepting Bearer identity must be the invited account:
    // it matches the invite's named account_id, or the invite email
    // itself when the identity is the email (suite test harnesses).
    let matches = member.account_id.as_deref() == Some(caller.as_str())
        || member.email.eq_ignore_ascii_case(&caller);
    if !matches {
        return typed(
            403,
            "invite_mismatch",
            "the authenticated account is not the invited account for this invite",
        );
    }
    let member = &mut org.members[idx];
    member.account_id = Some(caller.clone());
    member.status = "active".to_string();
    member.joined_at = Some(now_unix());
    let view = serde_json::to_value(&*member).unwrap();
    org.audit(&caller, "member_joined", member_id, json!({}));
    shared.persist(&data);
    Response::json(200, view)
}

fn list_members(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "members": serde_json::to_value(&org.members).unwrap() }),
    )
}

#[derive(Deserialize)]
struct RoleRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    custom_role_id: Option<Option<String>>,
}

fn set_member_role(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: RoleRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    if org.members[idx].role == "Owner" {
        return typed(
            409,
            "owner_immutable",
            "the Owner's role cannot be changed; transfer ownership first",
        );
    }
    if org.members[idx].status != "active" {
        return typed(409, "member_not_active", "roles change only on active members");
    }
    if let Some(role) = &req.role {
        if role != "Admin" && role != "Member" {
            return bad_request(
                "invalid_role",
                "role is Admin|Member here; Owner changes only via transfer-owner",
            );
        }
        org.members[idx].role = role.clone();
    }
    if let Some(custom) = &req.custom_role_id {
        if let Some(role_id) = custom {
            if !org.roles.iter().any(|r| &r.id == role_id) {
                return bad_request("unknown_custom_role", "custom_role_id is not a role of this org");
            }
        }
        org.members[idx].custom_role_id = custom.clone();
    }
    let view = serde_json::to_value(&org.members[idx]).unwrap();
    let audit_details = json!({ "role": org.members[idx].role.clone(), "custom_role_id": org.members[idx].custom_role_id.clone() });
    org.audit(&caller, "member_role_changed", member_id, audit_details);
    shared.persist(&data);
    Response::json(200, view)
}

fn set_member_status(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
    new_status: &str,
    action: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    if org.members[idx].role == "Owner" {
        return typed(
            409,
            "last_owner_protected",
            "the Owner cannot be suspended; transfer ownership first",
        );
    }
    org.members[idx].status = new_status.to_string();
    let view = serde_json::to_value(&org.members[idx]).unwrap();
    org.audit(&caller, action, member_id, json!({ "status": new_status }));
    shared.persist(&data);
    Response::json(200, view)
}

fn remove_member(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(member) = org.member(member_id).cloned() else {
        return not_found("member");
    };
    if member.role == "Owner" {
        return typed(
            409,
            "last_owner_protected",
            "the last (only) Owner cannot be removed; transfer ownership first",
        );
    }
    org.members.retain(|m| m.id != member_id);
    for group in org.groups.iter_mut() {
        group.member_ids.retain(|id| id != member_id);
    }
    org.audit(
        &caller,
        "member_removed",
        member_id,
        json!({ "email": member.email }),
    );
    shared.persist(&data);
    Response::json(200, json!({ "id": member_id, "removed": true }))
}

#[derive(Deserialize)]
struct TransferOwnerRequest {
    new_owner_member_id: String,
}

fn transfer_owner(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: TransferOwnerRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    // Only the current Owner may transfer ownership.
    let Some(owner_idx) = org
        .members
        .iter()
        .position(|m| m.role == "Owner" && m.account_id.as_deref() == Some(caller.as_str()))
    else {
        return match org.active_member(&caller) {
            Some(_) => typed(403, "forbidden_not_owner", "only the current Owner can transfer ownership"),
            None => not_found("org"),
        };
    };
    let Some(new_idx) = org.members.iter().position(|m| m.id == req.new_owner_member_id) else {
        return not_found("member");
    };
    if new_idx == owner_idx {
        return bad_request("invalid_transfer", "the new owner must be a different member");
    }
    if org.members[new_idx].status != "active" {
        return typed(
            409,
            "member_not_active",
            "ownership transfers only to an ACTIVE member",
        );
    }
    let new_account = org.members[new_idx].account_id.clone().unwrap_or_default();
    org.members[owner_idx].role = "Admin".to_string();
    org.members[new_idx].role = "Owner".to_string();
    org.owner_account = new_account;
    org.audit(
        &caller,
        "ownership_transferred",
        &req.new_owner_member_id,
        json!({ "previous_owner_account": caller }),
    );
    let view = org_json(org);
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: member records (quota / privacy / toggles / admin actions)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct QuotaRequest {
    storage_quota_bytes: Option<u64>,
}

fn set_member_quota(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: QuotaRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    if let (Some(pool), Some(quota)) = (org.storage_pool_bytes, req.storage_quota_bytes) {
        let others: u64 = org
            .members
            .iter()
            .filter(|m| m.id != member_id)
            .filter_map(|m| m.storage_quota_bytes)
            .sum();
        if others.saturating_add(quota) > pool {
            return typed(
                409,
                "quota_exceeds_pool",
                "member quotas would exceed the org storage pool",
            );
        }
    }
    org.members[idx].storage_quota_bytes = req.storage_quota_bytes;
    let view = serde_json::to_value(&org.members[idx]).unwrap();
    org.audit(
        &caller,
        "member_quota_set",
        member_id,
        json!({ "storage_quota_bytes": req.storage_quota_bytes }),
    );
    shared.persist(&data);
    Response::json(200, view)
}

#[derive(Deserialize)]
struct PrivacyRequest {
    privacy_mode: String,
}

fn set_member_privacy(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PrivacyRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.privacy_mode != "private" && req.privacy_mode != "non_private" {
        return bad_request("invalid_privacy_mode", "privacy_mode is private|non_private");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    org.members[idx].privacy_mode = req.privacy_mode.clone();
    let view = serde_json::to_value(&org.members[idx]).unwrap();
    org.audit(
        &caller,
        "member_privacy_mode_set",
        member_id,
        json!({ "privacy_mode": req.privacy_mode }),
    );
    shared.persist(&data);
    Response::json(200, view)
}

#[derive(Deserialize)]
struct ToggleRequest {
    feature: String,
    enabled: bool,
}

fn set_member_toggle(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ToggleRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.feature.trim().is_empty() {
        return bad_request("invalid_feature", "feature key must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let Some(idx) = org.members.iter().position(|m| m.id == member_id) else {
        return not_found("member");
    };
    org.members[idx]
        .feature_toggles
        .insert(req.feature.clone(), req.enabled);
    let view = serde_json::to_value(&org.members[idx]).unwrap();
    org.audit(
        &caller,
        "member_feature_toggle_set",
        member_id,
        json!({ "feature": req.feature, "enabled": req.enabled }),
    );
    shared.persist(&data);
    Response::json(200, view)
}

fn record_admin_action(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
    kind: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if org.member(member_id).is_none() {
        return not_found("member");
    }
    let (status, note) = if kind == "password_reset_request" {
        (
            "recorded_not_executed",
            "Recorded by il-org-service only. Credential resets are executed by il-auth-service, which owns credentials; this service never resets a password.",
        )
    } else {
        (
            "recorded_not_active",
            "Recorded by il-org-service only. No impersonation session is issued here; any future impersonation must be executed by il-auth-service under this audit record.",
        )
    };
    let action = AdminAction {
        id: fresh_id(),
        kind: kind.to_string(),
        target_member_id: member_id.to_string(),
        requested_by: caller.clone(),
        status: status.to_string(),
        executed: false,
        note: note.to_string(),
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&action).unwrap();
    let audit_details = json!({ "admin_action_id": action.id.clone(), "status": status });
    org.admin_actions.push(action);
    org.audit(&caller, kind, member_id, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_admin_actions(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "admin_actions": serde_json::to_value(&org.admin_actions).unwrap() }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: custom roles
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateRoleRequest {
    name: String,
    #[serde(default)]
    permissions: Vec<String>,
}

fn create_role(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateRoleRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.name.trim().is_empty() {
        return bad_request("invalid_name", "role name must not be empty");
    }
    if ["Owner", "Admin", "Member"].contains(&req.name.trim()) {
        return bad_request("invalid_name", "role name collides with a builtin role");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if org.roles.iter().any(|r| r.name == req.name.trim()) {
        return typed(409, "name_conflict", "a custom role with this name already exists");
    }
    let role = CustomRole {
        id: fresh_id(),
        name: req.name.trim().to_string(),
        permissions: req.permissions.clone(),
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&role).unwrap();
    let audit_target = role.id.clone();
    let audit_details = json!({ "name": role.name.clone() });
    org.roles.push(role);
    org.audit(&caller, "role_created", &audit_target, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_roles(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({
            "builtin_roles": ["Owner", "Admin", "Member"],
            "roles": serde_json::to_value(&org.roles).unwrap(),
        }),
    )
}

fn delete_role(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    role_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if !org.roles.iter().any(|r| r.id == role_id) {
        return not_found("role");
    }
    if org
        .members
        .iter()
        .any(|m| m.custom_role_id.as_deref() == Some(role_id))
    {
        return typed(409, "role_in_use", "a member still carries this custom role");
    }
    org.roles.retain(|r| r.id != role_id);
    org.audit(&caller, "role_deleted", role_id, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "id": role_id, "removed": true }))
}

// ---------------------------------------------------------------------------
// Handlers: groups
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    member_ids: Vec<String>,
}

fn validate_member_ids(org: &Org, member_ids: &[String]) -> Result<(), Response> {
    for id in member_ids {
        if org.member(id).is_none() {
            return Err(bad_request(
                "unknown_member",
                format!("member {id} is not a member of this org"),
            ));
        }
    }
    Ok(())
}

fn create_group(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateGroupRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.name.trim().is_empty() {
        return bad_request("invalid_name", "group name must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if let Err(resp) = validate_member_ids(org, &req.member_ids) {
        return resp;
    }
    let mut member_ids = req.member_ids.clone();
    member_ids.sort();
    member_ids.dedup();
    let group = Group {
        id: fresh_id(),
        name: req.name.trim().to_string(),
        member_ids,
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&group).unwrap();
    let audit_target = group.id.clone();
    let audit_details = json!({ "name": group.name.clone() });
    org.groups.push(group);
    org.audit(&caller, "group_created", &audit_target, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_groups(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "groups": serde_json::to_value(&org.groups).unwrap() }),
    )
}

#[derive(Deserialize, Default)]
struct UpdateGroupRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    member_ids: Option<Vec<String>>,
}

fn update_group(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    group_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateGroupRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if let Some(ids) = &req.member_ids {
        if let Err(resp) = validate_member_ids(org, ids) {
            return resp;
        }
    }
    let Some(idx) = org.groups.iter().position(|g| g.id == group_id) else {
        return not_found("group");
    };
    if let Some(name) = &req.name {
        if name.trim().is_empty() {
            return bad_request("invalid_name", "group name must not be empty");
        }
        org.groups[idx].name = name.trim().to_string();
    }
    if let Some(mut ids) = req.member_ids.clone() {
        ids.sort();
        ids.dedup();
        org.groups[idx].member_ids = ids;
    }
    let view = serde_json::to_value(&org.groups[idx]).unwrap();
    org.audit(&caller, "group_updated", group_id, json!({}));
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_group(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    group_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if !org.groups.iter().any(|g| g.id == group_id) {
        return not_found("group");
    }
    org.groups.retain(|g| g.id != group_id);
    org.audit(&caller, "group_deleted", group_id, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "id": group_id, "removed": true }))
}

fn group_effective_members(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    group_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    let Some(group) = org.groups.iter().find(|g| g.id == group_id).cloned() else {
        return not_found("group");
    };
    // Flat groups: effective membership is the group's member set,
    // resolved to member records, deduplicated, order-stable.
    let mut seen: Vec<String> = Vec::new();
    let mut members: Vec<Value> = Vec::new();
    for mid in &group.member_ids {
        if seen.contains(mid) {
            continue;
        }
        seen.push(mid.clone());
        if let Some(m) = org.member(mid) {
            members.push(serde_json::to_value(m).unwrap());
        }
    }
    Response::json(200, json!({ "group_id": group_id, "members": members }))
}

fn member_groups(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    member_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    if org.member(member_id).is_none() {
        return not_found("member");
    }
    // Effective membership across every group the member belongs to.
    let groups: Vec<Value> = org
        .groups
        .iter()
        .filter(|g| g.member_ids.iter().any(|id| id == member_id))
        .map(|g| serde_json::to_value(g).unwrap())
        .collect();
    Response::json(200, json!({ "member_id": member_id, "groups": groups }))
}

// ---------------------------------------------------------------------------
// Handlers: policies
// ---------------------------------------------------------------------------

fn list_policies(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "policies": serde_json::to_value(&org.policies).unwrap() }),
    )
}

#[derive(Deserialize)]
struct SetPolicyRequest {
    key: String,
    value: Value,
}

fn set_policy(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: SetPolicyRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.key.trim().is_empty() {
        return bad_request("invalid_key", "policy key must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    org.policies.insert(req.key.clone(), req.value.clone());
    org.audit(
        &caller,
        "policy_set",
        &req.key,
        json!({ "value": req.value.clone() }),
    );
    shared.persist(&data);
    Response::json(200, json!({ "key": req.key, "value": req.value }))
}

fn delete_policy(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    key: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if org.policies.remove(key).is_none() {
        return not_found("policy");
    }
    org.audit(&caller, "policy_deleted", key, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "key": key, "removed": true }))
}

#[derive(Deserialize)]
struct EvaluateRequest {
    context: String,
    #[serde(default)]
    external: Option<bool>,
    #[serde(default)]
    email_domain: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    has_2fa: Option<bool>,
    #[serde(default)]
    password_length: Option<usize>,
}

fn evaluate_handler(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: EvaluateRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    let verified = org.verified_domain_names();
    let ctx = match req.context.as_str() {
        "external_sharing" => PolicyContext::ExternalSharing {
            external: req.external.unwrap_or(true),
        },
        "invite" => PolicyContext::Invite {
            email_domain: req.email_domain.clone().unwrap_or_default(),
        },
        "auto_join" => {
            let domain = req.domain.clone().unwrap_or_default().to_lowercase();
            PolicyContext::AutoJoin {
                domain_verified: verified.iter().any(|d| d == &domain),
                domain,
            }
        }
        "authenticate" => PolicyContext::Authenticate {
            has_2fa: req.has_2fa.unwrap_or(false),
        },
        "password_set" => PolicyContext::PasswordSet {
            password_length: req.password_length.unwrap_or(0),
        },
        _ => {
            return bad_request(
                "invalid_context",
                "context is external_sharing|invite|auto_join|authenticate|password_set",
            )
        }
    };
    let decision = evaluate_policy_with_verified(&org.policies, &ctx, &verified);
    Response::json(200, decision.to_json())
}

// ---------------------------------------------------------------------------
// Handlers: SSO config records
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateSsoRequest {
    name: String,
    provider_kind: String,
    issuer: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    metadata_url: Option<String>,
    #[serde(default)]
    enabled: bool,
}

/// Shape validation for an SSO config record. A record that passes
/// is still only a record — no IdP handshake is performed anywhere
/// in this service.
fn validate_sso(req: &CreateSsoRequest) -> Result<(), Response> {
    if req.name.trim().is_empty() {
        return Err(bad_request("invalid_name", "SSO config name must not be empty"));
    }
    if req.provider_kind != "oidc" && req.provider_kind != "saml" {
        return Err(bad_request(
            "invalid_provider_kind",
            "provider_kind is oidc|saml",
        ));
    }
    if !is_https_url(&req.issuer) {
        return Err(bad_request(
            "invalid_issuer_url",
            "issuer must be an https URL with a dotted host",
        ));
    }
    if req.provider_kind == "oidc" {
        match &req.client_id {
            Some(id) if !id.trim().is_empty() => {}
            _ => {
                return Err(bad_request(
                    "client_id_required",
                    "OIDC configs require a client_id",
                ))
            }
        }
    }
    if req.provider_kind == "saml" {
        match &req.metadata_url {
            Some(url) if is_https_url(url) => {}
            _ => {
                return Err(bad_request(
                    "metadata_url_required",
                    "SAML configs require an https metadata_url",
                ))
            }
        }
    }
    if let Some(url) = &req.metadata_url {
        if !is_https_url(url) {
            return Err(bad_request(
                "invalid_metadata_url",
                "metadata_url must be an https URL",
            ));
        }
    }
    Ok(())
}

fn create_sso_config(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateSsoRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_sso(&req) {
        return resp;
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let sso = SsoConfig {
        id: fresh_id(),
        name: req.name.trim().to_string(),
        provider_kind: req.provider_kind.clone(),
        issuer: req.issuer.trim().to_string(),
        client_id: req.client_id.clone(),
        metadata_url: req.metadata_url.clone(),
        enabled: req.enabled,
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&sso).unwrap();
    let audit_target = sso.id.clone();
    let audit_details = json!({ "provider_kind": sso.provider_kind.clone(), "enabled": sso.enabled, "note": "config record only; no live IdP handshake" });
    org.sso_configs.push(sso);
    org.audit(&caller, "sso_config_created", &audit_target, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_sso_configs(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "sso_configs": serde_json::to_value(&org.sso_configs).unwrap() }),
    )
}

fn delete_sso_config(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    sso_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if !org.sso_configs.iter().any(|s| s.id == sso_id) {
        return not_found("sso_config");
    }
    org.sso_configs.retain(|s| s.id != sso_id);
    org.audit(&caller, "sso_config_deleted", sso_id, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "id": sso_id, "removed": true }))
}

// ---------------------------------------------------------------------------
// Handlers: provisioning config records (SCIM class, record level)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateProvisioningRequest {
    source_kind: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    group_mappings: Vec<GroupMapping>,
}

fn create_provisioning_config(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateProvisioningRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if !["okta", "entra_id", "google_workspace"].contains(&req.source_kind.as_str()) {
        return bad_request(
            "invalid_source_kind",
            "source_kind is okta|entra_id|google_workspace",
        );
    }
    for mapping in &req.group_mappings {
        if mapping.external_group.trim().is_empty() || mapping.grants.is_empty() {
            return bad_request(
                "invalid_group_mapping",
                "each group mapping needs an external_group and at least one grant",
            );
        }
    }
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let prov = ProvisioningConfig {
        id: fresh_id(),
        source_kind: req.source_kind.clone(),
        enabled: req.enabled,
        group_mappings: req.group_mappings.clone(),
        created_at: now_unix(),
    };
    let view = serde_json::to_value(&prov).unwrap();
    let audit_target = prov.id.clone();
    let audit_details = json!({ "source_kind": prov.source_kind.clone(), "enabled": prov.enabled, "note": "config record only; no live SCIM sync" });
    org.provisioning_configs.push(prov);
    org.audit(&caller, "provisioning_config_created", &audit_target, audit_details);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_provisioning_configs(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "provisioning_configs": serde_json::to_value(&org.provisioning_configs).unwrap() }),
    )
}

#[derive(Deserialize)]
struct ResolveRequest {
    #[serde(default)]
    external_groups: Vec<String>,
}

fn resolve_provisioning(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    prov_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ResolveRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    let Some(prov) = org
        .provisioning_configs
        .iter()
        .find(|p| p.id == prov_id)
        .cloned()
    else {
        return not_found("provisioning_config");
    };
    let grants = resolve_group_access(&prov, &req.external_groups);
    Response::json(200, json!({ "grants": grants }))
}

fn delete_provisioning_config(
    shared: &Shared,
    config: &OrgConfig,
    request: &Request,
    org_id: &str,
    prov_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    if !org.provisioning_configs.iter().any(|p| p.id == prov_id) {
        return not_found("provisioning_config");
    }
    org.provisioning_configs.retain(|p| p.id != prov_id);
    org.audit(&caller, "provisioning_config_deleted", prov_id, json!({}));
    shared.persist(&data);
    Response::json(200, json!({ "id": prov_id, "removed": true }))
}

// ---------------------------------------------------------------------------
// Handlers: audit log
// ---------------------------------------------------------------------------

fn list_audit(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    // Members read their own org's log; non-members get 404. There
    // is deliberately no delete/update route for the log anywhere
    // in this service (append-only).
    if let Err(resp) = require_active_member(org, &caller) {
        return resp;
    }
    Response::json(
        200,
        json!({ "audit": serde_json::to_value(&org.audit).unwrap() }),
    )
}

fn export_audit(shared: &Shared, config: &OrgConfig, request: &Request, org_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let org = match get_org(&mut data, org_id) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(org, &caller) {
        return resp;
    }
    let cef: Vec<String> = org.audit.iter().map(cef_line).collect();
    Response::json(
        200,
        json!({
            "format": "cef+json",
            "entries": serde_json::to_value(&org.audit).unwrap(),
            "cef": cef,
        }),
    )
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Org</title></head>
<body>
<h1>Interstitium Org</h1>
<p>Organization and enterprise-plane service: orgs, domains, members,
groups, roles, policies, SSO and provisioning configuration records,
and the append-only audit log. An Interstitium Labs product.</p>
<p>SSO and provisioning entries are configuration records only; this
service performs no live identity-provider handshake or directory
sync, and it owns no credentials — accounts live in the suite auth
service.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &OrgConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-org-service", "Interstitium Org", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "orgs"]) => create_org(shared, config, request),
        ("GET", ["api", "v1", "orgs"]) => list_orgs(shared, config, request),
        ("GET", ["api", "v1", "orgs", id]) => get_org_handler(shared, config, request, id),
        ("PATCH", ["api", "v1", "orgs", id]) => update_org(shared, config, request, id),
        ("POST", ["api", "v1", "orgs", id, "domains"]) => add_domain(shared, config, request, id),
        ("POST", ["api", "v1", "orgs", id, "domains", name, "verify"]) => {
            verify_domain(shared, config, request, id, name)
        }
        ("POST", ["api", "v1", "orgs", id, "domains", name, "rotate-token"]) => {
            rotate_domain_token(shared, config, request, id, name)
        }
        ("DELETE", ["api", "v1", "orgs", id, "domains", name]) => {
            delete_domain(shared, config, request, id, name)
        }
        ("POST", ["api", "v1", "orgs", id, "invites"]) => invite_member(shared, config, request, id),
        ("POST", ["api", "v1", "orgs", id, "invites", mid, "accept"]) => {
            accept_invite(shared, config, request, id, mid)
        }
        ("GET", ["api", "v1", "orgs", id, "members"]) => list_members(shared, config, request, id),
        ("POST", ["api", "v1", "orgs", id, "members", mid, "role"]) => {
            set_member_role(shared, config, request, id, mid)
        }
        ("POST", ["api", "v1", "orgs", id, "members", mid, "suspend"]) => {
            set_member_status(shared, config, request, id, mid, "suspended", "member_suspended")
        }
        ("POST", ["api", "v1", "orgs", id, "members", mid, "reactivate"]) => {
            set_member_status(shared, config, request, id, mid, "active", "member_reactivated")
        }
        ("DELETE", ["api", "v1", "orgs", id, "members", mid]) => {
            remove_member(shared, config, request, id, mid)
        }
        ("PUT", ["api", "v1", "orgs", id, "members", mid, "quota"]) => {
            set_member_quota(shared, config, request, id, mid)
        }
        ("PUT", ["api", "v1", "orgs", id, "members", mid, "privacy"]) => {
            set_member_privacy(shared, config, request, id, mid)
        }
        ("PUT", ["api", "v1", "orgs", id, "members", mid, "toggles"]) => {
            set_member_toggle(shared, config, request, id, mid)
        }
        ("POST", ["api", "v1", "orgs", id, "members", mid, "reset-request"]) => {
            record_admin_action(shared, config, request, id, mid, "password_reset_request")
        }
        ("POST", ["api", "v1", "orgs", id, "members", mid, "impersonation-request"]) => {
            record_admin_action(shared, config, request, id, mid, "impersonation_request")
        }
        ("GET", ["api", "v1", "orgs", id, "members", mid, "groups"]) => {
            member_groups(shared, config, request, id, mid)
        }
        ("GET", ["api", "v1", "orgs", id, "admin-actions"]) => {
            list_admin_actions(shared, config, request, id)
        }
        ("POST", ["api", "v1", "orgs", id, "transfer-owner"]) => {
            transfer_owner(shared, config, request, id)
        }
        ("POST", ["api", "v1", "orgs", id, "roles"]) => create_role(shared, config, request, id),
        ("GET", ["api", "v1", "orgs", id, "roles"]) => list_roles(shared, config, request, id),
        ("DELETE", ["api", "v1", "orgs", id, "roles", rid]) => {
            delete_role(shared, config, request, id, rid)
        }
        ("POST", ["api", "v1", "orgs", id, "groups"]) => create_group(shared, config, request, id),
        ("GET", ["api", "v1", "orgs", id, "groups"]) => list_groups(shared, config, request, id),
        ("PUT", ["api", "v1", "orgs", id, "groups", gid]) => {
            update_group(shared, config, request, id, gid)
        }
        ("DELETE", ["api", "v1", "orgs", id, "groups", gid]) => {
            delete_group(shared, config, request, id, gid)
        }
        ("GET", ["api", "v1", "orgs", id, "groups", gid, "effective-members"]) => {
            group_effective_members(shared, config, request, id, gid)
        }
        ("GET", ["api", "v1", "orgs", id, "policies"]) => list_policies(shared, config, request, id),
        ("PUT", ["api", "v1", "orgs", id, "policies"]) => set_policy(shared, config, request, id),
        ("DELETE", ["api", "v1", "orgs", id, "policies", key]) => {
            delete_policy(shared, config, request, id, key)
        }
        ("POST", ["api", "v1", "orgs", id, "policies", "evaluate"]) => {
            evaluate_handler(shared, config, request, id)
        }
        ("POST", ["api", "v1", "orgs", id, "sso-configs"]) => {
            create_sso_config(shared, config, request, id)
        }
        ("GET", ["api", "v1", "orgs", id, "sso-configs"]) => {
            list_sso_configs(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "orgs", id, "sso-configs", cid]) => {
            delete_sso_config(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "orgs", id, "provisioning-configs"]) => {
            create_provisioning_config(shared, config, request, id)
        }
        ("GET", ["api", "v1", "orgs", id, "provisioning-configs"]) => {
            list_provisioning_configs(shared, config, request, id)
        }
        ("POST", ["api", "v1", "orgs", id, "provisioning-configs", pid, "resolve"]) => {
            resolve_provisioning(shared, config, request, id, pid)
        }
        ("DELETE", ["api", "v1", "orgs", id, "provisioning-configs", pid]) => {
            delete_provisioning_config(shared, config, request, id, pid)
        }
        ("GET", ["api", "v1", "orgs", id, "audit"]) => list_audit(shared, config, request, id),
        ("GET", ["api", "v1", "orgs", id, "audit", "export"]) => {
            export_audit(shared, config, request, id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`, with
/// the production (not-wired) domain prover.
pub fn serve(listener: TcpListener, store_path: &Path, config: OrgConfig) {
    serve_with_prover(listener, store_path, config, Arc::new(NotWiredDomainProver))
}

/// Serve with an injected [`DomainProver`] — the seam tests drive
/// with a double, and a future DNS-TXT implementation plugs into.
pub fn serve_with_prover(
    listener: TcpListener,
    store_path: &Path,
    config: OrgConfig,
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

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Org", "il-org-service", addr)
}
