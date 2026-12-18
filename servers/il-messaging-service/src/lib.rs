//! `il-messaging-service` — Interstitium Messaging: business SMS/MMS and
//! a team-messaging slice (spec §2.12, register G-CM2), built as the
//! service layer over `il-carrier-core` (spec §2.13).
//!
//! Implemented in this slice (Lane L-9, 2026-11-17):
//!
//! - **Outbound SMS/MMS (CM-11 slice)** — `POST /api/v1/messages`
//!   {tenant, from_did, to, body, media_refs?} validates the sender DID
//!   against the canonical registry: the DID must resolve tenant-scoped
//!   and must pass the STIR/SHAKEN guard ([`il_carrier_core::attest`]) on
//!   its home carrier. It then creates a carrier-core [`MessageJob`] and
//!   sends via [`CarrierAdapter::send_sms`]. `media_refs` are opaque
//!   references only — no upload or rendering happens in this lane; a
//!   message carrying any is typed `MMS`, otherwise `SMS`.
//! - **The carrier seam, honestly** — an unconfigured adapter returns
//!   `SeamNotConfigured`; the service then records the job as
//!   `BlockedOnCarrierConfig` (core state `Failed`). A job reaches
//!   `Delivered` ONLY when an adapter returns `Ok`, which in this build
//!   happens only in tests with a mock adapter. No network calls, no
//!   signups, no purchases. US business texting additionally remains
//!   registration-gated in the real world (A2P 10DLC, Q-40) — that is a
//!   carrier-ecosystem process, not something this service fakes.
//! - **Inbound messages (CM-11 slice)** — `POST /api/v1/messages/inbound`
//!   (Bearer, adapter-fed) records a received message after validating
//!   the receiving DID tenant-scoped.
//! - **Conversations (CM-11 threading slice)** — messages thread by
//!   (tenant, local DID, remote party). `GET /api/v1/conversations`
//!   (tenant via `?tenant=`, defaulting to the launch tenant) and
//!   `GET /api/v1/conversations/{id}/messages`. Tenant isolation is by
//!   404, not 403: another tenant's conversation does not exist as far
//!   as the requester is told, so its existence is not leaked.
//! - **Team messaging (CM-13 slice)** — channels {id, tenant, name,
//!   members} with `POST /api/v1/channels`, `POST
//!   /api/v1/channels/{id}/messages` and `GET
//!   /api/v1/channels/{id}/messages`, entirely in-service (no carrier
//!   involved). This is the team-spaces part of CM-13 only.
//! - **Presence + status (CM-14, Lane L-42)** — a presence engine in
//!   this service: per (tenant, user) it stores the latest signal from
//!   each of the three sources the row names — phone state (fed by the
//!   comms core, which owns call records: CM-1/CM-3/CM-4 in
//!   `il-telephony-service`), meeting state, and calendar state
//!   (Stalwart) — plus a manual status and a custom status message
//!   with an optional clear-at time, and derives ONE effective
//!   availability by a documented precedence (see
//!   [`effective_presence`]). Signals arrive ONLY through the
//!   authenticated feed endpoint `POST
//!   /api/v1/presence/{user}/signals` (the same adapter-fed pattern as
//!   inbound SMS); status is set with `POST
//!   /api/v1/presence/{user}/status` and read with `GET
//!   /api/v1/presence/{user}` / `GET /api/v1/presence`. The feed seam,
//!   honestly: NO live subscription to the comms core, to a meeting
//!   service, or to a Stalwart calendar exists in this build — nothing
//!   is "synced" that was not actually received through the feed
//!   endpoint, a signal older than [`PRESENCE_SIGNAL_TTL_SECS`] is
//!   reported stale and ignored by the derivation, and a user with no
//!   fresh signal and no manual status is `Unknown`, never assumed
//!   `Available`.
//! - **Shared SMS inbox (CM-15, Lane L-42)** — a team inbox over the
//!   number registry: `POST /api/v1/inboxes` {tenant, did, name,
//!   members} binds a team to a suite number after registry
//!   validation. The DID must NOT be personally assigned
//!   (`assignee_user_id` set): creating a shared inbox over a personal
//!   number is refused 409 `personal_number` — that is the
//!   no-personal-inbox-leakage rule enforced at creation, and a
//!   personal number's conversations are reachable through NO inbox
//!   endpoint. The inbox's conversations are the existing SMS
//!   conversations on that DID; work on them is a persisted work
//!   record per conversation (assignee + status state machine
//!   Open -> Assigned -> InProgress -> Resolved, with reopen) plus
//!   internal team notes (`POST
//!   /api/v1/inboxes/{id}/conversations/{conv}/assign|status|notes`,
//!   `GET /api/v1/inboxes/{id}/conversations`). Notes are internal:
//!   they are never sent over the carrier seam. Replying to a customer
//!   still goes through the existing `POST /api/v1/messages` send path
//!   with its carrier seam discipline — the inbox adds no second send
//!   path. Assignment is members-only (a non-member assignee/author is
//!   refused), and tenant isolation is by 404 throughout.
//! - **SMS automation (CM-12, Lane L-53)** — a template library
//!   (`POST/GET/PUT/DELETE /api/v1/templates`, plus
//!   `POST /api/v1/templates/{id}/render`): tenant-scoped templates
//!   {name, body with `{placeholder}` variables, category}; rendering
//!   is the pure function [`render_template`] and a missing variable
//!   is a typed error, never a silent blank. Auto-reply rules
//!   (`/api/v1/automation/rules`): per tenant/DID, a keyword trigger
//!   (exact / prefix / contains — case-insensitive — or `Any`), a
//!   template ref or a literal body, an enabled flag, priority order
//!   (first matching enabled rule wins), and an office-hours gate
//!   ref. Evaluation is the pure function [`evaluate_auto_reply`]
//!   over an inbound message, producing a reply INTENT; the intent
//!   is executed only through the CM-11 send path
//!   (`POST /api/v1/automation/auto-reply`), so an unconfigured seam
//!   parks the reply at `BlockedOnCarrierConfig` exactly like any
//!   other send — never a fabricated `Delivered`. After-hours:
//!   per-DID office hours (`/api/v1/automation/office-hours`, weekly
//!   windows at a fixed UTC offset, the telephony service's CM-3
//!   pattern; IANA zones / DST are a named remainder) — a rule gated
//!   `AfterHours` fires only outside them and `InHours` only inside,
//!   with pure boundary logic ([`OfficeHoursRecord::is_open_at`]).
//!   Scheduled sends (`/api/v1/automation/scheduled`): a record
//!   {template or literal, recipient, send-at} released only when
//!   due via `POST /api/v1/automation/scheduled/release` — no
//!   background daemon exists or is claimed (the fax service's F-1
//!   scheduled-release pattern). Loop safety: evaluation returns
//!   `NotInbound` for any non-inbound message by construction, so an
//!   auto-reply never fires on a message this service itself sent,
//!   and a per-conversation cooldown (rule data, default
//!   [`DEFAULT_AUTO_REPLY_COOLDOWN_SECS`] seconds, persisted in the
//!   auto-reply log) caps automated replies so two automated parties
//!   cannot ping-pong through this service.
//! - **Number management (supporting, as in il-fax-service)** — `POST
//!   /api/v1/numbers` registers a DID into this service's persisted copy
//!   of the canonical registry (the registry *type* and its rules are
//!   carrier-core's; each service persists its own instance in this
//!   wave). This is NOT carrier provisioning (CM-22): no carrier API is
//!   called and no number is ordered.
//!
//! NOT claimed here: CM-11 group threads and delivery receipts beyond
//! the job status, any auto-assignment/routing rules for the CM-15
//! inbox, CM-13 DMs / threads / file sharing / search / edit /
//! delete / reactions. For CM-14: live push subscriptions from the
//! comms core / meeting service / Stalwart calendar are NOT wired
//! (signals are feed-endpoint records only, per above) and client-side
//! presence rendering is a client surface's job, not this service's.
//! For CM-15: no SLA timers, no customer-visible assignment notices,
//! and no inbox-specific send path (replies use CM-11's path). None of
//! those behaviors is exposed.
//!
//! Auth: Bearer tokens, the suite pattern — tokens are validated
//! against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service tokens
//! injected via configuration (`IL_MESSAGING_SERVICE_TOKENS`,
//! comma-separated; tests inject theirs directly). Missing/invalid
//! token -> 401 on every API route.
//!
//! Persistence rides `il-platform`'s JSON document store: one JSON
//! document, atomically rewritten per mutation; messages, channels and
//! registry survive restarts.

use il_carrier_core::{
    attest, AttestationProfile, Carrier, CarrierAdapter, CarrierError, E911Registration,
    E911Status, MessageJob, MessageState, Number, NumberKind, NumberRegistry, TelnyxAdapter,
};
use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Tenant used when a request does not name one (the launch business
/// tenant, spec §2.12/§2.13).
pub const DEFAULT_TENANT: &str = "interstitium-labs";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, same as il-fax-service)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<String>,
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(tokens: &[&str], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_hashes: tokens.iter().map(|t| session_hash(t)).collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let tokens: Vec<String> = std::env::var("IL_MESSAGING_SERVICE_TOKENS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        ServiceAuth {
            token_hashes: tokens.iter().map(|t| session_hash(t)).collect(),
            introspect_url: std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        }
    }

    fn authenticate(&self, request: &Request) -> Result<String, PlatformError> {
        let token = request
            .bearer_token()
            .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
        let hash = session_hash(token);
        if self.token_hashes.iter().any(|h| h == &hash) {
            return Ok("service-token".to_string());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(PlatformError::unauthorized("invalid or expired session"))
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

pub struct MessagingConfig {
    pub auth: ServiceAuth,
    pub adapter: Arc<dyn CarrierAdapter + Send + Sync>,
}

impl MessagingConfig {
    pub fn from_env() -> MessagingConfig {
        MessagingConfig {
            auth: ServiceAuth::from_env(),
            adapter: Arc::new(TelnyxAdapter::new()),
        }
    }

    pub fn with_adapter(
        auth: ServiceAuth,
        adapter: Arc<dyn CarrierAdapter + Send + Sync>,
    ) -> MessagingConfig {
        MessagingConfig { auth, adapter }
    }
}

// ---------------------------------------------------------------------------
// Persisted number records (serde mirrors of the carrier-core model —
// carrier-core deliberately carries no serde, so services mirror its
// public fields; same mirror as il-fax-service)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumberRecord {
    pub did: String,
    pub tenant_id: String,
    pub assignee_user_id: Option<String>,
    pub carrier: String,
    pub kind: String,
    pub rate_center: Option<String>,
    pub e911_status: String,
    pub e911_address: Option<String>,
    pub cnam: Option<String>,
    pub attestation_profile: String,
    pub fax_capable: bool,
    pub resp_org_id: Option<String>,
}

impl NumberRecord {
    pub fn to_number(&self) -> Option<Number> {
        let carrier = parse_carrier(&self.carrier)?;
        let kind = parse_kind(&self.kind)?;
        let mut n = Number::new(self.did.clone(), self.tenant_id.clone(), carrier, kind);
        n.assignee_user_id = self.assignee_user_id.clone();
        n.rate_center = self.rate_center.clone();
        n.e911 = E911Registration {
            status: parse_e911(&self.e911_status),
            dispatchable_address: self.e911_address.clone(),
        };
        n.cnam = self.cnam.clone();
        n.attestation_profile = parse_attestation(&self.attestation_profile);
        n.fax_capable = self.fax_capable;
        n.resp_org_id = self.resp_org_id.clone();
        Some(n)
    }

    pub fn from_number(n: &Number) -> NumberRecord {
        NumberRecord {
            did: n.did.clone(),
            tenant_id: n.tenant_id.clone(),
            assignee_user_id: n.assignee_user_id.clone(),
            carrier: carrier_str(n.carrier).to_string(),
            kind: kind_str(n.kind).to_string(),
            rate_center: n.rate_center.clone(),
            e911_status: e911_str(n.e911.status).to_string(),
            e911_address: n.e911.dispatchable_address.clone(),
            cnam: n.cnam.clone(),
            attestation_profile: attestation_str(n.attestation_profile).to_string(),
            fax_capable: n.fax_capable,
            resp_org_id: n.resp_org_id.clone(),
        }
    }
}

pub fn carrier_str(c: Carrier) -> &'static str {
    match c {
        Carrier::Telnyx => "Telnyx",
        Carrier::SignalWire => "SignalWire",
        Carrier::VoipMs => "VoipMs",
    }
}

pub fn parse_carrier(s: &str) -> Option<Carrier> {
    match s {
        "Telnyx" | "telnyx" => Some(Carrier::Telnyx),
        "SignalWire" | "signalwire" => Some(Carrier::SignalWire),
        "VoipMs" | "voipms" | "VoIP.ms" => Some(Carrier::VoipMs),
        _ => None,
    }
}

pub fn kind_str(k: NumberKind) -> &'static str {
    match k {
        NumberKind::Voice => "Voice",
        NumberKind::Fax => "Fax",
    }
}

pub fn parse_kind(s: &str) -> Option<NumberKind> {
    match s {
        "Voice" | "voice" => Some(NumberKind::Voice),
        "Fax" | "fax" => Some(NumberKind::Fax),
        _ => None,
    }
}

fn e911_str(s: E911Status) -> &'static str {
    match s {
        E911Status::NotRequired => "NotRequired",
        E911Status::Missing => "Missing",
        E911Status::Pending => "Pending",
        E911Status::Registered => "Registered",
    }
}

fn parse_e911(s: &str) -> E911Status {
    match s {
        "NotRequired" => E911Status::NotRequired,
        "Pending" => E911Status::Pending,
        "Registered" => E911Status::Registered,
        _ => E911Status::Missing,
    }
}

fn attestation_str(p: AttestationProfile) -> &'static str {
    match p {
        AttestationProfile::FullA => "FullA",
        AttestationProfile::InheritedUpstream => "InheritedUpstream",
    }
}

fn parse_attestation(s: &str) -> AttestationProfile {
    match s {
        "InheritedUpstream" => AttestationProfile::InheritedUpstream,
        _ => AttestationProfile::FullA,
    }
}

fn state_str(s: MessageState) -> &'static str {
    match s {
        MessageState::Queued => "Queued",
        MessageState::Sent => "Sent",
        MessageState::Delivered => "Delivered",
        MessageState::Failed => "Failed",
    }
}

fn parse_state(s: &str) -> MessageState {
    match s {
        "Sent" => MessageState::Sent,
        "Delivered" => MessageState::Delivered,
        "Failed" => MessageState::Failed,
        _ => MessageState::Queued,
    }
}

// ---------------------------------------------------------------------------
// Message / conversation / channel records + store
// ---------------------------------------------------------------------------

/// Service-level status for a blocked send (core state is `Failed`).
pub const STATUS_BLOCKED: &str = "BlockedOnCarrierConfig";
/// Service-level status for an inbound record.
pub const STATUS_RECEIVED: &str = "Received";

/// Deterministic conversation id for (tenant, local DID, remote party).
/// The tenant is inside the hash, so the same DID pair under two tenants
/// yields two different conversation ids — tenant isolation by
/// construction, not just by a filter.
pub fn conversation_id(tenant: &str, local_did: &str, remote_party: &str) -> String {
    let hash = session_hash(&format!("{tenant}|{local_did}|{remote_party}"));
    format!("conv-{}", &hash[..16])
}

/// SMS segment estimate (160-char segments, at least 1; a media-only MMS
/// still bills as one segment for the job record).
pub fn estimate_segments(body: &str) -> u32 {
    let chars = body.chars().count() as u32;
    if chars == 0 {
        1
    } else {
        chars.div_ceil(160)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub tenant_id: String,
    /// "outbound" | "inbound"
    pub direction: String,
    pub from: String,
    pub to: String,
    pub body: String,
    #[serde(default)]
    pub media_refs: Vec<String>,
    pub segments: u32,
    /// Carrier-core state ("Queued"|"Sent"|"Delivered"|"Failed").
    pub core_state: String,
    /// Service status (core state, or BlockedOnCarrierConfig / Received).
    pub status: String,
    pub carrier: Option<String>,
    pub conversation_id: String,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
}

impl MessageRecord {
    /// The local DID of this message's conversation (ours).
    fn local_did(&self) -> &str {
        if self.direction == "inbound" {
            &self.to
        } else {
            &self.from
        }
    }

    /// The remote party of this message's conversation (theirs).
    fn remote_party(&self) -> &str {
        if self.direction == "inbound" {
            &self.from
        } else {
            &self.to
        }
    }

    fn to_core(&self) -> MessageJob {
        let mut job = MessageJob::new(
            self.id.clone(),
            self.tenant_id.clone(),
            self.from.clone(),
            self.to.clone(),
            self.segments,
        );
        job.state = parse_state(&self.core_state);
        job.carrier = self.carrier.as_deref().and_then(parse_carrier);
        job
    }

    fn apply_core(&mut self, job: &MessageJob) {
        self.core_state = state_str(job.state).to_string();
        self.carrier = job.carrier.map(|c| carrier_str(c).to_string());
        if self.status != STATUS_RECEIVED {
            self.status = self.core_state.clone();
        }
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "direction": self.direction,
            "from": self.from,
            "to": self.to,
            "body": self.body,
            "media_refs": self.media_refs,
            "message_type": if self.media_refs.is_empty() { "SMS" } else { "MMS" },
            "segments": self.segments,
            "state": self.status,
            "core_state": self.core_state,
            "carrier": self.carrier,
            "conversation_id": self.conversation_id,
            "last_error": self.last_error,
            "created_at": self.created_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    pub created_at: i64,
}

impl ChannelRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "members": self.members,
            "created_at": self.created_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMessageRecord {
    pub id: String,
    pub channel_id: String,
    pub tenant_id: String,
    pub sender: String,
    pub body: String,
    pub created_at: i64,
}

impl ChannelMessageRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "channel_id": self.channel_id,
            "tenant_id": self.tenant_id,
            "sender": self.sender,
            "body": self.body,
            "created_at": self.created_at,
        })
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    numbers: Vec<NumberRecord>,
    messages: Vec<MessageRecord>,
    channels: Vec<ChannelRecord>,
    channel_messages: Vec<ChannelMessageRecord>,
    /// CM-14 presence records (Lane L-42). `#[serde(default)]` so a
    /// store written before this lane still loads with its data intact.
    #[serde(default)]
    presences: Vec<PresenceRecord>,
    /// CM-15 team inboxes + per-conversation work + internal notes
    /// (Lane L-42).
    #[serde(default)]
    inboxes: Vec<TeamInboxRecord>,
    #[serde(default)]
    inbox_work: Vec<InboxWorkRecord>,
    #[serde(default)]
    inbox_notes: Vec<InboxNoteRecord>,
    /// CM-12 SMS automation (Lane L-53): template library, auto-reply
    /// rules, per-DID office hours, scheduled sends, and the
    /// auto-reply log that makes the per-conversation cooldown data.
    /// `#[serde(default)]` so a store written before this lane still
    /// loads with its data intact.
    #[serde(default)]
    templates: Vec<MessageTemplateRecord>,
    #[serde(default)]
    auto_reply_rules: Vec<AutoReplyRuleRecord>,
    #[serde(default)]
    office_hours: Vec<OfficeHoursRecord>,
    #[serde(default)]
    scheduled_messages: Vec<ScheduledMessageRecord>,
    #[serde(default)]
    auto_reply_log: Vec<AutoReplyLogRecord>,
}

impl Store {
    fn registry(&self) -> NumberRegistry {
        let mut reg = NumberRegistry::new();
        for rec in &self.numbers {
            if let Some(n) = rec.to_number() {
                let _ = reg.assign(n);
            }
        }
        reg
    }
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn carrier_error_response(err: &CarrierError) -> Response {
    match err {
        CarrierError::DuplicateDid { .. } => {
            typed_response(409, "duplicate_did", &err.to_string())
        }
        CarrierError::NumberNotFound { .. } => {
            typed_response(404, "number_not_found", &err.to_string())
        }
        CarrierError::TenantMismatch { .. } => {
            typed_response(403, "tenant_mismatch", &err.to_string())
        }
        CarrierError::AttestationRefused { .. } => {
            typed_response(403, "attestation_refused", &err.to_string())
        }
        CarrierError::NoHealthyTrunk => {
            typed_response(503, "no_healthy_trunk", &err.to_string())
        }
        CarrierError::IllegalFaxTransition { .. } => {
            typed_response(409, "illegal_transition", &err.to_string())
        }
        CarrierError::IllegalMessageTransition { .. } => {
            typed_response(409, "illegal_transition", &err.to_string())
        }
        CarrierError::SeamNotConfigured { .. } => {
            typed_response(503, "seam_not_configured", &err.to_string())
        }
        CarrierError::LiveCallNotWired { .. } => {
            typed_response(503, "live_call_not_wired", &err.to_string())
        }
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').filter_map(|pair| pair.split_once('=')).find_map(|(k, v)| {
        if k == key && !v.is_empty() {
            Some(v.to_string())
        } else {
            None
        }
    })
}

fn tenant_param(request: &Request) -> String {
    query_param(&request.query, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string())
}

// ---------------------------------------------------------------------------
// Send path — the adapter seam
// ---------------------------------------------------------------------------

/// One send attempt against the seam. Mutates `rec` to its post-attempt
/// state. `Delivered` is reachable only on an adapter `Ok` (Queued ->
/// Sent -> Delivered in the carrier-core machine);
/// `SeamNotConfigured` parks the job at `BlockedOnCarrierConfig` with
/// core state `Failed`.
fn attempt_send(
    rec: &mut MessageRecord,
    adapter: &(dyn CarrierAdapter + Send + Sync),
    carrier: Carrier,
) {
    let mut job = rec.to_core();
    job.carrier = Some(carrier);
    if let Err(e) = job.transition(MessageState::Sent) {
        rec.last_error = Some(e.to_string());
        rec.status = "Failed".to_string();
        rec.core_state = "Failed".to_string();
        return;
    }
    match adapter.send_sms(&job) {
        Ok(()) => {
            let _ = job.transition(MessageState::Delivered);
            rec.apply_core(&job);
            rec.status = "Delivered".to_string();
            rec.last_error = None;
        }
        Err(CarrierError::SeamNotConfigured { .. }) => {
            let _ = job.transition(MessageState::Failed);
            rec.apply_core(&job);
            rec.status = STATUS_BLOCKED.to_string();
            rec.last_error = Some(
                "carrier adapter credential seam not configured; job blocked, not sent"
                    .to_string(),
            );
        }
        Err(e) => {
            let _ = job.transition(MessageState::Failed);
            rec.apply_core(&job);
            rec.status = "Failed".to_string();
            rec.last_error = Some(e.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Messaging</title></head>
<body>
<h1>Interstitium Messaging</h1>
<p>Business SMS/MMS on suite numbers, threaded conversations, team
messaging channels, presence + status derived from phone / meeting /
calendar signals actually received, shared SMS team inboxes over
suite numbers, and SMS automation (a template library, auto-replies,
after-hours rules and scheduled sends) whose every send passes
through the same carrier seam. An Interstitium Labs product. The carrier SMS leg
is partner-gated at the adapter seam and US business texting is
registration-gated (A2P 10DLC); a message is Delivered only on a
carrier adapter confirmation, never on submission alone.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct AssignNumberRequest {
    did: String,
    tenant: String,
    carrier: String,
    kind: String,
    #[serde(default)]
    assignee: Option<String>,
    #[serde(default)]
    fax_capable: Option<bool>,
    #[serde(default)]
    cnam: Option<String>,
    #[serde(default)]
    rate_center: Option<String>,
}

fn assign_number(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AssignNumberRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let carrier = match parse_carrier(&req.carrier) {
        Some(c) => c,
        None => return typed_response(400, "bad_carrier", "unknown carrier"),
    };
    let kind = match parse_kind(&req.kind) {
        Some(k) => k,
        None => return typed_response(400, "bad_kind", "kind must be Voice or Fax"),
    };
    let mut number = Number::new(req.did.clone(), req.tenant.clone(), carrier, kind);
    number.assignee_user_id = req.assignee.clone();
    if let Some(fc) = req.fax_capable {
        number.fax_capable = fc;
    }
    number.cnam = req.cnam.clone();
    number.rate_center = req.rate_center.clone();
    let record = NumberRecord::from_number(&number);
    let result = store.mutate(|s| {
        let mut reg = s.registry();
        reg.assign(number)
            .map_err(|e| PlatformError::new(409, e.to_string()))?;
        s.numbers.push(record.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, number_json(&record)),
        Err(_) => {
            let reg = store.read(|s| s.registry());
            if reg.resolve(&req.did).is_some() {
                carrier_error_response(&CarrierError::DuplicateDid { did: req.did.clone() })
            } else {
                typed_response(500, "internal", "assign failed")
            }
        }
    }
}

fn number_json(rec: &NumberRecord) -> Value {
    json!({
        "did": rec.did,
        "tenant_id": rec.tenant_id,
        "assignee_user_id": rec.assignee_user_id,
        "carrier": rec.carrier,
        "kind": rec.kind,
        "fax_capable": rec.fax_capable,
        "cnam": rec.cnam,
        "rate_center": rec.rate_center,
        "e911_status": rec.e911_status,
        "attestation_profile": rec.attestation_profile,
    })
}

/// Validate an outbound sender DID: registry resolve, tenant ownership,
/// then the attestation guard on the DID's home carrier. Unlike fax
/// there is NO fax_capable gate — one number carries voice + text
/// (CM-11), so Voice and Fax DIDs alike may send.
fn validate_sender(store: &Shared, tenant: &str, from_did: &str) -> Result<Carrier, Response> {
    store.read(|s| {
        let reg = s.registry();
        match reg.resolve(from_did) {
            None => match attest(from_did, Carrier::Telnyx, &reg) {
                Err(e) => Err(carrier_error_response(&e)),
                Ok(_) => Err(carrier_error_response(&CarrierError::NumberNotFound {
                    did: from_did.to_string(),
                })),
            },
            Some(n) if n.tenant_id != tenant => Err(carrier_error_response(
                &CarrierError::TenantMismatch { did: from_did.to_string() },
            )),
            Some(n) => match attest(from_did, n.carrier, &reg) {
                Ok(_) => Ok(n.carrier),
                Err(e) => Err(carrier_error_response(&e)),
            },
        }
    })
}

/// Validate an inbound receiving DID: must resolve tenant-scoped.
fn validate_receiver(store: &Shared, tenant: &str, to_did: &str) -> Result<(), Response> {
    store.read(|s| {
        let reg = s.registry();
        match reg.resolve(to_did) {
            None => Err(carrier_error_response(&CarrierError::NumberNotFound {
                did: to_did.to_string(),
            })),
            Some(n) if n.tenant_id != tenant => Err(carrier_error_response(
                &CarrierError::TenantMismatch { did: to_did.to_string() },
            )),
            Some(_) => Ok(()),
        }
    })
}

#[derive(Deserialize)]
struct SendMessageRequest {
    from_did: String,
    to: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    media_refs: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn submit_message(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: SendMessageRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.to.trim().is_empty() {
        return typed_response(400, "bad_request", "a destination number is required");
    }
    if req.body.trim().is_empty() && req.media_refs.is_empty() {
        return typed_response(
            400,
            "bad_request",
            "a message body or at least one media reference is required",
        );
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let home_carrier = match validate_sender(store, &tenant, &req.from_did) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mut rec = MessageRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        direction: "outbound".to_string(),
        from: req.from_did.clone(),
        to: req.to.clone(),
        body: req.body.clone(),
        media_refs: req.media_refs.clone(),
        segments: estimate_segments(&req.body),
        core_state: "Queued".to_string(),
        status: "Queued".to_string(),
        carrier: None,
        conversation_id: conversation_id(&tenant, &req.from_did, &req.to),
        last_error: None,
        created_at: now_unix(),
    };
    attempt_send(&mut rec, config.adapter.as_ref(), home_carrier);
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.messages.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_message(store: &Shared, config: &MessagingConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant_filter = query_param(&request.query, "tenant");
    store.read(|s| match s.messages.iter().find(|m| m.id == id) {
        Some(msg) => {
            if let Some(t) = &tenant_filter {
                if &msg.tenant_id != t {
                    // Tenant isolation: do not leak existence across tenants.
                    return typed_response(404, "message_not_found", "message not found");
                }
            }
            Response::json(200, msg.json())
        }
        None => typed_response(404, "message_not_found", "message not found"),
    })
}

fn list_messages(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let msgs: Vec<Value> =
            s.messages.iter().filter(|m| m.tenant_id == tenant).map(|m| m.json()).collect();
        Response::json(200, json!(msgs))
    })
}

#[derive(Deserialize)]
struct InboundMessageRequest {
    /// Receiving DID (ours).
    to: String,
    /// Remote party (theirs).
    from: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    media_refs: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn inbound_message(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: InboundMessageRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.from.trim().is_empty() {
        return typed_response(400, "bad_request", "a sender (from) is required");
    }
    if req.body.trim().is_empty() && req.media_refs.is_empty() {
        return typed_response(
            400,
            "bad_request",
            "a message body or at least one media reference is required",
        );
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    if let Err(resp) = validate_receiver(store, &tenant, &req.to) {
        return resp;
    }
    let rec = MessageRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        direction: "inbound".to_string(),
        from: req.from.clone(),
        to: req.to.clone(),
        body: req.body.clone(),
        media_refs: req.media_refs.clone(),
        segments: estimate_segments(&req.body),
        core_state: "Queued".to_string(),
        status: STATUS_RECEIVED.to_string(),
        carrier: None,
        conversation_id: conversation_id(&tenant, &req.to, &req.from),
        last_error: None,
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.messages.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------

fn list_conversations(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let mut convs: Vec<Value> = Vec::new();
        for m in s.messages.iter().filter(|m| m.tenant_id == tenant) {
            if convs.iter().any(|c| c["id"] == m.conversation_id) {
                continue;
            }
            let count =
                s.messages.iter().filter(|x| x.conversation_id == m.conversation_id).count();
            convs.push(json!({
                "id": m.conversation_id,
                "tenant_id": m.tenant_id,
                "local_did": m.local_did(),
                "remote_party": m.remote_party(),
                "message_count": count,
            }));
        }
        Response::json(200, json!(convs))
    })
}

fn conversation_messages(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let msgs: Vec<Value> = s
            .messages
            .iter()
            .filter(|m| m.tenant_id == tenant && m.conversation_id == id)
            .map(|m| m.json())
            .collect();
        if msgs.is_empty() {
            // 404, not 403: another tenant's conversation must not be
            // distinguishable from one that does not exist.
            return typed_response(404, "conversation_not_found", "conversation not found");
        }
        Response::json(200, json!(msgs))
    })
}

// ---------------------------------------------------------------------------
// Team messaging channels (CM-13 slice: team spaces + channel messages)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateChannelRequest {
    name: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_channel(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateChannelRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a channel name is required");
    }
    let rec = ChannelRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string()),
        name: req.name.clone(),
        members: req.members.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.channels.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_channels(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let chans: Vec<Value> =
            s.channels.iter().filter(|c| c.tenant_id == tenant).map(|c| c.json()).collect();
        Response::json(200, json!(chans))
    })
}

#[derive(Deserialize)]
struct PostChannelMessageRequest {
    sender: String,
    body: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn post_channel_message(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    channel_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PostChannelMessageRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.body.trim().is_empty() {
        return typed_response(400, "bad_request", "a message body is required");
    }
    if req.sender.trim().is_empty() {
        return typed_response(400, "bad_request", "a sender is required");
    }
    let channel = store.read(|s| s.channels.iter().find(|c| c.id == channel_id).cloned());
    let channel = match channel {
        Some(c) => c,
        None => return typed_response(404, "channel_not_found", "channel not found"),
    };
    if let Some(t) = &req.tenant {
        if t != &channel.tenant_id {
            // Tenant isolation: 404, not 403 (existence is not leaked).
            return typed_response(404, "channel_not_found", "channel not found");
        }
    }
    let rec = ChannelMessageRecord {
        id: Uuid::new_v4().to_string(),
        channel_id: channel.id.clone(),
        tenant_id: channel.tenant_id.clone(),
        sender: req.sender.clone(),
        body: req.body.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.channel_messages.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_channel_messages(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    channel_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant_filter = query_param(&request.query, "tenant");
    store.read(|s| {
        let channel = match s.channels.iter().find(|c| c.id == channel_id) {
            Some(c) => c,
            None => return typed_response(404, "channel_not_found", "channel not found"),
        };
        if let Some(t) = &tenant_filter {
            if t != &channel.tenant_id {
                return typed_response(404, "channel_not_found", "channel not found");
            }
        }
        let msgs: Vec<Value> = s
            .channel_messages
            .iter()
            .filter(|m| m.channel_id == channel_id)
            .map(|m| m.json())
            .collect();
        Response::json(200, json!(msgs))
    })
}

// ---------------------------------------------------------------------------
// Presence + status (CM-14, Lane L-42)
// ---------------------------------------------------------------------------

/// A presence signal is fresh for this long after it was observed.
/// Older signals are reported stale and ignored by the derivation —
/// presence is never extrapolated indefinitely from an old feed event.
pub const PRESENCE_SIGNAL_TTL_SECS: i64 = 900;

/// Canonical presence sources (the three feeds CM-14 names).
pub fn parse_presence_source(s: &str) -> Option<&'static str> {
    match s {
        "phone" => Some("phone"),
        "meeting" => Some("meeting"),
        "calendar" => Some("calendar"),
        _ => None,
    }
}

/// Canonical signal states per source; anything else is a typed 400.
pub fn parse_signal_state(source: &str, s: &str) -> Option<&'static str> {
    match (source, s) {
        ("phone", "Available") | ("phone", "available") => Some("Available"),
        ("phone", "OnCall") | ("phone", "on_call") => Some("OnCall"),
        ("phone", "Offline") | ("phone", "offline") => Some("Offline"),
        ("meeting", "InMeeting") | ("meeting", "in_meeting") => Some("InMeeting"),
        ("meeting", "NotInMeeting") | ("meeting", "not_in_meeting") => Some("NotInMeeting"),
        ("calendar", "Free") | ("calendar", "free") => Some("Free"),
        ("calendar", "Busy") | ("calendar", "busy") => Some("Busy"),
        ("calendar", "Tentative") | ("calendar", "tentative") => Some("Tentative"),
        ("calendar", "OutOfOffice") | ("calendar", "out_of_office") => Some("OutOfOffice"),
        _ => None,
    }
}

/// Canonical manual statuses a user may set for themselves.
pub fn parse_manual_status(s: &str) -> Option<&'static str> {
    match s {
        "Available" | "available" => Some("Available"),
        "Busy" | "busy" => Some("Busy"),
        "DoNotDisturb" | "do_not_disturb" => Some("DoNotDisturb"),
        "Away" | "away" => Some("Away"),
        "Offline" | "offline" => Some("Offline"),
        _ => None,
    }
}

fn signal_fresh(observed_at: Option<i64>, now: i64) -> bool {
    match observed_at {
        Some(t) => now - t <= PRESENCE_SIGNAL_TTL_SECS,
        None => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceRecord {
    pub tenant_id: String,
    pub user_id: String,
    #[serde(default)]
    pub manual_status: Option<String>,
    #[serde(default)]
    pub custom_status_message: Option<String>,
    #[serde(default)]
    pub custom_status_clear_at: Option<i64>,
    #[serde(default)]
    pub phone_state: Option<String>,
    #[serde(default)]
    pub phone_observed_at: Option<i64>,
    #[serde(default)]
    pub meeting_state: Option<String>,
    #[serde(default)]
    pub meeting_observed_at: Option<i64>,
    #[serde(default)]
    pub calendar_state: Option<String>,
    #[serde(default)]
    pub calendar_observed_at: Option<i64>,
    pub updated_at: i64,
}

impl PresenceRecord {
    fn new(tenant_id: &str, user_id: &str) -> PresenceRecord {
        PresenceRecord {
            tenant_id: tenant_id.to_string(),
            user_id: user_id.to_string(),
            manual_status: None,
            custom_status_message: None,
            custom_status_clear_at: None,
            phone_state: None,
            phone_observed_at: None,
            meeting_state: None,
            meeting_observed_at: None,
            calendar_state: None,
            calendar_observed_at: None,
            updated_at: now_unix(),
        }
    }

    /// The custom status message as it stands at `now`: a message whose
    /// clear-at time has passed is expired and reported as absent.
    pub fn effective_custom_status(&self, now: i64) -> Option<&str> {
        match self.custom_status_clear_at {
            Some(t) if t <= now => None,
            _ => self.custom_status_message.as_deref(),
        }
    }

    fn signal_json(&self, source: &str, now: i64) -> Value {
        let (state, observed) = match source {
            "phone" => (&self.phone_state, self.phone_observed_at),
            "meeting" => (&self.meeting_state, self.meeting_observed_at),
            _ => (&self.calendar_state, self.calendar_observed_at),
        };
        json!({
            "state": state,
            "observed_at": observed,
            "stale": state.is_some() && !signal_fresh(observed, now),
        })
    }

    fn json_at(&self, now: i64) -> Value {
        let (availability, source) = effective_presence(self, now);
        json!({
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "effective_availability": availability,
            "effective_source": source,
            "manual_status": self.manual_status,
            "custom_status_message": self.effective_custom_status(now),
            "custom_status_clear_at": self.custom_status_clear_at,
            "signals": {
                "phone": self.signal_json("phone", now),
                "meeting": self.signal_json("meeting", now),
                "calendar": self.signal_json("calendar", now),
            },
            "updated_at": self.updated_at,
        })
    }

    fn json(&self) -> Value {
        self.json_at(now_unix())
    }
}

/// The CM-14 derivation: ONE effective availability from the fresh
/// signals + manual status. Precedence (first match wins), documented
/// here so clients never re-derive it differently:
/// 1. phone `OnCall` — an actual call outranks everything;
/// 2. calendar `OutOfOffice`;
/// 3. meeting `InMeeting`;
/// 4. calendar `Busy`;
/// 5. the user's manual status (incl. `DoNotDisturb`, `Away`);
/// 6. calendar `Tentative` (weaker than a deliberate manual status);
/// 7. any fresh "free" signal (phone `Available`, calendar `Free`,
///    meeting `NotInMeeting`) -> `Available`;
/// 8. phone `Offline`;
/// 9. otherwise `Unknown` — never a guessed `Available`.
/// Returns (availability, winning source: phone|meeting|calendar|
/// manual|none).
pub fn effective_presence(rec: &PresenceRecord, now: i64) -> (&'static str, &'static str) {
    let phone = if signal_fresh(rec.phone_observed_at, now) {
        rec.phone_state.as_deref()
    } else {
        None
    };
    let meeting = if signal_fresh(rec.meeting_observed_at, now) {
        rec.meeting_state.as_deref()
    } else {
        None
    };
    let calendar = if signal_fresh(rec.calendar_observed_at, now) {
        rec.calendar_state.as_deref()
    } else {
        None
    };
    if phone == Some("OnCall") {
        return ("OnCall", "phone");
    }
    if calendar == Some("OutOfOffice") {
        return ("OutOfOffice", "calendar");
    }
    if meeting == Some("InMeeting") {
        return ("InMeeting", "meeting");
    }
    if calendar == Some("Busy") {
        return ("Busy", "calendar");
    }
    if let Some(m) = rec.manual_status.as_deref() {
        let avail = match m {
            "Available" => "Available",
            "Busy" => "Busy",
            "DoNotDisturb" => "DoNotDisturb",
            "Away" => "Away",
            "Offline" => "Offline",
            _ => "Unknown",
        };
        if avail != "Unknown" {
            return (avail, "manual");
        }
    }
    if calendar == Some("Tentative") {
        return ("Tentative", "calendar");
    }
    if phone == Some("Available") {
        return ("Available", "phone");
    }
    if calendar == Some("Free") {
        return ("Available", "calendar");
    }
    if meeting == Some("NotInMeeting") {
        return ("Available", "meeting");
    }
    if phone == Some("Offline") {
        return ("Offline", "phone");
    }
    ("Unknown", "none")
}

#[derive(Deserialize)]
struct PresenceSignalRequest {
    source: String,
    state: String,
    #[serde(default)]
    observed_at: Option<i64>,
    #[serde(default)]
    tenant: Option<String>,
}

fn post_presence_signal(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    user_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PresenceSignalRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let source = match parse_presence_source(&req.source) {
        Some(s) => s,
        None => {
            return typed_response(
                400,
                "bad_presence_source",
                "source must be phone, meeting, or calendar",
            )
        }
    };
    let state = match parse_signal_state(source, &req.state) {
        Some(s) => s,
        None => {
            return typed_response(
                400,
                "bad_presence_state",
                "state is not a valid state for that presence source",
            )
        }
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let observed = req.observed_at.unwrap_or_else(now_unix);
    let result = store.mutate(|s| {
        let rec = match s
            .presences
            .iter_mut()
            .find(|p| p.tenant_id == tenant && p.user_id == user_id)
        {
            Some(r) => r,
            None => {
                s.presences.push(PresenceRecord::new(&tenant, user_id));
                s.presences.last_mut().unwrap()
            }
        };
        match source {
            "phone" => {
                rec.phone_state = Some(state.to_string());
                rec.phone_observed_at = Some(observed);
            }
            "meeting" => {
                rec.meeting_state = Some(state.to_string());
                rec.meeting_observed_at = Some(observed);
            }
            _ => {
                rec.calendar_state = Some(state.to_string());
                rec.calendar_observed_at = Some(observed);
            }
        }
        rec.updated_at = now_unix();
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct PresenceStatusRequest {
    #[serde(default)]
    manual_status: Option<String>,
    #[serde(default)]
    clear_manual_status: bool,
    #[serde(default)]
    custom_status_message: Option<String>,
    #[serde(default)]
    custom_status_clear_at: Option<i64>,
    #[serde(default)]
    clear_custom_status: bool,
    #[serde(default)]
    tenant: Option<String>,
}

fn post_presence_status(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    user_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PresenceStatusRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let manual = match &req.manual_status {
        Some(m) => match parse_manual_status(m) {
            Some(c) => Some(c.to_string()),
            None => {
                return typed_response(
                    400,
                    "bad_manual_status",
                    "manual_status must be Available, Busy, DoNotDisturb, Away, or Offline",
                )
            }
        },
        None => None,
    };
    if let Some(msg) = &req.custom_status_message {
        if msg.trim().is_empty() {
            return typed_response(
                400,
                "bad_request",
                "a custom status message must not be empty (use clear_custom_status to clear)",
            );
        }
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let clear_manual = req.clear_manual_status;
    let clear_custom = req.clear_custom_status;
    let result = store.mutate(|s| {
        let rec = match s
            .presences
            .iter_mut()
            .find(|p| p.tenant_id == tenant && p.user_id == user_id)
        {
            Some(r) => r,
            None => {
                s.presences.push(PresenceRecord::new(&tenant, user_id));
                s.presences.last_mut().unwrap()
            }
        };
        if clear_manual {
            rec.manual_status = None;
        } else if let Some(m) = manual {
            rec.manual_status = Some(m);
        }
        if clear_custom {
            rec.custom_status_message = None;
            rec.custom_status_clear_at = None;
        } else if let Some(msg) = &req.custom_status_message {
            rec.custom_status_message = Some(msg.clone());
            rec.custom_status_clear_at = req.custom_status_clear_at;
        } else if req.custom_status_clear_at.is_some() {
            rec.custom_status_clear_at = req.custom_status_clear_at;
        }
        rec.updated_at = now_unix();
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_presence(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    user_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        match s
            .presences
            .iter()
            .find(|p| p.tenant_id == tenant && p.user_id == user_id)
        {
            Some(rec) => Response::json(200, rec.json()),
            // 404, not a fabricated record: a user this tenant has never
            // seen has no presence here, and another tenant's record
            // must not be distinguishable from that.
            None => typed_response(404, "presence_not_found", "presence not found"),
        }
    })
}

fn list_presence(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let recs: Vec<Value> = s
            .presences
            .iter()
            .filter(|p| p.tenant_id == tenant)
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(recs))
    })
}

// ---------------------------------------------------------------------------
// Shared SMS inbox (CM-15, Lane L-42)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamInboxRecord {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    pub created_at: i64,
}

impl TeamInboxRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "name": self.name,
            "members": self.members,
            "created_at": self.created_at,
        })
    }
}

/// Work state for one conversation in one inbox. Default (no record)
/// is `Open` / unassigned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxWorkRecord {
    pub inbox_id: String,
    pub conversation_id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub assignee: Option<String>,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl InboxWorkRecord {
    fn json(&self) -> Value {
        json!({
            "inbox_id": self.inbox_id,
            "conversation_id": self.conversation_id,
            "assignee": self.assignee,
            "status": self.status,
            "updated_at": self.updated_at,
        })
    }
}

/// An internal team note on an inbox conversation. Internal only:
/// notes are never routed to the carrier seam or the remote party.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxNoteRecord {
    pub id: String,
    pub inbox_id: String,
    pub conversation_id: String,
    pub tenant_id: String,
    pub author: String,
    pub body: String,
    pub created_at: i64,
}

impl InboxNoteRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "inbox_id": self.inbox_id,
            "conversation_id": self.conversation_id,
            "author": self.author,
            "body": self.body,
            "created_at": self.created_at,
        })
    }
}

/// The CM-15 work state machine. Legal moves:
/// Open -> Assigned (via assign only), Assigned -> InProgress |
/// Open (unassign), InProgress -> Resolved | Assigned (reassign keeps
/// working) | Open (unassign), Resolved -> Open (reopen).
/// Anything else is a 409 `illegal_transition`.
pub fn inbox_transition_legal(current: &str, target: &str) -> bool {
    matches!(
        (current, target),
        ("Open", "Assigned")
            | ("Assigned", "InProgress")
            | ("Assigned", "Open")
            | ("InProgress", "Resolved")
            | ("InProgress", "Assigned")
            | ("InProgress", "Open")
            | ("Resolved", "Open")
    )
}

pub fn parse_inbox_status(s: &str) -> Option<&'static str> {
    match s {
        "Open" | "open" => Some("Open"),
        "Assigned" | "assigned" => Some("Assigned"),
        "InProgress" | "in_progress" => Some("InProgress"),
        "Resolved" | "resolved" => Some("Resolved"),
        _ => None,
    }
}

/// Find an inbox tenant-scoped; cross-tenant is 404 (no leakage).
fn find_inbox(s: &Store, tenant: &str, inbox_id: &str) -> Option<TeamInboxRecord> {
    s.inboxes
        .iter()
        .find(|i| i.id == inbox_id && i.tenant_id == tenant)
        .cloned()
}

/// Does `conversation_id` name a real conversation of `tenant` whose
/// local DID is the inbox's DID? This is the membership test that keeps
/// one inbox from ever surfacing another number's — or a personal
/// number's — conversations.
fn inbox_conversation(s: &Store, tenant: &str, inbox: &TeamInboxRecord, conversation_id: &str) -> bool {
    s.messages.iter().any(|m| {
        m.tenant_id == tenant && m.conversation_id == conversation_id && m.local_did() == inbox.did
    })
}

#[derive(Deserialize)]
struct CreateInboxRequest {
    did: String,
    name: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_inbox(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateInboxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "an inbox name is required");
    }
    if req.members.is_empty() {
        return typed_response(
            400,
            "bad_request",
            "a shared inbox needs at least one team member",
        );
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    // Registry validation, tenant-scoped (same discipline as inbound).
    let number = store.read(|s| {
        let reg = s.registry();
        reg.resolve(&req.did).cloned()
    });
    let number = match number {
        None => {
            return typed_response(404, "number_not_found", "number not in the registry");
        }
        Some(n) if n.tenant_id != tenant => {
            return typed_response(403, "tenant_mismatch", "number belongs to another tenant");
        }
        Some(n) => n,
    };
    // No personal-inbox leakage: a personally assigned DID stays
    // personal. Sharing it would expose one person's inbox to a team.
    if number.assignee_user_id.is_some() {
        return typed_response(
            409,
            "personal_number",
            "this number is personally assigned; a shared inbox over it would leak a personal inbox",
        );
    }
    let rec = TeamInboxRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        did: req.did.clone(),
        name: req.name.clone(),
        members: req.members.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        if s.inboxes
            .iter()
            .any(|i| i.tenant_id == tenant && i.did == req.did)
        {
            return Err(PlatformError::new(409, "duplicate inbox"));
        }
        s.inboxes.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(_) => typed_response(
            409,
            "duplicate_inbox",
            "this tenant already has a shared inbox for that number",
        ),
    }
}

fn list_inboxes(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let boxes: Vec<Value> = s
            .inboxes
            .iter()
            .filter(|i| i.tenant_id == tenant)
            .map(|i| i.json())
            .collect();
        Response::json(200, json!(boxes))
    })
}

fn get_inbox(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    inbox_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| match find_inbox(s, &tenant, inbox_id) {
        Some(i) => Response::json(200, i.json()),
        None => typed_response(404, "inbox_not_found", "inbox not found"),
    })
}

fn inbox_conversations(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    inbox_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let inbox = match find_inbox(s, &tenant, inbox_id) {
            Some(i) => i,
            None => return typed_response(404, "inbox_not_found", "inbox not found"),
        };
        let mut out: Vec<Value> = Vec::new();
        for m in s
            .messages
            .iter()
            .filter(|m| m.tenant_id == tenant && m.local_did() == inbox.did)
        {
            if out.iter().any(|c| c["id"] == m.conversation_id) {
                continue;
            }
            let count = s
                .messages
                .iter()
                .filter(|x| x.conversation_id == m.conversation_id)
                .count();
            let work = s
                .inbox_work
                .iter()
                .find(|w| w.inbox_id == inbox.id && w.conversation_id == m.conversation_id);
            let notes: Vec<Value> = s
                .inbox_notes
                .iter()
                .filter(|n| n.inbox_id == inbox.id && n.conversation_id == m.conversation_id)
                .map(|n| n.json())
                .collect();
            out.push(json!({
                "id": m.conversation_id,
                "tenant_id": m.tenant_id,
                "inbox_id": inbox.id,
                "local_did": m.local_did(),
                "remote_party": m.remote_party(),
                "message_count": count,
                "work": match work {
                    Some(w) => w.json(),
                    None => json!({
                        "inbox_id": inbox.id,
                        "conversation_id": m.conversation_id,
                        "assignee": null,
                        "status": "Open",
                        "updated_at": null,
                    }),
                },
                "notes": notes,
            }));
        }
        Response::json(200, json!(out))
    })
}

/// Shared pre-checks for the per-conversation inbox actions: inbox
/// exists tenant-scoped, conversation belongs to this inbox's DID,
/// actor (when named) is a team member. Errors are the typed responses
/// the handlers return directly.
fn inbox_action_gate(
    s: &Store,
    tenant: &str,
    inbox_id: &str,
    conversation_id: &str,
    actor: Option<&str>,
) -> Result<TeamInboxRecord, Response> {
    let inbox = match find_inbox(s, tenant, inbox_id) {
        Some(i) => i,
        None => return Err(typed_response(404, "inbox_not_found", "inbox not found")),
    };
    if !inbox_conversation(s, tenant, &inbox, conversation_id) {
        return Err(typed_response(
            404,
            "conversation_not_found",
            "conversation not found in this inbox",
        ));
    }
    if let Some(a) = actor {
        if !inbox.members.iter().any(|m| m == a) {
            return Err(typed_response(
                403,
                "not_inbox_member",
                "only a member of this inbox's team may work its conversations",
            ));
        }
    }
    Ok(inbox)
}

fn current_work_status(s: &Store, inbox_id: &str, conversation_id: &str) -> String {
    s.inbox_work
        .iter()
        .find(|w| w.inbox_id == inbox_id && w.conversation_id == conversation_id)
        .map(|w| w.status.clone())
        .unwrap_or_else(|| "Open".to_string())
}

/// Upsert the work record for (inbox, conversation) inside a mutate.
fn upsert_work(
    s: &mut Store,
    tenant: &str,
    inbox_id: &str,
    conversation_id: &str,
    assignee: Option<Option<String>>,
    status: &str,
) {
    let now = now_unix();
    match s
        .inbox_work
        .iter_mut()
        .find(|w| w.inbox_id == inbox_id && w.conversation_id == conversation_id)
    {
        Some(w) => {
            if let Some(a) = assignee {
                w.assignee = a;
            }
            w.status = status.to_string();
            w.updated_at = now;
        }
        None => s.inbox_work.push(InboxWorkRecord {
            inbox_id: inbox_id.to_string(),
            conversation_id: conversation_id.to_string(),
            tenant_id: tenant.to_string(),
            assignee: assignee.flatten(),
            status: status.to_string(),
            created_at: now,
            updated_at: now,
        }),
    }
}

#[derive(Deserialize)]
struct AssignConversationRequest {
    assignee: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn assign_conversation(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    inbox_id: &str,
    conversation_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AssignConversationRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.assignee.trim().is_empty() {
        return typed_response(400, "bad_request", "an assignee is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    // Membership gate happens in the read check, before any mutation.
    let gate = store.read(|s| {
        inbox_action_gate(s, &tenant, inbox_id, conversation_id, Some(&req.assignee))
            .map(|_| current_work_status(s, inbox_id, conversation_id))
    });
    let current = match gate {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // Reassignment while InProgress keeps the work InProgress; from
    // Open/Assigned the conversation becomes Assigned. A Resolved
    // conversation must be reopened first.
    let target = if current == "InProgress" { "InProgress" } else { "Assigned" };
    if current != target && !inbox_transition_legal(&current, target) {
        return typed_response(
            409,
            "illegal_transition",
            "a resolved conversation must be reopened before it can be assigned",
        );
    }
    let assignee = req.assignee.clone();
    let result = store.mutate(|s| {
        upsert_work(
            s,
            &tenant,
            inbox_id,
            conversation_id,
            Some(Some(assignee)),
            target,
        );
        Ok(())
    });
    match result {
        Ok(()) => store.read(|s| {
            let w = s
                .inbox_work
                .iter()
                .find(|w| w.inbox_id == inbox_id && w.conversation_id == conversation_id)
                .unwrap();
            Response::json(200, w.json())
        }),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct ConversationStatusRequest {
    status: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn set_conversation_status(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    inbox_id: &str,
    conversation_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ConversationStatusRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let target = match parse_inbox_status(&req.status) {
        Some(t) => t,
        None => {
            return typed_response(
                400,
                "bad_inbox_status",
                "status must be Open, Assigned, InProgress, or Resolved",
            )
        }
    };
    if target == "Assigned" {
        return typed_response(
            400,
            "bad_request",
            "use the assign endpoint to assign a conversation",
        );
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let gate = store.read(|s| {
        inbox_action_gate(s, &tenant, inbox_id, conversation_id, None)
            .map(|_| current_work_status(s, inbox_id, conversation_id))
    });
    let current = match gate {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if current != target && !inbox_transition_legal(&current, target) {
        return typed_response(
            409,
            "illegal_transition",
            "that work-status move is not legal from the current status",
        );
    }
    let result = store.mutate(|s| {
        // Moving to Open is unassign/reopen: the assignee is cleared.
        let assignee = if target == "Open" { Some(None) } else { None };
        upsert_work(s, &tenant, inbox_id, conversation_id, assignee, target);
        Ok(())
    });
    match result {
        Ok(()) => store.read(|s| {
            let w = s
                .inbox_work
                .iter()
                .find(|w| w.inbox_id == inbox_id && w.conversation_id == conversation_id)
                .unwrap();
            Response::json(200, w.json())
        }),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AddInboxNoteRequest {
    author: String,
    body: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn add_inbox_note(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    inbox_id: &str,
    conversation_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AddInboxNoteRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.body.trim().is_empty() {
        return typed_response(400, "bad_request", "a note body is required");
    }
    if req.author.trim().is_empty() {
        return typed_response(400, "bad_request", "a note author is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let gate = store.read(|s| inbox_action_gate(s, &tenant, inbox_id, conversation_id, Some(&req.author)));
    if let Err(resp) = gate {
        return resp;
    }
    let rec = InboxNoteRecord {
        id: Uuid::new_v4().to_string(),
        inbox_id: inbox_id.to_string(),
        conversation_id: conversation_id.to_string(),
        tenant_id: tenant.clone(),
        author: req.author.clone(),
        body: req.body.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.inbox_notes.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// SMS automation (CM-12, Lane L-53)
// ---------------------------------------------------------------------------

/// Default per-conversation auto-reply cooldown (seconds) when a rule
/// does not set one: at most one auto-reply per conversation per hour,
/// so two automated parties cannot ping-pong through this service.
pub const DEFAULT_AUTO_REPLY_COOLDOWN_SECS: i64 = 3600;

fn default_cooldown() -> i64 {
    DEFAULT_AUTO_REPLY_COOLDOWN_SECS
}

// --- Template library -------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageTemplateRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// Body text with `{placeholder}` variables.
    pub body: String,
    /// Free-form category (e.g. "appointment-confirmation").
    #[serde(default)]
    pub category: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl MessageTemplateRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "body": self.body,
            "category": self.category,
            "placeholders": extract_placeholders(&self.body),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// A template render failure. Rendering is a pure function and a
/// missing variable is ALWAYS one of these typed errors — never a
/// silent blank substitution.
#[derive(Debug, Clone, PartialEq)]
pub enum TemplateRenderError {
    MissingVariable(String),
    TemplateNotFound(String),
    UnclosedPlaceholder,
    EmptyPlaceholder,
}

impl std::fmt::Display for TemplateRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TemplateRenderError::MissingVariable(name) => {
                write!(f, "missing template variable: {name}")
            }
            TemplateRenderError::TemplateNotFound(id) => {
                write!(f, "message template not found: {id}")
            }
            TemplateRenderError::UnclosedPlaceholder => {
                write!(f, "template contains an unclosed placeholder")
            }
            TemplateRenderError::EmptyPlaceholder => {
                write!(f, "template contains an empty placeholder")
            }
        }
    }
}

impl std::error::Error for TemplateRenderError {}

fn render_error_code(err: &TemplateRenderError) -> &'static str {
    match err {
        TemplateRenderError::MissingVariable(_) => "missing_variable",
        TemplateRenderError::TemplateNotFound(_) => "template_not_found",
        TemplateRenderError::UnclosedPlaceholder => "unclosed_placeholder",
        TemplateRenderError::EmptyPlaceholder => "empty_placeholder",
    }
}

fn render_error_response(err: &TemplateRenderError) -> Response {
    let status = match err {
        TemplateRenderError::TemplateNotFound(_) => 409,
        _ => 400,
    };
    typed_response(status, render_error_code(err), &err.to_string())
}

fn valid_placeholder_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// Placeholder names in `body`, in order of first appearance. A
/// `{...}` group whose contents are not a valid placeholder name is
/// literal text, not a placeholder.
pub fn extract_placeholders(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '}' {
                j += 1;
            }
            if j >= chars.len() {
                break;
            }
            let raw: String = chars[i + 1..j].iter().collect();
            let name = raw.trim();
            if valid_placeholder_name(name) && !out.iter().any(|n| n == name) {
                out.push(name.to_string());
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Render a template body against `variables` — a pure function.
/// `{name}` is replaced by `variables[name]`; a valid placeholder with
/// no supplied variable is [`TemplateRenderError::MissingVariable`],
/// an unclosed `{` is `UnclosedPlaceholder`, and `{}` / `{ }` is
/// `EmptyPlaceholder`. A `{...}` group that is not a valid placeholder
/// name (spaces, punctuation) is literal text and passes through.
pub fn render_template(
    body: &str,
    variables: &BTreeMap<String, String>,
) -> Result<String, TemplateRenderError> {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '}' {
                j += 1;
            }
            if j >= chars.len() {
                return Err(TemplateRenderError::UnclosedPlaceholder);
            }
            let raw: String = chars[i + 1..j].iter().collect();
            let name = raw.trim();
            if name.is_empty() {
                return Err(TemplateRenderError::EmptyPlaceholder);
            }
            if valid_placeholder_name(name) {
                match variables.get(name) {
                    Some(v) => out.push_str(v),
                    None => {
                        return Err(TemplateRenderError::MissingVariable(
                            name.to_string(),
                        ))
                    }
                }
            } else {
                out.push('{');
                out.push_str(&raw);
                out.push('}');
            }
            i = j + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn find_template<'a>(s: &'a Store, tenant: &str, id: &str) -> Option<&'a MessageTemplateRecord> {
    s.templates
        .iter()
        .find(|t| t.id == id && t.tenant_id == tenant)
}

// --- Keyword triggers -------------------------------------------------------

/// How an auto-reply rule's trigger keyword matches an inbound body.
///
/// Case rules (stated once, applied uniformly): every class compares
/// case-insensitively via Unicode lowercase. `Exact` and `Prefix`
/// compare against the body TRIMMED of surrounding whitespace;
/// `Contains` searches the body untrimmed. `Any` matches every body,
/// including an empty (media-only) one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum KeywordMatch {
    Any,
    Exact { keyword: String },
    Prefix { keyword: String },
    Contains { keyword: String },
}

impl KeywordMatch {
    fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn keyword(&self) -> Option<&str> {
        match self {
            KeywordMatch::Any => None,
            KeywordMatch::Exact { keyword }
            | KeywordMatch::Prefix { keyword }
            | KeywordMatch::Contains { keyword } => Some(keyword),
        }
    }

    pub fn matches(&self, body: &str) -> bool {
        match self {
            KeywordMatch::Any => true,
            KeywordMatch::Exact { keyword } => {
                body.trim().to_lowercase() == keyword.trim().to_lowercase()
            }
            KeywordMatch::Prefix { keyword } => body
                .trim()
                .to_lowercase()
                .starts_with(&keyword.trim().to_lowercase()),
            KeywordMatch::Contains { keyword } => {
                body.to_lowercase().contains(&keyword.to_lowercase())
            }
        }
    }
}

// --- Office hours -----------------------------------------------------------

/// One weekly window, minutes from local midnight (same shape as the
/// telephony service's CM-3 `DayWindow`). `weekday` is 0=Monday ..
/// 6=Sunday; the window is [start_min, end_min) — start inclusive,
/// end exclusive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayWindow {
    pub weekday: u8,
    pub start_min: u16,
    pub end_min: u16,
}

/// Per-DID office hours (CM-12). Local time is a FIXED UTC offset in
/// minutes, the telephony service's CM-3 pattern; IANA time zones and
/// DST transitions are a named remainder — not faked here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeHoursRecord {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    pub utc_offset_minutes: i32,
    #[serde(default)]
    pub windows: Vec<DayWindow>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl OfficeHoursRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "utc_offset_minutes": self.utc_offset_minutes,
            "windows": self.windows.iter().map(|w| json!({
                "weekday": w.weekday, "start_min": w.start_min, "end_min": w.end_min,
            })).collect::<Vec<_>>(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    /// Pure boundary logic: is the office open at `at_unix`? With no
    /// windows the office is never open (no hours were defined, so
    /// every moment is after-hours). A window matches when the local
    /// weekday equals the window's and the local minute of day is in
    /// [start_min, end_min).
    pub fn is_open_at(&self, at_unix: i64) -> bool {
        if self.windows.is_empty() {
            return false;
        }
        let local = at_unix + (self.utc_offset_minutes as i64) * 60;
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400);
        let minute_of_day = (secs / 60) as u16;
        // 1970-01-01 was a Thursday; weekday 0=Monday .. 6=Sunday.
        let weekday = (days + 3).rem_euclid(7) as u8;
        self.windows.iter().any(|w| {
            w.weekday == weekday && w.start_min <= minute_of_day && minute_of_day < w.end_min
        })
    }
}

/// Validate office hours on save. Returns problem codes (empty =
/// valid), the telephony `validate_rule` pattern.
pub fn validate_office_hours(rec: &OfficeHoursRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if !(-720..=840).contains(&rec.utc_offset_minutes) {
        problems.push("bad_utc_offset".to_string());
    }
    for w in &rec.windows {
        if w.weekday > 6 {
            problems.push("bad_weekday".to_string());
        }
        if w.start_min >= w.end_min || w.end_min > 1440 {
            problems.push("bad_window".to_string());
        }
    }
    problems
}

fn find_office_hours<'a>(
    s: &'a Store,
    tenant: &str,
    id: &str,
) -> Option<&'a OfficeHoursRecord> {
    s.office_hours
        .iter()
        .find(|o| o.id == id && o.tenant_id == tenant)
}

// --- Auto-reply rules -------------------------------------------------------

/// One auto-reply rule for (tenant, DID). Rules are evaluated in
/// ascending `priority` order (ties: earlier-created first); the
/// first enabled rule whose trigger matches AND whose office-hours
/// gate passes wins. The reply body comes from exactly one of
/// `template_id` / `body`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoReplyRuleRecord {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub trigger: KeywordMatch,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    /// Office-hours gate: "Any" | "InHours" | "AfterHours". A gated
    /// rule requires `office_hours_id` and is skipped when that
    /// record cannot be resolved for this tenant + DID.
    pub when: String,
    #[serde(default)]
    pub office_hours_id: Option<String>,
    /// Per-conversation cooldown for replies produced by this rule.
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: i64,
    pub created_at: i64,
}

impl AutoReplyRuleRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "name": self.name,
            "priority": self.priority,
            "enabled": self.enabled,
            "trigger": self.trigger.json(),
            "template_id": self.template_id,
            "body": self.body,
            "when": self.when,
            "office_hours_id": self.office_hours_id,
            "cooldown_secs": self.cooldown_secs,
            "created_at": self.created_at,
        })
    }
}

pub fn parse_rule_when(s: &str) -> Option<&'static str> {
    match s {
        "Any" | "any" => Some("Any"),
        "InHours" | "in_hours" => Some("InHours"),
        "AfterHours" | "after_hours" => Some("AfterHours"),
        _ => None,
    }
}

/// One executed auto-reply, persisted so the per-conversation
/// cooldown is data, not memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoReplyLogRecord {
    pub id: String,
    pub tenant_id: String,
    pub conversation_id: String,
    pub rule_id: String,
    /// The outbound message record the reply was sent as.
    pub message_id: String,
    pub at: i64,
}

/// Pure cooldown gate: an auto-reply may fire for a conversation when
/// none has fired yet, or the last one is at least `cooldown_secs`
/// old at `now`. A cooldown of 0 disables the gate.
pub fn cooldown_allows(last_auto_reply_at: Option<i64>, cooldown_secs: i64, now: i64) -> bool {
    match last_auto_reply_at {
        None => true,
        Some(t) => now - t >= cooldown_secs.max(0),
    }
}

/// A reply INTENT: the product of pure evaluation. An intent is not a
/// send — it is executed only by building an outbound message through
/// the CM-11 send path, where the carrier seam's honesty applies.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoReplyIntent {
    pub rule_id: String,
    pub rule_name: String,
    pub tenant_id: String,
    pub did: String,
    pub to: String,
    pub body: String,
    pub conversation_id: String,
}

impl AutoReplyIntent {
    fn json(&self) -> Value {
        json!({
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "to": self.to,
            "body": self.body,
            "conversation_id": self.conversation_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AutoReplyOutcome {
    Intent(AutoReplyIntent),
    /// The message is not inbound — loop safety by construction: an
    /// auto-reply NEVER fires on a message this service sent.
    NotInbound,
    NoMatch,
    CooldownActive,
}

/// Pure auto-reply evaluation over one message. Loop safety is by
/// construction: a non-inbound message yields `NotInbound` before any
/// rule is consulted, so the service's own outbound traffic (including
/// its own auto-replies) can never trigger a reply. Among enabled
/// rules for the message's (tenant, DID), sorted by (priority,
/// created_at), the first whose trigger matches and whose
/// office-hours gate passes at `now` wins; that winner is then
/// subject to the per-conversation cooldown — a blocked winner yields
/// `CooldownActive`, never a fall-through to a lower-priority rule
/// (falling through would defeat the cap).
pub fn evaluate_auto_reply(
    rules: &[AutoReplyRuleRecord],
    templates: &[MessageTemplateRecord],
    office_hours: &[OfficeHoursRecord],
    msg: &MessageRecord,
    variables: &BTreeMap<String, String>,
    last_auto_reply_at: Option<i64>,
    now: i64,
) -> Result<AutoReplyOutcome, TemplateRenderError> {
    if msg.direction != "inbound" {
        return Ok(AutoReplyOutcome::NotInbound);
    }
    let did = msg.local_did();
    let mut candidates: Vec<&AutoReplyRuleRecord> = rules
        .iter()
        .filter(|r| r.enabled && r.tenant_id == msg.tenant_id && r.did == did)
        .collect();
    candidates.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then(a.created_at.cmp(&b.created_at))
    });
    for rule in candidates {
        if !rule.trigger.matches(&msg.body) {
            continue;
        }
        match rule.when.as_str() {
            "InHours" | "AfterHours" => {
                let oh = rule.office_hours_id.as_deref().and_then(|id| {
                    office_hours
                        .iter()
                        .find(|o| o.id == id && o.tenant_id == rule.tenant_id && o.did == rule.did)
                });
                let oh = match oh {
                    Some(o) => o,
                    // A gated rule whose hours record cannot be
                    // resolved cannot be evaluated — it does not fire.
                    None => continue,
                };
                let open = oh.is_open_at(now);
                if (rule.when == "InHours") != open {
                    continue;
                }
            }
            _ => {}
        }
        if !cooldown_allows(last_auto_reply_at, rule.cooldown_secs, now) {
            return Ok(AutoReplyOutcome::CooldownActive);
        }
        let body = match (&rule.template_id, &rule.body) {
            (Some(tid), _) => {
                let template = templates
                    .iter()
                    .find(|t| t.id == *tid && t.tenant_id == rule.tenant_id)
                    .ok_or_else(|| TemplateRenderError::TemplateNotFound(tid.clone()))?;
                render_template(&template.body, variables)?
            }
            (None, Some(literal)) => render_template(literal, variables)?,
            (None, None) => {
                return Err(TemplateRenderError::TemplateNotFound(
                    "rule has neither template_id nor body".to_string(),
                ))
            }
        };
        return Ok(AutoReplyOutcome::Intent(AutoReplyIntent {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            tenant_id: msg.tenant_id.clone(),
            did: did.to_string(),
            to: msg.remote_party().to_string(),
            body,
            conversation_id: msg.conversation_id.clone(),
        }));
    }
    Ok(AutoReplyOutcome::NoMatch)
}

// --- Scheduled sends --------------------------------------------------------

/// A scheduled outbound message. It sits at status `Scheduled` (no
/// send attempted) until released; release is an explicit endpoint
/// call — no background daemon exists or is claimed (the fax
/// service's F-1 scheduled-release pattern).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledMessageRecord {
    pub id: String,
    pub tenant_id: String,
    pub from_did: String,
    pub to: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    pub send_at: i64,
    /// "Scheduled" | "Released" | "ReleaseFailed" | "Cancelled"
    pub status: String,
    #[serde(default)]
    pub released_message_id: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
}

impl ScheduledMessageRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "from_did": self.from_did,
            "to": self.to,
            "template_id": self.template_id,
            "body": self.body,
            "variables": self.variables,
            "send_at": self.send_at,
            "status": self.status,
            "released_message_id": self.released_message_id,
            "last_error": self.last_error,
            "created_at": self.created_at,
        })
    }
}

/// Pure due evaluation: a scheduled message is due when it is still
/// `Scheduled` and its `send_at` has been reached at `now`.
pub fn scheduled_is_due(rec: &ScheduledMessageRecord, now: i64) -> bool {
    rec.status == "Scheduled" && rec.send_at <= now
}

/// Build an outbound message record (the CM-11 send path's record
/// shape) without attempting a send.
fn build_outbound_record(tenant: &str, from_did: &str, to: &str, body: &str) -> MessageRecord {
    MessageRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.to_string(),
        direction: "outbound".to_string(),
        from: from_did.to_string(),
        to: to.to_string(),
        body: body.to_string(),
        media_refs: Vec::new(),
        segments: estimate_segments(body),
        core_state: "Queued".to_string(),
        status: "Queued".to_string(),
        carrier: None,
        conversation_id: conversation_id(tenant, from_did, to),
        last_error: None,
        created_at: now_unix(),
    }
}

// --- Template handlers ------------------------------------------------------

#[derive(Deserialize)]
struct CreateTemplateRequest {
    name: String,
    body: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_template(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateTemplateRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a template name is required");
    }
    if req.body.trim().is_empty() {
        return typed_response(400, "bad_request", "a template body is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let now = now_unix();
    let rec = MessageTemplateRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        name: req.name.clone(),
        body: req.body.clone(),
        category: req.category.clone().unwrap_or_default(),
        created_at: now,
        updated_at: now,
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        if s.templates
            .iter()
            .any(|t| t.tenant_id == tenant && t.name == req.name)
        {
            return Err(PlatformError::new(409, "duplicate template"));
        }
        s.templates.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(_) => typed_response(
            409,
            "duplicate_template",
            "this tenant already has a template with that name",
        ),
    }
}

fn list_templates(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let out: Vec<Value> = s
            .templates
            .iter()
            .filter(|t| t.tenant_id == tenant)
            .map(|t| t.json())
            .collect();
        Response::json(200, json!(out))
    })
}

fn get_template(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| match find_template(s, &tenant, id) {
        Some(t) => Response::json(200, t.json()),
        // 404, not 403: another tenant's template does not exist here.
        None => typed_response(404, "template_not_found", "template not found"),
    })
}

#[derive(Deserialize)]
struct UpdateTemplateRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn update_template(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: UpdateTemplateRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if let Some(n) = &req.name {
        if n.trim().is_empty() {
            return typed_response(400, "bad_request", "a template name must not be empty");
        }
    }
    if let Some(b) = &req.body {
        if b.trim().is_empty() {
            return typed_response(400, "bad_request", "a template body must not be empty");
        }
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    // Pre-checks in a read (existence + name collision), then mutate.
    let gate = store.read(|s| {
        if find_template(s, &tenant, id).is_none() {
            return Err(typed_response(404, "template_not_found", "template not found"));
        }
        if let Some(n) = &req.name {
            if s.templates
                .iter()
                .any(|t| t.tenant_id == tenant && t.name == *n && t.id != id)
            {
                return Err(typed_response(
                    409,
                    "duplicate_template",
                    "this tenant already has a template with that name",
                ));
            }
        }
        Ok(())
    });
    if let Err(resp) = gate {
        return resp;
    }
    let result = store.mutate(|s| {
        let rec = s
            .templates
            .iter_mut()
            .find(|t| t.id == id && t.tenant_id == tenant)
            .unwrap();
        if let Some(n) = &req.name {
            rec.name = n.clone();
        }
        if let Some(b) = &req.body {
            rec.body = b.clone();
        }
        if let Some(c) = &req.category {
            rec.category = c.clone();
        }
        rec.updated_at = now_unix();
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_template(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.templates.len();
        s.templates.retain(|t| !(t.id == id && t.tenant_id == tenant));
        Ok(s.templates.len() != before)
    });
    match result {
        Ok(true) => Response::json(200, json!({ "deleted": true, "id": id })),
        Ok(false) => typed_response(404, "template_not_found", "template not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct RenderTemplateRequest {
    #[serde(default)]
    variables: BTreeMap<String, String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn render_template_endpoint(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RenderTemplateRequest = if request.body.is_empty() {
        RenderTemplateRequest { variables: BTreeMap::new(), tenant: None }
    } else {
        match request.json_body() {
            Ok(r) => r,
            Err(e) => return Response::from_error(&e),
        }
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let template = store.read(|s| find_template(s, &tenant, id).cloned());
    let template = match template {
        Some(t) => t,
        None => return typed_response(404, "template_not_found", "template not found"),
    };
    match render_template(&template.body, &req.variables) {
        Ok(text) => Response::json(200, json!({ "template_id": template.id, "text": text })),
        Err(e) => render_error_response(&e),
    }
}

// --- Office-hours handlers ----------------------------------------------------

#[derive(Deserialize)]
struct OfficeHoursRequest {
    did: String,
    utc_offset_minutes: i32,
    #[serde(default)]
    windows: Vec<DayWindow>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_office_hours(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: OfficeHoursRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    if let Err(resp) = validate_receiver(store, &tenant, &req.did) {
        return resp;
    }
    let now = now_unix();
    let rec = OfficeHoursRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        did: req.did.clone(),
        utc_offset_minutes: req.utc_offset_minutes,
        windows: req.windows.clone(),
        created_at: now,
        updated_at: now,
    };
    let problems = validate_office_hours(&rec);
    if let Some(p) = problems.first() {
        return typed_response(400, p, "invalid office hours");
    }
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        if s.office_hours
            .iter()
            .any(|o| o.tenant_id == tenant && o.did == req.did)
        {
            return Err(PlatformError::new(409, "duplicate office hours"));
        }
        s.office_hours.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(_) => typed_response(
            409,
            "duplicate_office_hours",
            "this tenant already has office hours for that number (update them instead)",
        ),
    }
}

fn list_office_hours(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let out: Vec<Value> = s
            .office_hours
            .iter()
            .filter(|o| o.tenant_id == tenant)
            .map(|o| o.json())
            .collect();
        Response::json(200, json!(out))
    })
}

fn get_office_hours(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| match find_office_hours(s, &tenant, id) {
        Some(o) => Response::json(200, o.json()),
        None => typed_response(404, "office_hours_not_found", "office hours not found"),
    })
}

#[derive(Deserialize)]
struct UpdateOfficeHoursRequest {
    utc_offset_minutes: i32,
    #[serde(default)]
    windows: Vec<DayWindow>,
    #[serde(default)]
    tenant: Option<String>,
}

fn update_office_hours(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: UpdateOfficeHoursRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let probe = OfficeHoursRecord {
        id: id.to_string(),
        tenant_id: tenant.clone(),
        did: String::new(),
        utc_offset_minutes: req.utc_offset_minutes,
        windows: req.windows.clone(),
        created_at: 0,
        updated_at: 0,
    };
    let problems = validate_office_hours(&probe);
    if let Some(p) = problems.first() {
        return typed_response(400, p, "invalid office hours");
    }
    let result = store.mutate(|s| {
        let rec = match s
            .office_hours
            .iter_mut()
            .find(|o| o.id == id && o.tenant_id == tenant)
        {
            Some(r) => r,
            None => return Err(PlatformError::new(404, "office hours not found")),
        };
        rec.utc_offset_minutes = req.utc_offset_minutes;
        rec.windows = req.windows.clone();
        rec.updated_at = now_unix();
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(_) => typed_response(404, "office_hours_not_found", "office hours not found"),
    }
}

fn delete_office_hours(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.office_hours.len();
        s.office_hours.retain(|o| !(o.id == id && o.tenant_id == tenant));
        Ok(s.office_hours.len() != before)
    });
    match result {
        Ok(true) => Response::json(200, json!({ "deleted": true, "id": id })),
        Ok(false) => typed_response(404, "office_hours_not_found", "office hours not found"),
        Err(e) => Response::from_error(&e),
    }
}

// --- Auto-reply rule handlers -------------------------------------------------

#[derive(Deserialize)]
struct CreateRuleRequest {
    did: String,
    name: String,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    enabled: Option<bool>,
    trigger: KeywordMatch,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    when: Option<String>,
    #[serde(default)]
    office_hours_id: Option<String>,
    #[serde(default)]
    cooldown_secs: Option<i64>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_rule(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateRuleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a rule name is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    if let Err(resp) = validate_receiver(store, &tenant, &req.did) {
        return resp;
    }
    if let Some(kw) = req.trigger.keyword() {
        if kw.trim().is_empty() {
            return typed_response(
                400,
                "empty_keyword",
                "a keyword trigger needs a non-empty keyword",
            );
        }
    }
    match (&req.template_id, &req.body) {
        (None, None) => {
            return typed_response(
                400,
                "reply_body_required",
                "a rule needs a template_id or a literal body",
            )
        }
        (Some(_), Some(_)) => {
            return typed_response(
                400,
                "ambiguous_reply_body",
                "a rule takes a template_id OR a literal body, not both",
            )
        }
        _ => {}
    }
    if let Some(b) = &req.body {
        if b.trim().is_empty() {
            return typed_response(400, "bad_request", "a literal reply body must not be empty");
        }
    }
    let when = match &req.when {
        Some(w) => match parse_rule_when(w) {
            Some(c) => c.to_string(),
            None => {
                return typed_response(
                    400,
                    "bad_rule_when",
                    "when must be Any, InHours, or AfterHours",
                )
            }
        },
        None => "Any".to_string(),
    };
    if let Some(cd) = req.cooldown_secs {
        if cd < 0 {
            return typed_response(400, "bad_cooldown", "cooldown_secs must not be negative");
        }
    }
    // Referenced records must exist tenant-scoped at creation time.
    let refs_ok = store.read(|s| {
        if let Some(tid) = &req.template_id {
            if find_template(s, &tenant, tid).is_none() {
                return Err(typed_response(404, "template_not_found", "template not found"));
            }
        }
        if let Some(oid) = &req.office_hours_id {
            match find_office_hours(s, &tenant, oid) {
                None => {
                    return Err(typed_response(
                        404,
                        "office_hours_not_found",
                        "office hours not found",
                    ))
                }
                Some(o) if o.did != req.did => {
                    return Err(typed_response(
                        400,
                        "office_hours_did_mismatch",
                        "the office hours record is for a different number",
                    ))
                }
                _ => {}
            }
        }
        Ok(())
    });
    if let Err(resp) = refs_ok {
        return resp;
    }
    let rec = AutoReplyRuleRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        did: req.did.clone(),
        name: req.name.clone(),
        priority: req.priority.unwrap_or(100),
        enabled: req.enabled.unwrap_or(true),
        trigger: req.trigger.clone(),
        template_id: req.template_id.clone(),
        body: req.body.clone(),
        when,
        office_hours_id: req.office_hours_id.clone(),
        cooldown_secs: req.cooldown_secs.unwrap_or_else(default_cooldown),
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.auto_reply_rules.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_rules(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let did_filter = query_param(&request.query, "did");
    store.read(|s| {
        let mut rules: Vec<&AutoReplyRuleRecord> = s
            .auto_reply_rules
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| did_filter.as_deref().map_or(true, |d| r.did == d))
            .collect();
        rules.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.created_at.cmp(&b.created_at)));
        let out: Vec<Value> = rules.iter().map(|r| r.json()).collect();
        Response::json(200, json!(out))
    })
}

fn get_rule(store: &Shared, config: &MessagingConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        match s
            .auto_reply_rules
            .iter()
            .find(|r| r.id == id && r.tenant_id == tenant)
        {
            Some(r) => Response::json(200, r.json()),
            None => typed_response(404, "rule_not_found", "auto-reply rule not found"),
        }
    })
}

fn delete_rule(store: &Shared, config: &MessagingConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.auto_reply_rules.len();
        s.auto_reply_rules
            .retain(|r| !(r.id == id && r.tenant_id == tenant));
        Ok(s.auto_reply_rules.len() != before)
    });
    match result {
        Ok(true) => Response::json(200, json!({ "deleted": true, "id": id })),
        Ok(false) => typed_response(404, "rule_not_found", "auto-reply rule not found"),
        Err(e) => Response::from_error(&e),
    }
}

// --- Auto-reply execution -----------------------------------------------------

#[derive(Deserialize)]
struct AutoReplyRequest {
    message_id: String,
    #[serde(default)]
    variables: BTreeMap<String, String>,
    /// Evaluation instant; defaults to now. Tests and batch callers
    /// pass it so hours/cooldown evaluation is deterministic.
    #[serde(default)]
    now: Option<i64>,
    #[serde(default)]
    tenant: Option<String>,
}

/// Evaluate the auto-reply rules for one recorded message and, when
/// an intent results, execute it through the CM-11 send path
/// (validate_sender + attempt_send — the only send path this service
/// has). No intent is a normal 200 outcome, with the reason named.
fn execute_auto_reply(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AutoReplyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let msg = store.read(|s| s.messages.iter().find(|m| m.id == req.message_id).cloned());
    let msg = match msg {
        Some(m) => m,
        None => return typed_response(404, "message_not_found", "message not found"),
    };
    if let Some(t) = &req.tenant {
        if t != &msg.tenant_id {
            // Tenant isolation: 404, not 403.
            return typed_response(404, "message_not_found", "message not found");
        }
    }
    let now = req.now.unwrap_or_else(now_unix);
    // Built-in variables win over caller-supplied ones: {from} is the
    // remote party, {to} / {did} are the local number.
    let mut variables = req.variables.clone();
    variables.insert("from".to_string(), msg.from.clone());
    variables.insert("to".to_string(), msg.to.clone());
    variables.insert("did".to_string(), msg.local_did().to_string());
    let outcome = store.read(|s| {
        let last = s
            .auto_reply_log
            .iter()
            .filter(|l| l.tenant_id == msg.tenant_id && l.conversation_id == msg.conversation_id)
            .map(|l| l.at)
            .max();
        evaluate_auto_reply(
            &s.auto_reply_rules,
            &s.templates,
            &s.office_hours,
            &msg,
            &variables,
            last,
            now,
        )
    });
    let intent = match outcome {
        Ok(AutoReplyOutcome::Intent(i)) => i,
        Ok(AutoReplyOutcome::NotInbound) => {
            return Response::json(200, json!({ "intent": null, "reason": "not_inbound" }))
        }
        Ok(AutoReplyOutcome::NoMatch) => {
            return Response::json(200, json!({ "intent": null, "reason": "no_matching_rule" }))
        }
        Ok(AutoReplyOutcome::CooldownActive) => {
            return Response::json(200, json!({ "intent": null, "reason": "cooldown_active" }))
        }
        Err(e) => return render_error_response(&e),
    };
    // Execute the intent ONLY through the CM-11 send path.
    let home_carrier = match validate_sender(store, &intent.tenant_id, &intent.did) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mut rec = build_outbound_record(&intent.tenant_id, &intent.did, &intent.to, &intent.body);
    attempt_send(&mut rec, config.adapter.as_ref(), home_carrier);
    let message_json = rec.json();
    let stored = rec.clone();
    let log = AutoReplyLogRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: intent.tenant_id.clone(),
        conversation_id: intent.conversation_id.clone(),
        rule_id: intent.rule_id.clone(),
        message_id: rec.id.clone(),
        at: now,
    };
    let result = store.mutate(|s| {
        s.messages.push(stored);
        s.auto_reply_log.push(log);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            201,
            json!({ "intent": intent.json(), "message": message_json }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

// --- Scheduled-send handlers ----------------------------------------------------

#[derive(Deserialize)]
struct CreateScheduledRequest {
    from_did: String,
    to: String,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    variables: BTreeMap<String, String>,
    send_at: i64,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_scheduled(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateScheduledRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.to.trim().is_empty() {
        return typed_response(400, "bad_request", "a destination number is required");
    }
    match (&req.template_id, &req.body) {
        (None, None) => {
            return typed_response(
                400,
                "reply_body_required",
                "a scheduled message needs a template_id or a literal body",
            )
        }
        (Some(_), Some(_)) => {
            return typed_response(
                400,
                "ambiguous_reply_body",
                "a scheduled message takes a template_id OR a literal body, not both",
            )
        }
        _ => {}
    }
    if let Some(b) = &req.body {
        if b.trim().is_empty() {
            return typed_response(400, "bad_request", "a literal body must not be empty");
        }
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    // The sender DID is validated at creation (fail fast), exactly as
    // an immediate send would be; the send itself happens at release.
    if let Err(resp) = validate_sender(store, &tenant, &req.from_did) {
        return resp;
    }
    if let Some(tid) = &req.template_id {
        let exists = store.read(|s| find_template(s, &tenant, tid).is_some());
        if !exists {
            return typed_response(404, "template_not_found", "template not found");
        }
    }
    let rec = ScheduledMessageRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        from_did: req.from_did.clone(),
        to: req.to.clone(),
        template_id: req.template_id.clone(),
        body: req.body.clone(),
        variables: req.variables.clone(),
        send_at: req.send_at,
        status: "Scheduled".to_string(),
        released_message_id: None,
        last_error: None,
        created_at: now_unix(),
    };
    let body = rec.json();
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.scheduled_messages.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_scheduled(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let out: Vec<Value> = s
            .scheduled_messages
            .iter()
            .filter(|m| m.tenant_id == tenant)
            .map(|m| m.json())
            .collect();
        Response::json(200, json!(out))
    })
}

fn get_scheduled(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        match s
            .scheduled_messages
            .iter()
            .find(|m| m.id == id && m.tenant_id == tenant)
        {
            Some(m) => Response::json(200, m.json()),
            None => typed_response(404, "scheduled_not_found", "scheduled message not found"),
        }
    })
}

fn cancel_scheduled(
    store: &Shared,
    config: &MessagingConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let gate = store.read(|s| {
        match s
            .scheduled_messages
            .iter()
            .find(|m| m.id == id && m.tenant_id == tenant)
        {
            None => Err(typed_response(
                404,
                "scheduled_not_found",
                "scheduled message not found",
            )),
            Some(m) if m.status != "Scheduled" => Err(typed_response(
                409,
                "illegal_transition",
                "only a Scheduled message can be cancelled",
            )),
            Some(_) => Ok(()),
        }
    });
    if let Err(resp) = gate {
        return resp;
    }
    let result = store.mutate(|s| {
        let rec = s
            .scheduled_messages
            .iter_mut()
            .find(|m| m.id == id && m.tenant_id == tenant)
            .unwrap();
        rec.status = "Cancelled".to_string();
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize, Default)]
struct ReleaseScheduledRequest {
    /// Release instant; defaults to now. Tests pass it for pure
    /// due-evaluation determinism.
    #[serde(default)]
    now: Option<i64>,
    #[serde(default)]
    tenant: Option<String>,
}

/// Release every due scheduled message through the CM-11 send path.
/// Not-due, cancelled, and already-released records are untouched. A
/// record whose template no longer renders is marked `ReleaseFailed`
/// with the typed error — never sent with a silently blank body.
fn release_scheduled(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ReleaseScheduledRequest = if request.body.is_empty() {
        ReleaseScheduledRequest::default()
    } else {
        match request.json_body() {
            Ok(r) => r,
            Err(e) => return Response::from_error(&e),
        }
    };
    let now = req.now.unwrap_or_else(now_unix);
    let due: Vec<ScheduledMessageRecord> = store.read(|s| {
        s.scheduled_messages
            .iter()
            .filter(|m| req.tenant.as_deref().map_or(true, |t| m.tenant_id == t))
            .filter(|m| scheduled_is_due(m, now))
            .cloned()
            .collect()
    });
    let mut messages: Vec<Value> = Vec::new();
    let mut records: Vec<Value> = Vec::new();
    for sched in &due {
        let rendered = store.read(|s| -> Result<String, TemplateRenderError> {
            match (&sched.template_id, &sched.body) {
                (Some(tid), _) => {
                    let template = find_template(s, &sched.tenant_id, tid)
                        .ok_or_else(|| TemplateRenderError::TemplateNotFound(tid.clone()))?;
                    render_template(&template.body, &sched.variables)
                }
                (None, Some(literal)) => render_template(literal, &sched.variables),
                (None, None) => Err(TemplateRenderError::TemplateNotFound(
                    "scheduled message has neither template_id nor body".to_string(),
                )),
            }
        });
        let body_text = match rendered {
            Ok(t) => t,
            Err(e) => {
                let id = sched.id.clone();
                let err_text = e.to_string();
                let _ = store.mutate(|s| {
                    if let Some(r) =
                        s.scheduled_messages.iter_mut().find(|m| m.id == id)
                    {
                        r.status = "ReleaseFailed".to_string();
                        r.last_error = Some(err_text);
                        records.push(r.json());
                    }
                    Ok(())
                });
                continue;
            }
        };
        let home_carrier = match validate_sender(store, &sched.tenant_id, &sched.from_did) {
            Ok(c) => c,
            Err(_) => {
                let id = sched.id.clone();
                let _ = store.mutate(|s| {
                    if let Some(r) = s.scheduled_messages.iter_mut().find(|m| m.id == id) {
                        r.status = "ReleaseFailed".to_string();
                        r.last_error =
                            Some("sender DID failed validation at release".to_string());
                        records.push(r.json());
                    }
                    Ok(())
                });
                continue;
            }
        };
        let mut rec = build_outbound_record(
            &sched.tenant_id,
            &sched.from_did,
            &sched.to,
            &body_text,
        );
        attempt_send(&mut rec, config.adapter.as_ref(), home_carrier);
        messages.push(rec.json());
        let stored = rec.clone();
        let sched_id = sched.id.clone();
        let _ = store.mutate(|s| {
            s.messages.push(stored);
            if let Some(r) = s.scheduled_messages.iter_mut().find(|m| m.id == sched_id) {
                r.status = "Released".to_string();
                r.released_message_id = Some(rec.id.clone());
                r.last_error = None;
                records.push(r.json());
            }
            Ok(())
        });
    }
    Response::json(
        200,
        json!({
            "now": now,
            "released": messages.len(),
            "messages": messages,
            "scheduled": records,
        }),
    )
}


// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &MessagingConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-messaging-service",
                "Interstitium Messaging",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("POST", ["api", "v1", "numbers"]) => assign_number(store, config, request),
        ("POST", ["api", "v1", "messages"]) => submit_message(store, config, request),
        ("POST", ["api", "v1", "messages", "inbound"]) => {
            inbound_message(store, config, request)
        }
        ("GET", ["api", "v1", "messages"]) => list_messages(store, config, request),
        ("GET", ["api", "v1", "messages", id]) => get_message(store, config, request, id),
        ("GET", ["api", "v1", "conversations"]) => list_conversations(store, config, request),
        ("GET", ["api", "v1", "conversations", id, "messages"]) => {
            conversation_messages(store, config, request, id)
        }
        ("POST", ["api", "v1", "presence", user, "signals"]) => {
            post_presence_signal(store, config, request, user)
        }
        ("POST", ["api", "v1", "presence", user, "status"]) => {
            post_presence_status(store, config, request, user)
        }
        ("GET", ["api", "v1", "presence"]) => list_presence(store, config, request),
        ("GET", ["api", "v1", "presence", user]) => get_presence(store, config, request, user),
        ("POST", ["api", "v1", "inboxes"]) => create_inbox(store, config, request),
        ("GET", ["api", "v1", "inboxes"]) => list_inboxes(store, config, request),
        ("GET", ["api", "v1", "inboxes", id]) => get_inbox(store, config, request, id),
        ("GET", ["api", "v1", "inboxes", id, "conversations"]) => {
            inbox_conversations(store, config, request, id)
        }
        ("POST", ["api", "v1", "inboxes", id, "conversations", conv, "assign"]) => {
            assign_conversation(store, config, request, id, conv)
        }
        ("POST", ["api", "v1", "inboxes", id, "conversations", conv, "status"]) => {
            set_conversation_status(store, config, request, id, conv)
        }
        ("POST", ["api", "v1", "inboxes", id, "conversations", conv, "notes"]) => {
            add_inbox_note(store, config, request, id, conv)
        }
        ("POST", ["api", "v1", "templates"]) => create_template(store, config, request),
        ("GET", ["api", "v1", "templates"]) => list_templates(store, config, request),
        ("GET", ["api", "v1", "templates", id]) => get_template(store, config, request, id),
        ("PUT", ["api", "v1", "templates", id]) => update_template(store, config, request, id),
        ("DELETE", ["api", "v1", "templates", id]) => {
            delete_template(store, config, request, id)
        }
        ("POST", ["api", "v1", "templates", id, "render"]) => {
            render_template_endpoint(store, config, request, id)
        }
        ("POST", ["api", "v1", "automation", "office-hours"]) => {
            create_office_hours(store, config, request)
        }
        ("GET", ["api", "v1", "automation", "office-hours"]) => {
            list_office_hours(store, config, request)
        }
        ("GET", ["api", "v1", "automation", "office-hours", id]) => {
            get_office_hours(store, config, request, id)
        }
        ("PUT", ["api", "v1", "automation", "office-hours", id]) => {
            update_office_hours(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "automation", "office-hours", id]) => {
            delete_office_hours(store, config, request, id)
        }
        ("POST", ["api", "v1", "automation", "rules"]) => create_rule(store, config, request),
        ("GET", ["api", "v1", "automation", "rules"]) => list_rules(store, config, request),
        ("GET", ["api", "v1", "automation", "rules", id]) => {
            get_rule(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "automation", "rules", id]) => {
            delete_rule(store, config, request, id)
        }
        ("POST", ["api", "v1", "automation", "auto-reply"]) => {
            execute_auto_reply(store, config, request)
        }
        ("POST", ["api", "v1", "automation", "scheduled", "release"]) => {
            release_scheduled(store, config, request)
        }
        ("POST", ["api", "v1", "automation", "scheduled"]) => {
            create_scheduled(store, config, request)
        }
        ("GET", ["api", "v1", "automation", "scheduled"]) => {
            list_scheduled(store, config, request)
        }
        ("GET", ["api", "v1", "automation", "scheduled", id]) => {
            get_scheduled(store, config, request, id)
        }
        ("POST", ["api", "v1", "automation", "scheduled", id, "cancel"]) => {
            cancel_scheduled(store, config, request, id)
        }
        ("POST", ["api", "v1", "channels"]) => create_channel(store, config, request),
        ("GET", ["api", "v1", "channels"]) => list_channels(store, config, request),
        ("POST", ["api", "v1", "channels", id, "messages"]) => {
            post_channel_message(store, config, request, id)
        }
        ("GET", ["api", "v1", "channels", id, "messages"]) => {
            get_channel_messages(store, config, request, id)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: MessagingConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Messaging", "il-messaging-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversation_id_is_deterministic_and_tenant_separated() {
        let a = conversation_id("interstitium-labs", "+14075550100", "+16175550199");
        let a2 = conversation_id("interstitium-labs", "+14075550100", "+16175550199");
        let b = conversation_id("personal-family", "+14075550100", "+16175550199");
        let c = conversation_id("interstitium-labs", "+16175550199", "+14075550100");
        assert_eq!(a, a2);
        assert_ne!(a, b, "tenant is inside the conversation key");
        assert_ne!(a, c, "local/remote direction matters");
        assert!(a.starts_with("conv-"));
    }

    #[test]
    fn segments_estimate() {
        assert_eq!(estimate_segments(""), 1);
        assert_eq!(estimate_segments("hello"), 1);
        assert_eq!(estimate_segments(&"x".repeat(160)), 1);
        assert_eq!(estimate_segments(&"x".repeat(161)), 2);
        assert_eq!(estimate_segments(&"x".repeat(320)), 2);
    }

    // --- CM-14 (Lane L-42) ------------------------------------------------

    fn presence_rec() -> PresenceRecord {
        PresenceRecord::new("interstitium-labs", "user-enmanuel")
    }

    #[test]
    fn cm14_effective_presence_precedence() {
        let now = 1_000_000;
        let mut rec = presence_rec();
        // Nothing at all: Unknown, never a guessed Available.
        assert_eq!(effective_presence(&rec, now), ("Unknown", "none"));
        // Calendar free -> Available from calendar.
        rec.calendar_state = Some("Free".to_string());
        rec.calendar_observed_at = Some(now);
        assert_eq!(effective_presence(&rec, now), ("Available", "calendar"));
        // Calendar busy outranks the free-ish baseline.
        rec.calendar_state = Some("Busy".to_string());
        assert_eq!(effective_presence(&rec, now), ("Busy", "calendar"));
        // Meeting outranks calendar busy.
        rec.meeting_state = Some("InMeeting".to_string());
        rec.meeting_observed_at = Some(now);
        assert_eq!(effective_presence(&rec, now), ("InMeeting", "meeting"));
        // Calendar out-of-office outranks meeting.
        rec.calendar_state = Some("OutOfOffice".to_string());
        assert_eq!(effective_presence(&rec, now), ("OutOfOffice", "calendar"));
        // A live call outranks everything.
        rec.phone_state = Some("OnCall".to_string());
        rec.phone_observed_at = Some(now);
        assert_eq!(effective_presence(&rec, now), ("OnCall", "phone"));
    }

    #[test]
    fn cm14_manual_status_and_staleness() {
        let now = 1_000_000;
        let mut rec = presence_rec();
        rec.manual_status = Some("DoNotDisturb".to_string());
        assert_eq!(effective_presence(&rec, now), ("DoNotDisturb", "manual"));
        // A fresh calendar Busy outranks the manual status.
        rec.calendar_state = Some("Busy".to_string());
        rec.calendar_observed_at = Some(now);
        assert_eq!(effective_presence(&rec, now), ("Busy", "calendar"));
        // The same signal gone stale is ignored entirely.
        rec.calendar_observed_at = Some(now - PRESENCE_SIGNAL_TTL_SECS - 1);
        assert_eq!(effective_presence(&rec, now), ("DoNotDisturb", "manual"));
        rec.manual_status = None;
        assert_eq!(effective_presence(&rec, now), ("Unknown", "none"));
    }

    #[test]
    fn cm14_custom_status_expires_at_clear_at() {
        let mut rec = presence_rec();
        rec.custom_status_message = Some("heads down".to_string());
        rec.custom_status_clear_at = Some(2_000);
        assert_eq!(rec.effective_custom_status(1_999), Some("heads down"));
        assert_eq!(rec.effective_custom_status(2_000), None);
        rec.custom_status_clear_at = None;
        assert_eq!(rec.effective_custom_status(9_999_999), Some("heads down"));
    }

    // --- CM-15 (Lane L-42) ------------------------------------------------

    #[test]
    fn cm15_inbox_transition_table() {
        assert!(inbox_transition_legal("Open", "Assigned"));
        assert!(inbox_transition_legal("Assigned", "InProgress"));
        assert!(inbox_transition_legal("Assigned", "Open"));
        assert!(inbox_transition_legal("InProgress", "Resolved"));
        assert!(inbox_transition_legal("InProgress", "Assigned"));
        assert!(inbox_transition_legal("Resolved", "Open"));
        assert!(!inbox_transition_legal("Open", "Resolved"));
        assert!(!inbox_transition_legal("Open", "InProgress"));
        assert!(!inbox_transition_legal("Resolved", "Assigned"));
        assert!(!inbox_transition_legal("Resolved", "InProgress"));
        assert_eq!(parse_inbox_status("in_progress"), Some("InProgress"));
        assert_eq!(parse_inbox_status("bogus"), None);
    }

    // --- CM-12 (Lane L-53) ------------------------------------------------

    fn cm12_vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn cm12_msg(direction: &str, body: &str) -> MessageRecord {
        MessageRecord {
            id: "msg-test".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            direction: direction.to_string(),
            from: if direction == "inbound" {
                "+16175550199".to_string()
            } else {
                "+14075550100".to_string()
            },
            to: if direction == "inbound" {
                "+14075550100".to_string()
            } else {
                "+16175550199".to_string()
            },
            body: body.to_string(),
            media_refs: Vec::new(),
            segments: 1,
            core_state: "Queued".to_string(),
            status: "Received".to_string(),
            carrier: None,
            conversation_id: conversation_id(
                "interstitium-labs",
                "+14075550100",
                "+16175550199",
            ),
            last_error: None,
            created_at: 1_000,
        }
    }

    fn cm12_weekday_hours() -> OfficeHoursRecord {
        // Mon-Fri 09:00-17:00 at UTC+0.
        OfficeHoursRecord {
            id: "oh-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            did: "+14075550100".to_string(),
            utc_offset_minutes: 0,
            windows: (0..5)
                .map(|weekday| DayWindow { weekday, start_min: 540, end_min: 1020 })
                .collect(),
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    #[test]
    fn cm12_render_substitutes_and_rejects_missing() {
        let vars = cm12_vars(&[("name", "Enmanuel"), ("when", "Tue 10:00")]);
        assert_eq!(
            render_template("Hi {name}, confirmed for {when}.", &vars).unwrap(),
            "Hi Enmanuel, confirmed for Tue 10:00."
        );
        // A missing variable is a typed error, never a silent blank.
        assert_eq!(
            render_template("Hi {name}, see you {when}.", &cm12_vars(&[("name", "A")])),
            Err(TemplateRenderError::MissingVariable("when".to_string()))
        );
        assert_eq!(
            render_template("Hi {name", &vars),
            Err(TemplateRenderError::UnclosedPlaceholder)
        );
        assert_eq!(
            render_template("Hi {}", &vars),
            Err(TemplateRenderError::EmptyPlaceholder)
        );
        // Not-a-placeholder braces pass through literally.
        assert_eq!(
            render_template("Meet {at the office} at 5", &vars).unwrap(),
            "Meet {at the office} at 5"
        );
        assert_eq!(
            extract_placeholders("Hi {name}, {when} — again {name}"),
            vec!["name".to_string(), "when".to_string()]
        );
    }

    #[test]
    fn cm12_keyword_match_classes() {
        let exact = KeywordMatch::Exact { keyword: "STOP".to_string() };
        assert!(exact.matches("stop"));
        assert!(exact.matches("  Stop  "));
        assert!(!exact.matches("stop now"));
        let prefix = KeywordMatch::Prefix { keyword: "appt".to_string() };
        assert!(prefix.matches("APPT tomorrow?"));
        assert!(!prefix.matches("my appt"));
        let contains = KeywordMatch::Contains { keyword: "Price".to_string() };
        assert!(contains.matches("what is the PRICE?"));
        assert!(!contains.matches("hello"));
        assert!(KeywordMatch::Any.matches(""));
        assert!(KeywordMatch::Any.matches("anything"));
    }

    #[test]
    fn cm12_office_hours_boundaries() {
        let oh = cm12_weekday_hours();
        // Monday 2026-11-16, UTC: 08:59 closed, 09:00 open (start
        // inclusive), 16:59 open, 17:00 closed (end exclusive).
        assert!(!oh.is_open_at(1_794_819_540));
        assert!(oh.is_open_at(1_794_819_600));
        assert!(oh.is_open_at(1_794_848_340));
        assert!(!oh.is_open_at(1_794_848_400));
        // Saturday 2026-11-14 10:00 UTC: closed all day.
        assert!(!oh.is_open_at(1_794_650_400));
        // A fixed -05:00 offset shifts the boundary: Monday 09:00 at
        // UTC-5 is 14:00 UTC.
        let mut shifted = cm12_weekday_hours();
        shifted.utc_offset_minutes = -300;
        assert!(!shifted.is_open_at(1_794_819_600));
        assert!(shifted.is_open_at(1_794_837_600));
        // No windows: never open.
        let mut empty = cm12_weekday_hours();
        empty.windows = Vec::new();
        assert!(!empty.is_open_at(1_794_823_200));
        // Validation codes.
        assert!(validate_office_hours(&oh).is_empty());
        let mut bad = cm12_weekday_hours();
        bad.utc_offset_minutes = 999;
        assert_eq!(validate_office_hours(&bad), vec!["bad_utc_offset".to_string()]);
    }

    #[test]
    fn cm12_cooldown_gate() {
        assert!(cooldown_allows(None, 600, 1_000));
        assert!(!cooldown_allows(Some(1_000), 600, 1_599));
        assert!(cooldown_allows(Some(1_000), 600, 1_600));
        assert!(cooldown_allows(Some(1_000), 0, 1_000));
    }

    #[test]
    fn cm12_scheduled_due_pure() {
        let mut rec = ScheduledMessageRecord {
            id: "sched-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            from_did: "+14075550100".to_string(),
            to: "+16175550199".to_string(),
            template_id: None,
            body: Some("hello".to_string()),
            variables: BTreeMap::new(),
            send_at: 2_000,
            status: "Scheduled".to_string(),
            released_message_id: None,
            last_error: None,
            created_at: 1_000,
        };
        assert!(!scheduled_is_due(&rec, 1_999));
        assert!(scheduled_is_due(&rec, 2_000));
        rec.status = "Released".to_string();
        assert!(!scheduled_is_due(&rec, 3_000));
        rec.status = "Cancelled".to_string();
        assert!(!scheduled_is_due(&rec, 3_000));
    }

    fn cm12_rule(
        priority: i32,
        trigger: KeywordMatch,
        body: &str,
        when: &str,
        office_hours_id: Option<&str>,
    ) -> AutoReplyRuleRecord {
        AutoReplyRuleRecord {
            id: format!("rule-{priority}"),
            tenant_id: "interstitium-labs".to_string(),
            did: "+14075550100".to_string(),
            name: format!("rule {priority}"),
            priority,
            enabled: true,
            trigger,
            template_id: None,
            body: Some(body.to_string()),
            when: when.to_string(),
            office_hours_id: office_hours_id.map(|s| s.to_string()),
            cooldown_secs: 600,
            created_at: 1_000 + priority as i64,
        }
    }

    #[test]
    fn cm12_evaluate_priority_after_hours_and_outbound() {
        let templates: Vec<MessageTemplateRecord> = Vec::new();
        let hours = vec![cm12_weekday_hours()];
        let rules = vec![
            cm12_rule(
                2,
                KeywordMatch::Any,
                "fallback reply",
                "Any",
                None,
            ),
            cm12_rule(
                1,
                KeywordMatch::Contains { keyword: "price".to_string() },
                "pricing reply",
                "Any",
                None,
            ),
        ];
        let vars = BTreeMap::new();
        let mon_10am = 1_794_823_200;
        // Priority: the priority-1 contains rule wins over the
        // priority-2 Any fallback (case-insensitive contains).
        match evaluate_auto_reply(
            &rules,
            &templates,
            &hours,
            &cm12_msg("inbound", "What is the PRICE?"),
            &vars,
            None,
            mon_10am,
        )
        .unwrap()
        {
            AutoReplyOutcome::Intent(i) => {
                assert_eq!(i.body, "pricing reply");
                assert_eq!(i.to, "+16175550199");
                assert_eq!(i.did, "+14075550100");
            }
            other => panic!("expected intent, got {other:?}"),
        }
        // Fallback fires when the specific trigger does not match.
        match evaluate_auto_reply(
            &rules,
            &templates,
            &hours,
            &cm12_msg("inbound", "hello there"),
            &vars,
            None,
            mon_10am,
        )
        .unwrap()
        {
            AutoReplyOutcome::Intent(i) => assert_eq!(i.body, "fallback reply"),
            other => panic!("expected intent, got {other:?}"),
        }
        // Loop safety: an outbound message never produces an intent.
        assert_eq!(
            evaluate_auto_reply(
                &rules,
                &templates,
                &hours,
                &cm12_msg("outbound", "price"),
                &vars,
                None,
                mon_10am,
            )
            .unwrap(),
            AutoReplyOutcome::NotInbound
        );
        // Cooldown: a reply 60s ago inside a 600s cooldown blocks the
        // winner outright (no fall-through).
        assert_eq!(
            evaluate_auto_reply(
                &rules,
                &templates,
                &hours,
                &cm12_msg("inbound", "price?"),
                &vars,
                Some(mon_10am - 60),
                mon_10am,
            )
            .unwrap(),
            AutoReplyOutcome::CooldownActive
        );
        // After-hours gate: fires Saturday, not Monday 10:00.
        let after = vec![cm12_rule(
            1,
            KeywordMatch::Any,
            "we are closed",
            "AfterHours",
            Some("oh-1"),
        )];
        let sat_10am = 1_794_650_400;
        match evaluate_auto_reply(
            &after,
            &templates,
            &hours,
            &cm12_msg("inbound", "hi"),
            &vars,
            None,
            sat_10am,
        )
        .unwrap()
        {
            AutoReplyOutcome::Intent(i) => assert_eq!(i.body, "we are closed"),
            other => panic!("expected after-hours intent, got {other:?}"),
        }
        assert_eq!(
            evaluate_auto_reply(
                &after,
                &templates,
                &hours,
                &cm12_msg("inbound", "hi"),
                &vars,
                None,
                mon_10am,
            )
            .unwrap(),
            AutoReplyOutcome::NoMatch
        );
        // A disabled rule never fires.
        let mut disabled = cm12_rule(1, KeywordMatch::Any, "x", "Any", None);
        disabled.enabled = false;
        assert_eq!(
            evaluate_auto_reply(
                &[disabled],
                &templates,
                &hours,
                &cm12_msg("inbound", "hi"),
                &vars,
                None,
                mon_10am,
            )
            .unwrap(),
            AutoReplyOutcome::NoMatch
        );
    }

    #[test]
    fn number_record_round_trips_through_carrier_core() {
        let n = Number::new(
            "+14075550100",
            "interstitium-labs",
            Carrier::Telnyx,
            NumberKind::Voice,
        );
        let rec = NumberRecord::from_number(&n);
        let back = rec.to_number().unwrap();
        assert_eq!(back.did, n.did);
        assert_eq!(back.carrier, Carrier::Telnyx);
        assert_eq!(back.kind, NumberKind::Voice);
        assert_eq!(back.attestation_profile, AttestationProfile::FullA);
    }
}
