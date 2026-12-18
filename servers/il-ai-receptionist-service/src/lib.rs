//! `il-ai-receptionist-service` — Interstitium AI Receptionist, the
//! answering slice of spec §2.12 row **CM-18** (gap register **G-CM3**),
//! built in lane L-76, 2026-11-17. This is a NEW service: the existing
//! `il-receptionist-service` holds the DETERMINISTIC attendant
//! (CM-2/CM-5/CM-6) and is explicitly NOT the CM-18..CM-21 AI
//! receptionist (DISTILLATION-QA §2.12 note), so CM-18 lands here
//! instead of extending it.
//!
//! Row CM-18, verbatim: "**AI Receptionist — answering**: 24/7 AI call
//! answering, FAQ from a business knowledge base (site content +
//! uploaded documents), intent + name-based routing to people/queues".
//!
//! Implemented in this slice, per row element:
//!
//! - **Knowledge base per tenant** — FAQ entries {question, answer
//!   text, tags} with full CRUD (`/api/v1/faq`), plus KB *source
//!   records* (`/api/v1/kb/sources`): the row's "site content +
//!   uploaded documents" are represented as tenant-supplied records
//!   carrying a `kind` (`site_content` / `uploaded_document`), a title
//!   and an opaque `pointer` (URI / object ref). The content itself is
//!   tenant-supplied DATA: this service never fetches, scrapes or
//!   ingests the pointed-at content, and an FAQ entry may cite the
//!   source record it was drawn from (`source_id`).
//! - **FAQ answering** — `GET /api/v1/faq/lookup?q=` matches the
//!   caller's question text against stored questions and tags
//!   (case-insensitive substring) and serves the tenant's stored
//!   answer text **verbatim**. Nothing is paraphrased or generated.
//! - **Intent + name routing** — routing rules as data
//!   (`/api/v1/routing-rules`): a rule matches either an intent class
//!   (`kind = "intent"`) or a caller-stated name
//!   (`kind = "caller_name"`) and names a destination (a person
//!   extension or a queue ref). The PURE function
//!   [`evaluate_routing`] turns adapter-reported data (an intent
//!   and/or a caller-stated name, plus a confidence ONLY when the
//!   adapter reported one) into a routing DECISION record
//!   {destination, rule matched, matched_by, confidence, outcome}.
//!   Exposed statelessly at `POST /api/v1/routing/evaluate` and used
//!   by session creation. Name rules are consulted before intent
//!   rules (a caller who asked for a person by name is routed to that
//!   person); within a kind, higher `priority` wins, ties break by
//!   rule id so evaluation is deterministic.
//! - **Answering sessions** — one record per answered call
//!   (`/api/v1/sessions`): caller, called number, the KB entries
//!   consulted, the intent/name the adapter reported, and the
//!   decision taken. A session whose adapter reported no intent and
//!   no name stays unrouted with the typed outcome
//!   `no_intent_reported` — a route is never guessed; a reported
//!   intent/name with no matching rule is the typed outcome
//!   `no_rule_matched`, likewise unrouted.
//! - **24/7 coverage as configuration data** — a per-tenant coverage
//!   record (`/api/v1/coverage`) declares `always_on` answering
//!   (default true: the receptionist answers around the clock). If
//!   the tenant also supplies an hours record (weekly windows in a
//!   fixed UTC offset — the same fixed-offset simplification the
//!   deterministic attendant's CM-2 schedules use), each session's
//!   `after_hours` flag is COMPUTED from it by the pure
//!   [`is_after_hours`] function. With no hours record, `after_hours`
//!   is false and the coverage is exactly the declared config. There
//!   is no general schedule engine here: IANA zones / DST are a named
//!   remainder, not faked.
//!
//! THE HONESTY CORE — no LLM, ASR or TTS exists in this service:
//!
//! - Every payload that describes answering capability (capabilities,
//!   coverage, evaluate and session views) names the seams:
//!   `llm_seam: "not_wired"`, `asr_seam: "not_wired"`,
//!   `tts_seam: "not_wired"`, `dialog_engine: "none"`,
//!   `media_seam: "not_wired"`.
//! - The service never generates an answer: FAQ answers served are
//!   the tenant's stored text verbatim (see above).
//! - Intent arrives ONLY as adapter-reported data through the
//!   explicit evaluate / session endpoints. This service performs no
//!   speech recognition and no intent classification of its own.
//! - No call is actually answered: the media seam is not wired, so
//!   sessions are records of the answering DECISION flow, and their
//!   payloads say so (`answering: "decision_records_only"`).
//!
//! CM-19 ACTIONS (lane L-79, extending the CM-18 build above):
//! appointment booking REQUESTS tied to a session (status
//! `requested`; `confirmed`/`declined` ONLY via an explicit
//! decision ingest at `POST /api/v1/bookings/{id}/decisions`; a
//! request never self-confirms; `calendar_seam: "not_wired"` —
//! il-calendar-service exists but no cross-service call is wired,
//! calendar refs are carried as data); intake/lead capture records
//! (caller-supplied fields as reported, nothing inferred or
//! enriched); SMS follow-up RECORDS (`delivery_state:
//! "not_delivered"`, `sms_seam: "not_wired"` — the CM-11/CM-12
//! messaging seam is not called cross-service); after-hours action
//! DECISION records consuming the CM-18 [`is_after_hours`] pure
//! function (no schedule logic duplicated); call-queue overflow
//! DECISION records in the CM-18 session shape (decision only, no
//! call moves); warm-transfer records carrying the context bundle
//! (caller name, reason, running summary stored VERBATIM, never
//! generated here) with `transfer_state: "requested_not_executed"`.
//!
//! CM-20 LANGUAGE + FRONT-DOOR HYGIENE (lane L-81, extending the
//! CM-18/CM-19 build above): per-session language records where the
//! language is ADAPTER-REPORTED data only (reported tag + reporting
//! source, with an ordered switch history); this service performs
//! NO detection of its own (`language_detection_seam: "not_wired"`,
//! `detection_engine: "none"`), and a session with no reported
//! language has `language: null` in the typed state
//! `no_language_reported` — never a guessed default. Per-tenant
//! supported-language configuration declares which languages the
//! tenant's KB covers; a reported language outside that set yields
//! the typed outcome `language_not_covered`, continuing in the
//! tenant-configured fallback ONLY when one is configured (the
//! fallback is tenant data, not an invention). FAQ entries carry
//! tenant-supplied language tags so lookup can report
//! `answer_available_in_language` as a pure check over stored tags;
//! a missing translation is reported missing, never
//! machine-translated. Spam/robocall hygiene is a PURE scoring
//! evaluation over adapter-reported signals only (reported
//! STIR/SHAKEN attestation, reported caller-ID reputation, reported
//! call-pattern flags) against tenant-configured thresholds,
//! producing typed verdicts (`allow` / `flag` /
//! `block_recommended`, plus `unscored_no_signals_reported` when
//! nothing was reported). A verdict NEVER blocks a live call:
//! verdicts are decision records with `enforcement_seam:
//! "not_wired"`, carrying the CM-2 attendant-layer ref fields as
//! data (the attendant layer in il-receptionist-service is where
//! enforcement would live — a named seam, no cross-service call).
//! Missing signals are listed as `not_reported`, contribute
//! nothing, and the score is the weighted average over the scored
//! components only (weights renormalised over scored components).
//!
//! NOT built here (separate rows, never claimed): **CM-21** AI call intelligence,
//! and the G-CM3 speech pipeline / G-A1 LLM runtime themselves —
//! those are the seams named above, not code in this crate. Wiring
//! this service as a call-flow destination in the comms core is
//! likewise not done here: destinations are data (extension / queue
//! refs), no call leg is driven.
//!
//! Auth: Bearer tokens, the suite pattern (as
//! `il-contacts-service`) — validated against the auth service's
//! introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured, and/or against configured token→identity pairs
//! (`IL_AI_RECEPTIONIST_SERVICE_TOKENS`, comma-separated
//! `token=identity` entries; a bare token maps to `service-token`).
//! Missing / invalid token → 401 on every API route.
//!
//! Tenancy: every record carries a `tenant_id`; the tenant is named
//! by the `?tenant=` query parameter or a body's `tenant` field,
//! defaulting to [`DEFAULT_TENANT`] (the receptionist/telephony
//! precedent). Tenant isolation is by 404 / filtering: another
//! tenant's record does not exist as far as the requester is told.
//!
//! Errors: typed JSON `{error, code}` everywhere (400 validation,
//! 401 auth, 404 isolation / missing, 409 not used — no uniqueness
//! invariant is claimed by this slice).
//!
//! Persistence: `il-platform`'s JSON document store (the sibling
//! approach) — one snapshot of every record, atomically rewritten
//! per mutation, so a restart restores the exact state.

use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Tenant used when a request does not name one (the launch business
/// tenant, spec §2.12/§2.13 — as in il-receptionist-service).
pub const DEFAULT_TENANT: &str = "interstitium-labs";

// ---------------------------------------------------------------------------
// Honesty seams
// ---------------------------------------------------------------------------

/// The seam block carried by capability / decision payloads. There is
/// no LLM, ASR, TTS, dialog engine or media in this service; the
/// values are constants, never negotiated or upgraded at runtime.
pub fn seams_json() -> Value {
    json!({
        "llm_seam": "not_wired",
        "asr_seam": "not_wired",
        "tts_seam": "not_wired",
        "dialog_engine": "none",
        "media_seam": "not_wired",
        "answering": "decision_records_only",
    })
}

/// Seam block for CM-19 action payloads. The calendar, SMS and
/// media seams are named, never wired, in this service.
pub fn actions_seams_json() -> Value {
    json!({
        "calendar_seam": "not_wired",
        "sms_seam": "not_wired",
        "messaging_seam": "not_wired",
        "media_seam": "not_wired",
        "actions": "decision_and_request_records_only",
    })
}

/// Seam block for CM-20 language + hygiene payloads. Language
/// detection and spam enforcement are named, never wired, here.
pub fn hygiene_seams_json() -> Value {
    json!({
        "language_detection_seam": "not_wired",
        "detection_engine": "none",
        "translation_seam": "not_wired",
        "enforcement_seam": "not_wired",
        "attendant_seam": "not_wired",
        "media_seam": "not_wired",
        "hygiene": "decision_records_only",
    })
}

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, as il-contacts-service)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the
/// identity it acts as. Only SHA-256 hashes of tokens are held.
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
        for entry in std::env::var("IL_AI_RECEPTIONIST_SERVICE_TOKENS")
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
/// (same mechanism as `il-contacts-service`).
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

pub struct AiReceptionistConfig {
    pub auth: ServiceAuth,
}

impl AiReceptionistConfig {
    pub fn from_env() -> AiReceptionistConfig {
        AiReceptionistConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// A knowledge-base source record: the row's "site content + uploaded
/// documents" as tenant-supplied DATA. `pointer` is an opaque URI /
/// object reference; the pointed-at content is never fetched,
/// scraped or ingested by this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbSource {
    pub id: String,
    pub tenant_id: String,
    /// `site_content` | `uploaded_document`
    pub kind: String,
    pub title: String,
    pub pointer: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl KbSource {
    fn view(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "title": self.title,
            "pointer": self.pointer,
            "content_handling": "pointer_only_never_fetched",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One FAQ entry in a tenant's knowledge base. `answer` is the
/// tenant's stored text and is served verbatim, never generated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaqEntry {
    pub id: String,
    pub tenant_id: String,
    pub question: String,
    pub answer: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// CM-20: language tags as TENANT DATA — the languages this
    /// entry's stored answer text exists in, as declared by the
    /// tenant. Never inferred, never machine-translated.
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl FaqEntry {
    fn view(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "question": self.question,
            "answer": self.answer,
            "tags": self.tags,
            "languages": self.languages,
            "source_id": self.source_id,
            "answer_origin": "tenant_stored_text_verbatim",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One routing rule as data: a match (an intent class, or a
/// caller-stated name) to a destination (a person extension or a
/// queue ref).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub id: String,
    pub tenant_id: String,
    /// `intent` | `caller_name`
    pub kind: String,
    pub match_value: String,
    /// `person_extension` | `queue`
    pub destination_kind: String,
    pub destination_ref: String,
    #[serde(default)]
    pub priority: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl RoutingRule {
    fn view(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "match_value": self.match_value,
            "destination_kind": self.destination_kind,
            "destination_ref": self.destination_ref,
            "priority": self.priority,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// The routing DECISION produced by [`evaluate_routing`] — a pure
/// function of the tenant's rules and the adapter-reported data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingDecision {
    /// `routed` | `no_intent_reported` | `no_rule_matched`
    pub outcome: String,
    #[serde(default)]
    pub destination_kind: Option<String>,
    #[serde(default)]
    pub destination_ref: Option<String>,
    #[serde(default)]
    pub rule_id: Option<String>,
    /// `intent` | `caller_name` — how the matched rule matched.
    #[serde(default)]
    pub matched_by: Option<String>,
    /// The adapter-reported confidence, passed through only when the
    /// adapter reported one; never invented by this service.
    #[serde(default)]
    pub confidence: Option<f64>,
}

impl RoutingDecision {
    fn view(&self) -> Value {
        json!({
            "outcome": self.outcome,
            "destination_kind": self.destination_kind,
            "destination_ref": self.destination_ref,
            "rule_id": self.rule_id,
            "matched_by": self.matched_by,
            "confidence": self.confidence,
            "confidence_origin": if self.confidence.is_some() { "adapter_reported" } else { "not_reported" },
        })
    }
}

/// One weekly window in a tenant hours record. `weekday` is
/// 0 = Sunday .. 6 = Saturday; minutes are minutes into the local
/// day under the record's fixed UTC offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayWindow {
    pub weekday: u8,
    pub start_minute: u16,
    pub end_minute: u16,
}

/// A tenant hours record: weekly windows in a FIXED UTC offset (the
/// CM-2 attendant schedules' simplification). IANA zones / DST are a
/// named remainder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoursRecord {
    pub utc_offset_minutes: i32,
    #[serde(default)]
    pub windows: Vec<DayWindow>,
}

/// The per-tenant coverage record: 24/7 answering expressed as
/// declared configuration data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub tenant_id: String,
    #[serde(default = "default_true")]
    pub always_on: bool,
    #[serde(default)]
    pub hours: Option<HoursRecord>,
    pub updated_at: i64,
}

fn default_true() -> bool {
    true
}

impl Coverage {
    fn view(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "always_on": self.always_on,
            "coverage": if self.always_on { "24/7" } else { "declared_off" },
            "hours": self.hours.as_ref().map(|h| json!({
                "utc_offset_minutes": h.utc_offset_minutes,
                "windows": h.windows.iter().map(|w| json!({
                    "weekday": w.weekday, "start_minute": w.start_minute, "end_minute": w.end_minute
                })).collect::<Vec<_>>(),
                "zone_model": "fixed_utc_offset",
            })),
            "after_hours_basis": if self.hours.is_some() { "computed_from_tenant_hours_record" } else { "no_hours_record_declared_always_on" },
            "seams": seams_json(),
            "updated_at": self.updated_at,
        })
    }
}

/// One answering-session record: the record of one answered call's
/// DECISION flow. No call is actually answered (media seam not
/// wired); the record says so in its view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub tenant_id: String,
    pub caller: String,
    #[serde(default)]
    pub called_number: Option<String>,
    #[serde(default)]
    pub kb_entry_ids_consulted: Vec<String>,
    #[serde(default)]
    pub reported_intent: Option<String>,
    #[serde(default)]
    pub reported_name: Option<String>,
    #[serde(default)]
    pub reported_confidence: Option<f64>,
    pub decision: RoutingDecision,
    #[serde(default)]
    pub after_hours: bool,
    pub created_at: i64,
}

impl Session {
    fn view(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "caller": self.caller,
            "called_number": self.called_number,
            "kb_entry_ids_consulted": self.kb_entry_ids_consulted,
            "reported_intent": self.reported_intent,
            "reported_name": self.reported_name,
            "reported_confidence": self.reported_confidence,
            "intent_origin": "adapter_reported_only",
            "decision": self.decision.view(),
            "outcome": self.decision.outcome,
            "after_hours": self.after_hours,
            "seams": seams_json(),
            "created_at": self.created_at,
        })
    }
}


// ---------------------------------------------------------------------------
// CM-19 models
// ---------------------------------------------------------------------------

/// CM-19: an appointment booking REQUEST tied to a CM-18 session.
/// Status starts `requested` and moves to `confirmed`/`declined`
/// ONLY via an explicit decision ingest. The calendar is a named
/// seam (`calendar_seam: "not_wired"`): il-calendar-service exists
/// but no cross-service call is wired; calendar refs are data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookingRequest {
    pub id: String,
    pub tenant_id: String,
    pub session_id: String,
    /// Requested slot text exactly as reported by the requester.
    pub requested_slot: String,
    pub requester: String,
    #[serde(default)]
    pub calendar_ref: Option<String>,
    /// `requested` | `confirmed` | `declined`
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl BookingRequest {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "session_id": self.session_id,
            "requested_slot": self.requested_slot, "requester": self.requester,
            "calendar_ref": self.calendar_ref, "status": self.status,
            "booked": self.status == "confirmed",
            "booking_claim": if self.status == "confirmed" { "confirmed_by_external_decision_record" } else if self.status == "declined" { "declined_by_external_decision_record" } else { "not_booked_until_external_decision_record" },
            "calendar_seam": "not_wired",
            "created_at": self.created_at, "updated_at": self.updated_at,
        })
    }
}

/// CM-19: an explicit adapter/calendar decision ingest record for a
/// booking request. This record — and only this record — may move a
/// booking out of `requested`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookingDecision {
    pub id: String,
    pub tenant_id: String,
    pub booking_id: String,
    /// `confirmed` | `declined`
    pub decision: String,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub calendar_event_ref: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    pub created_at: i64,
}

impl BookingDecision {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "booking_id": self.booking_id,
            "decision": self.decision, "decided_by": self.decided_by,
            "calendar_event_ref": self.calendar_event_ref, "note": self.note,
            "decision_origin": "explicit_adapter_or_calendar_ingest",
            "calendar_seam": "not_wired", "created_at": self.created_at,
        })
    }
}

/// One caller-supplied intake field as reported (typed schema:
/// a name/value pair; values are never inferred or enriched).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeField {
    pub name: String,
    pub value: String,
}

/// CM-19: an intake/lead capture record. Documented fixed field
/// set: `caller_name`, `contact`, `reason`, plus free
/// `additional_fields` (name/value pairs) as reported.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub caller: String,
    pub caller_name: String,
    pub contact: String,
    pub reason: String,
    #[serde(default)]
    pub additional_fields: Vec<IntakeField>,
    pub created_at: i64,
}

impl IntakeRecord {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "session_id": self.session_id,
            "caller": self.caller, "caller_name": self.caller_name, "contact": self.contact,
            "reason": self.reason,
            "additional_fields": self.additional_fields.iter().map(|f| json!({"name": f.name, "value": f.value})).collect::<Vec<_>>(),
            "field_set": "fixed:caller_name,contact,reason+additional_fields(name,value)",
            "fields_origin": "caller_supplied_as_reported", "enrichment": "none",
            "created_at": self.created_at,
        })
    }
}

/// CM-19: an SMS follow-up RECORD. Never delivered here:
/// `delivery_state` is always `not_delivered` and the CM-11/CM-12
/// messaging seam is not called cross-service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowUpRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub intake_id: Option<String>,
    /// Recipient = caller number as reported.
    pub recipient: String,
    #[serde(default)]
    pub template_ref: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    pub created_at: i64,
}

impl FollowUpRecord {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "session_id": self.session_id,
            "intake_id": self.intake_id, "recipient": self.recipient,
            "template_ref": self.template_ref, "text": self.text,
            "delivery_state": "not_delivered", "sms_seam": "not_wired",
            "messaging_seam": "not_wired", "created_at": self.created_at,
        })
    }
}

/// CM-19: an after-hours action DECISION record. `after_hours` is
/// computed by the CM-18 [`is_after_hours`] pure function (reused,
/// not duplicated); the action set is a decision, not an execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AfterHoursAction {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub caller: String,
    pub after_hours: bool,
    #[serde(default)]
    pub actions: Vec<String>,
    pub evaluated_at_unix: i64,
    pub created_at: i64,
}

impl AfterHoursAction {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "session_id": self.session_id,
            "caller": self.caller, "after_hours": self.after_hours, "actions": self.actions,
            "outcome": if self.after_hours { "after_hours_actions_decided" } else { "within_hours_no_after_hours_actions" },
            "decision_state": "decision_record_only",
            "after_hours_basis": "cm18_is_after_hours_pure_function",
            "evaluated_at_unix": self.evaluated_at_unix, "created_at": self.created_at,
            "seams": actions_seams_json(),
        })
    }
}

/// CM-19: a call-queue overflow DECISION record — the destination
/// CM-5's overflow target points at. Decision only; no call moves.
/// Carries the CM-18 session it produced (`session_id`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverflowDecision {
    pub id: String,
    pub tenant_id: String,
    pub queue_ref: String,
    pub caller: String,
    #[serde(default)]
    pub wait_seconds_reported: Option<i64>,
    #[serde(default)]
    pub queue_position_reported: Option<i64>,
    pub session_id: String,
    pub created_at: i64,
}

impl OverflowDecision {
    fn view(&self, session: &Session) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "queue_ref": self.queue_ref,
            "caller": self.caller,
            "wait_seconds_reported": self.wait_seconds_reported,
            "queue_position_reported": self.queue_position_reported,
            "wait_data_origin": "as_reported",
            "destination": "ai_receptionist",
            "session_id": self.session_id,
            "session": session.view(),
            "decision": session.decision.view(),
            "outcome": session.decision.outcome,
            "call_moved": false, "decision_state": "decision_record_only",
            "created_at": self.created_at, "seams": actions_seams_json(),
        })
    }
}

/// CM-19: a warm-transfer record carrying the context bundle.
/// `running_summary` is adapter/operator-reported text stored
/// verbatim — NEVER generated here. Never executed:
/// `transfer_state` is always `requested_not_executed`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub caller_name: String,
    pub reason: String,
    pub running_summary: String,
    #[serde(default)]
    pub destination_ref: Option<String>,
    pub created_at: i64,
}

impl TransferRecord {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "session_id": self.session_id,
            "context": {
                "caller_name": self.caller_name, "reason": self.reason,
                "running_summary": self.running_summary,
                "summary_origin": "adapter_or_operator_reported_verbatim",
            },
            "caller_name": self.caller_name, "reason": self.reason,
            "running_summary": self.running_summary,
            "destination_ref": self.destination_ref,
            "transfer_state": "requested_not_executed", "media_seam": "not_wired",
            "created_at": self.created_at,
        })
    }
}


// ---------------------------------------------------------------------------
// CM-20 models — language state + spam/robocall hygiene
// ---------------------------------------------------------------------------

/// CM-20: per-tenant supported-language configuration. The tenant
/// DECLARES which languages its KB covers and, optionally, a
/// fallback language (tenant data). No language is ever detected,
/// guessed or defaulted by this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageConfig {
    pub tenant_id: String,
    #[serde(default)]
    pub supported_languages: Vec<String>,
    #[serde(default)]
    pub fallback_language: Option<String>,
    pub updated_at: i64,
}

impl LanguageConfig {
    fn view(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "supported_languages": self.supported_languages,
            "fallback_language": self.fallback_language,
            "config_origin": "tenant_declared",
            "language_detection_seam": "not_wired",
            "detection_engine": "none",
            "updated_at": self.updated_at,
        })
    }
}

/// One reported language event in a session's switch history,
/// stored in report order. `language` + `source` are exactly what
/// the adapter reported; `outcome` / `effective_language` come from
/// the pure [`language_coverage_outcome`] check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageSwitchEvent {
    pub language: String,
    pub source: String,
    /// `language_covered` | `language_not_covered` |
    /// `language_coverage_not_configured`
    pub outcome: String,
    #[serde(default)]
    pub effective_language: Option<String>,
    pub fallback_applied: bool,
    pub recorded_at: i64,
}

/// CM-20: the per-session language record. With no events the
/// session has NO language: the view reports `language: null` with
/// the typed state `no_language_reported`, never a guessed default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLanguage {
    pub id: String,
    pub tenant_id: String,
    pub session_id: String,
    #[serde(default)]
    pub history: Vec<LanguageSwitchEvent>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl SessionLanguage {
    fn current(&self) -> Option<&LanguageSwitchEvent> {
        self.history.last()
    }
    fn view(&self) -> Value {
        let cur = self.current();
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "language": cur.map(|e| Value::String(e.language.clone())).unwrap_or(Value::Null),
            "language_source": cur.map(|e| e.source.clone()),
            "language_origin": "adapter_reported_only",
            "state": if cur.is_some() { "language_reported" } else { "no_language_reported" },
            "effective_language": cur.and_then(|e| e.effective_language.clone()),
            "coverage_outcome": cur.map(|e| e.outcome.clone()),
            "fallback_applied": cur.map(|e| e.fallback_applied).unwrap_or(false),
            "switch_history": self.history.iter().map(|e| json!({
                "language": e.language, "source": e.source,
                "outcome": e.outcome, "effective_language": e.effective_language,
                "fallback_applied": e.fallback_applied, "recorded_at": e.recorded_at,
            })).collect::<Vec<_>>(),
            "language_detection_seam": "not_wired",
            "detection_engine": "none",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// The typed view of a session that has NO language record at all:
/// `language: null`, state `no_language_reported`. A language is
/// never guessed or defaulted.
fn no_language_view(tenant: &str, session_id: &str) -> Value {
    json!({
        "id": Value::Null,
        "tenant_id": tenant,
        "session_id": session_id,
        "language": Value::Null,
        "language_source": Value::Null,
        "language_origin": "adapter_reported_only",
        "state": "no_language_reported",
        "effective_language": Value::Null,
        "coverage_outcome": Value::Null,
        "fallback_applied": false,
        "switch_history": [],
        "language_detection_seam": "not_wired",
        "detection_engine": "none",
    })
}

/// CM-20: per-tenant spam-scoring configuration — the thresholds
/// the pure evaluation compares against (tenant data).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamConfig {
    pub tenant_id: String,
    pub flag_threshold: f64,
    pub block_threshold: f64,
    pub updated_at: i64,
}

impl SpamConfig {
    fn view(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "flag_threshold": self.flag_threshold,
            "block_threshold": self.block_threshold,
            "config_origin": "tenant_configured",
            "enforcement_seam": "not_wired",
            "updated_at": self.updated_at,
        })
    }
}

fn default_spam_thresholds() -> (f64, f64) {
    (0.40, 0.70)
}

/// Adapter-reported spam signals ONLY. Every field is optional:
/// a field the adapter did not report stays `None` and is listed
/// as `not_reported` by the evaluation — never synthesised.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SpamSignals {
    #[serde(default)]
    pub stir_shaken_attestation: Option<String>,
    #[serde(default)]
    pub caller_id_reputation_score: Option<f64>,
    #[serde(default)]
    pub call_pattern_flags: Vec<String>,
}

/// One scored (or explicitly not-reported) component of a spam
/// evaluation. `reported_input` is exactly what the adapter
/// reported (or null); every component names its reported input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamComponent {
    pub name: String,
    pub reported_input: Value,
    /// `scored` | `not_reported`
    pub status: String,
    #[serde(default)]
    pub risk: Option<f64>,
    pub weight: f64,
}

/// The result of the pure [`evaluate_spam`] function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamEvaluation {
    /// Weighted average over SCORED components only (weights
    /// renormalised); `None` when nothing was reported.
    #[serde(default)]
    pub score: Option<f64>,
    /// `allow` | `flag` | `block_recommended` |
    /// `unscored_no_signals_reported`
    pub verdict: String,
    pub components: Vec<SpamComponent>,
    pub not_reported: Vec<String>,
    pub unrecognized_flags: Vec<String>,
    pub flag_threshold: f64,
    pub block_threshold: f64,
    /// `tenant_configured` | `service_defaults_no_tenant_config`
    pub thresholds_origin: String,
}

/// CM-20: a spam/robocall hygiene VERDICT RECORD. It never blocks
/// a live call: `enforcement_seam` is `not_wired` and the CM-2
/// attendant-layer refs are carried as DATA (the attendant layer
/// in il-receptionist-service is where enforcement would live).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpamVerdictRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub caller: String,
    pub signals: SpamSignals,
    pub evaluation: SpamEvaluation,
    #[serde(default)]
    pub attendant_queue_ref: Option<String>,
    #[serde(default)]
    pub attendant_extension_ref: Option<String>,
    pub created_at: i64,
}

impl SpamVerdictRecord {
    fn view(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "caller": self.caller,
            "signals": {
                "stir_shaken_attestation": self.signals.stir_shaken_attestation,
                "caller_id_reputation_score": self.signals.caller_id_reputation_score,
                "call_pattern_flags": self.signals.call_pattern_flags,
                "signals_origin": "adapter_reported_only",
            },
            "score": self.evaluation.score,
            "verdict": self.evaluation.verdict,
            "components": self.evaluation.components.iter().map(|c| json!({
                "name": c.name, "reported_input": c.reported_input,
                "status": c.status, "risk": c.risk, "weight": c.weight,
            })).collect::<Vec<_>>(),
            "not_reported": self.evaluation.not_reported,
            "unrecognized_flags": self.evaluation.unrecognized_flags,
            "flag_threshold": self.evaluation.flag_threshold,
            "block_threshold": self.evaluation.block_threshold,
            "thresholds_origin": self.evaluation.thresholds_origin,
            "missing_signal_rule": "unscored_components_contribute_nothing_and_are_listed_as_not_reported; score_is_weighted_average_over_scored_components_only",
            "enforcement_seam": "not_wired",
            "call_blocked": false,
            "attendant_layer": "cm2_il_receptionist_service",
            "attendant_queue_ref": self.attendant_queue_ref,
            "attendant_extension_ref": self.attendant_extension_ref,
            "attendant_refs_origin": "carried_as_data_no_cross_service_call",
            "created_at": self.created_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    #[serde(default)]
    sources: BTreeMap<String, KbSource>,
    #[serde(default)]
    faqs: BTreeMap<String, FaqEntry>,
    #[serde(default)]
    rules: BTreeMap<String, RoutingRule>,
    #[serde(default)]
    coverage: BTreeMap<String, Coverage>,
    #[serde(default)]
    sessions: BTreeMap<String, Session>,
    #[serde(default)]
    bookings: BTreeMap<String, BookingRequest>,
    #[serde(default)]
    booking_decisions: BTreeMap<String, BookingDecision>,
    #[serde(default)]
    intakes: BTreeMap<String, IntakeRecord>,
    #[serde(default)]
    follow_ups: BTreeMap<String, FollowUpRecord>,
    #[serde(default)]
    after_hours_actions: BTreeMap<String, AfterHoursAction>,
    #[serde(default)]
    overflow_decisions: BTreeMap<String, OverflowDecision>,
    #[serde(default)]
    transfers: BTreeMap<String, TransferRecord>,
    #[serde(default)]
    language_configs: BTreeMap<String, LanguageConfig>,
    #[serde(default)]
    session_languages: BTreeMap<String, SessionLanguage>,
    #[serde(default)]
    spam_configs: BTreeMap<String, SpamConfig>,
    #[serde(default)]
    spam_verdicts: BTreeMap<String, SpamVerdictRecord>,
}

struct Shared {
    data: Mutex<StoreData>,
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
// Pure functions (evaluation core — no I/O, no state)
// ---------------------------------------------------------------------------

/// Evaluate the routing decision for one call from the tenant's
/// rules and the adapter-reported data. Pure and deterministic:
///
/// - no reported intent and no reported name → `no_intent_reported`,
///   unrouted (a route is never guessed);
/// - a reported name is matched against `caller_name` rules first
///   (exact, case-insensitive), then a reported intent against
///   `intent` rules; within a kind, higher priority wins and ties
///   break by rule id;
/// - reported data with no matching rule → `no_rule_matched`,
///   unrouted;
/// - `confidence` in the decision is exactly the adapter-reported
///   confidence (possibly `None`) — never invented.
pub fn evaluate_routing(
    rules: &[RoutingRule],
    tenant: &str,
    reported_intent: Option<&str>,
    reported_name: Option<&str>,
    reported_confidence: Option<f64>,
) -> RoutingDecision {
    let unrouted = |outcome: &str| RoutingDecision {
        outcome: outcome.to_string(),
        destination_kind: None,
        destination_ref: None,
        rule_id: None,
        matched_by: None,
        confidence: reported_confidence,
    };
    if reported_intent.is_none() && reported_name.is_none() {
        return unrouted("no_intent_reported");
    }
    let mut tenant_rules: Vec<&RoutingRule> =
        rules.iter().filter(|r| r.tenant_id == tenant).collect();
    // Deterministic order: priority descending, then id ascending.
    tenant_rules.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.id.cmp(&b.id)));
    let find = |kind: &str, value: &str| -> Option<&RoutingRule> {
        tenant_rules
            .iter()
            .find(|r| r.kind == kind && r.match_value.eq_ignore_ascii_case(value))
            .copied()
    };
    let matched = reported_name
        .and_then(|name| find("caller_name", name).map(|r| (r, "caller_name")))
        .or_else(|| reported_intent.and_then(|i| find("intent", i).map(|r| (r, "intent"))));
    match matched {
        Some((rule, matched_by)) => RoutingDecision {
            outcome: "routed".to_string(),
            destination_kind: Some(rule.destination_kind.clone()),
            destination_ref: Some(rule.destination_ref.clone()),
            rule_id: Some(rule.id.clone()),
            matched_by: Some(matched_by.to_string()),
            confidence: reported_confidence,
        },
        None => unrouted("no_rule_matched"),
    }
}

/// Whether `text` matches a stored FAQ entry for lookup: a
/// case-insensitive substring match over the entry's question or any
/// of its tags. An empty query matches nothing (a lookup must ask
/// something).
pub fn faq_matches(entry: &FaqEntry, text: &str) -> bool {
    let q = text.trim().to_lowercase();
    if q.is_empty() {
        return false;
    }
    entry.question.to_lowercase().contains(&q)
        || entry.tags.iter().any(|t| t.to_lowercase().contains(&q))
}

/// Weekday (0 = Sunday .. 6 = Saturday) of a unix timestamp under a
/// fixed UTC offset in minutes. 1970-01-01 was a Thursday (= 4).
pub fn weekday_of(at_unix: i64, utc_offset_minutes: i32) -> u8 {
    let local = at_unix + (utc_offset_minutes as i64) * 60;
    let days = local.div_euclid(86_400);
    (days + 4).rem_euclid(7) as u8
}

/// Minute into the local day of a unix timestamp under a fixed UTC
/// offset in minutes.
pub fn minute_of_day(at_unix: i64, utc_offset_minutes: i32) -> u16 {
    let local = at_unix + (utc_offset_minutes as i64) * 60;
    (local.rem_euclid(86_400) / 60) as u16
}

/// Whether `at_unix` falls outside the tenant hours record's weekly
/// windows (after hours). Pure. A window with
/// `end_minute <= start_minute` wraps past midnight and is matched
/// against the following weekday's early minutes via its start day.
pub fn is_after_hours(hours: &HoursRecord, at_unix: i64) -> bool {
    let weekday = weekday_of(at_unix, hours.utc_offset_minutes);
    let minute = minute_of_day(at_unix, hours.utc_offset_minutes);
    let prev_weekday = (weekday + 6) % 7;
    for w in &hours.windows {
        if w.end_minute > w.start_minute {
            if w.weekday == weekday && minute >= w.start_minute && minute < w.end_minute {
                return false;
            }
        } else {
            // Wrapping window: evening part on its own weekday,
            // early-morning part on the next weekday.
            if w.weekday == weekday && minute >= w.start_minute {
                return false;
            }
            if w.weekday == prev_weekday && minute < w.end_minute {
                return false;
            }
        }
    }
    true
}

/// CM-19 pure: the booking status a decision ingest produces, or
/// `None` when the transition is not allowed. A booking may leave
/// `requested` ONLY to `confirmed`/`declined` via a decision; no
/// other transition exists (a request never self-confirms).
pub fn booking_transition(current: &str, decision: &str) -> Option<String> {
    match (current, decision) {
        ("requested", "confirmed") => Some("confirmed".to_string()),
        ("requested", "declined") => Some("declined".to_string()),
        _ => None,
    }
}

/// CM-19 pure: the after-hours action set for a session. Consumes
/// the boolean the CM-18 [`is_after_hours`] function computes; it
/// contains no schedule logic of its own.
pub fn after_hours_action_set(after_hours: bool) -> Vec<String> {
    if after_hours {
        vec!["intake_capture".to_string(), "sms_follow_up_record".to_string()]
    } else {
        Vec::new()
    }
}

/// CM-19 pure: evaluate after-hours actions from a tenant hours
/// record (or its absence, which is never after hours — the CM-18
/// session rule) at `at_unix`, reusing [`is_after_hours`] and
/// [`after_hours_action_set`].
pub fn evaluate_after_hours(
    hours: Option<&HoursRecord>,
    at_unix: i64,
) -> (bool, Vec<String>) {
    let after = match hours {
        Some(h) => is_after_hours(h, at_unix),
        None => false,
    };
    (after, after_hours_action_set(after))
}


// ---------------------------------------------------------------------------
// CM-20 pure functions (evaluation core — no I/O, no state)
// ---------------------------------------------------------------------------

/// CM-20 pure: whether a stored FAQ answer exists in `language` —
/// a case-insensitive check over the entry's tenant-declared
/// language tags ONLY. A missing tag means the answer is reported
/// as not available in that language; nothing is translated.
pub fn answer_available_in_language(entry: &FaqEntry, language: &str) -> bool {
    let lang = language.trim();
    !lang.is_empty() && entry.languages.iter().any(|l| l.eq_ignore_ascii_case(lang))
}

/// The typed outcome of checking one adapter-reported language
/// against a tenant's declared language coverage.
#[derive(Debug, Clone, PartialEq)]
pub struct LanguageCoverageOutcome {
    /// `language_covered` | `language_not_covered` |
    /// `language_coverage_not_configured`
    pub outcome: String,
    /// The language the session continues in: the reported
    /// language when covered (or when no coverage is configured),
    /// the tenant-configured fallback when not covered and a
    /// fallback exists, otherwise `None`.
    pub effective_language: Option<String>,
    pub fallback_applied: bool,
}

/// CM-20 pure: the coverage outcome for one reported language.
/// The fallback is used ONLY when the tenant configured one; this
/// function invents no language and detects nothing.
pub fn language_coverage_outcome(
    config: Option<&LanguageConfig>,
    reported_language: &str,
) -> LanguageCoverageOutcome {
    let reported = reported_language.trim().to_string();
    let Some(cfg) = config else {
        return LanguageCoverageOutcome {
            outcome: "language_coverage_not_configured".to_string(),
            effective_language: Some(reported),
            fallback_applied: false,
        };
    };
    if cfg.supported_languages.iter().any(|l| l.eq_ignore_ascii_case(&reported)) {
        // Report the tenant's canonical declared tag.
        let canonical = cfg
            .supported_languages
            .iter()
            .find(|l| l.eq_ignore_ascii_case(&reported))
            .cloned()
            .unwrap_or(reported);
        LanguageCoverageOutcome {
            outcome: "language_covered".to_string(),
            effective_language: Some(canonical),
            fallback_applied: false,
        }
    } else {
        match &cfg.fallback_language {
            Some(fb) if !fb.trim().is_empty() => LanguageCoverageOutcome {
                outcome: "language_not_covered".to_string(),
                effective_language: Some(fb.clone()),
                fallback_applied: true,
            },
            _ => LanguageCoverageOutcome {
                outcome: "language_not_covered".to_string(),
                effective_language: None,
                fallback_applied: false,
            },
        }
    }
}

/// Known adapter-reported call-pattern flags and the risk each
/// contributes is NOT per-flag: the flags component risk is
/// `min(1.0, 0.5 * known_flag_count)` (see [`evaluate_spam`]).
/// Flags outside this set are reported as unrecognized and
/// contribute nothing.
pub const KNOWN_CALL_PATTERN_FLAGS: &[&str] = &[
    "high_call_volume",
    "neighbor_spoofing_suspected",
    "short_duration_pattern",
    "repeated_unanswered",
    "invalid_number_format",
    "caller_id_mismatch",
];

/// CM-20 pure: the spam/robocall scoring EVALUATION over
/// adapter-reported signals ONLY, against tenant thresholds.
///
/// Documented scoring rule:
/// - components and weights: `stir_shaken_attestation` 0.40,
///   `caller_id_reputation` 0.40, `call_pattern_flags` 0.20;
/// - attestation risk: `A` 0.0, `B` 0.25, `C` 0.50, any other
///   reported value (incl. `none`) 0.75;
/// - reputation risk: `1.0 - reported_score`, with the reported
///   score clamped to 0.0..=1.0;
/// - flags risk: `min(1.0, 0.5 * known_flag_count)`; unknown
///   flags are listed as unrecognized and contribute nothing;
/// - a component whose signal was not reported contributes
///   NOTHING: it is listed in `not_reported` and the final score
///   is the weighted average over the scored components only
///   (their weights renormalised to sum 1);
/// - no scored components → `score: None`, verdict
///   `unscored_no_signals_reported`;
/// - verdicts: score >= block → `block_recommended`, score >=
///   flag → `flag`, otherwise `allow`. A verdict is a decision
///   record only — this function blocks nothing.
pub fn evaluate_spam(
    signals: &SpamSignals,
    flag_threshold: f64,
    block_threshold: f64,
    thresholds_origin: &str,
) -> SpamEvaluation {
    let mut components: Vec<SpamComponent> = Vec::new();
    let mut not_reported: Vec<String> = Vec::new();
    // Attestation component (weight 0.40).
    match &signals.stir_shaken_attestation {
        Some(att) => {
            let risk = match att.trim().to_ascii_uppercase().as_str() {
                "A" => 0.0,
                "B" => 0.25,
                "C" => 0.50,
                _ => 0.75,
            };
            components.push(SpamComponent {
                name: "stir_shaken_attestation".to_string(),
                reported_input: json!(att),
                status: "scored".to_string(),
                risk: Some(risk),
                weight: 0.40,
            });
        }
        None => {
            not_reported.push("stir_shaken_attestation".to_string());
            components.push(SpamComponent {
                name: "stir_shaken_attestation".to_string(),
                reported_input: Value::Null,
                status: "not_reported".to_string(),
                risk: None,
                weight: 0.40,
            });
        }
    }
    // Caller-ID reputation component (weight 0.40).
    match signals.caller_id_reputation_score {
        Some(rep_score) => {
            let clamped = rep_score.clamp(0.0, 1.0);
            components.push(SpamComponent {
                name: "caller_id_reputation".to_string(),
                reported_input: json!(rep_score),
                status: "scored".to_string(),
                risk: Some(1.0 - clamped),
                weight: 0.40,
            });
        }
        None => {
            not_reported.push("caller_id_reputation".to_string());
            components.push(SpamComponent {
                name: "caller_id_reputation".to_string(),
                reported_input: Value::Null,
                status: "not_reported".to_string(),
                risk: None,
                weight: 0.40,
            });
        }
    }
    // Call-pattern flags component (weight 0.20).
    let mut unrecognized_flags: Vec<String> = Vec::new();
    if signals.call_pattern_flags.is_empty() {
        not_reported.push("call_pattern_flags".to_string());
        components.push(SpamComponent {
            name: "call_pattern_flags".to_string(),
            reported_input: Value::Null,
            status: "not_reported".to_string(),
            risk: None,
            weight: 0.20,
        });
    } else {
        let mut known = 0usize;
        for f in &signals.call_pattern_flags {
            if KNOWN_CALL_PATTERN_FLAGS.iter().any(|k| k.eq_ignore_ascii_case(f.trim())) {
                known += 1;
            } else {
                unrecognized_flags.push(f.clone());
            }
        }
        let risk = ((known as f64) * 0.5).min(1.0);
        components.push(SpamComponent {
            name: "call_pattern_flags".to_string(),
            reported_input: json!(signals.call_pattern_flags),
            status: "scored".to_string(),
            risk: Some(risk),
            weight: 0.20,
        });
    }
    let scored_weight: f64 = components.iter().filter(|c| c.status == "scored").map(|c| c.weight).sum();
    let score = if scored_weight > 0.0 {
        let weighted: f64 = components
            .iter()
            .filter(|c| c.status == "scored")
            .map(|c| c.risk.unwrap_or(0.0) * c.weight)
            .sum();
        Some(weighted / scored_weight)
    } else {
        None
    };
    let verdict = match score {
        None => "unscored_no_signals_reported".to_string(),
        Some(sc) if sc >= block_threshold => "block_recommended".to_string(),
        Some(sc) if sc >= flag_threshold => "flag".to_string(),
        Some(_) => "allow".to_string(),
    };
    SpamEvaluation {
        score,
        verdict,
        components,
        not_reported,
        unrecognized_flags,
        flag_threshold,
        block_threshold,
        thresholds_origin: thresholds_origin.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Typed errors + request helpers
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

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find_map(|(k, v)| {
        if k == key && !v.is_empty() {
            // Decode the escapes the suite's own clients emit (%2B is
            // a literal '+', %20 / '+' are spaces in free-text values).
            Some(
                v.replace("%2B", "\u{1}")
                    .replace("%2b", "\u{1}")
                    .replace("%20", " ")
                    .replace('+', " ")
                    .replace('\u{1}', "+"),
            )
        } else {
            None
        }
    })
}

fn tenant_param(request: &Request) -> String {
    query_param(&request.query, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string())
}

/// The effective tenant for a write: a body's `tenant` field when it
/// names one, else the query parameter / default.
fn body_tenant(body_tenant: &Option<String>, request: &Request) -> String {
    match body_tenant {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => tenant_param(request),
    }
}

fn require_nonempty(value: &str, code: &str, field: &str) -> Result<String, Response> {
    let v = value.trim().to_string();
    if v.is_empty() {
        Err(bad_request(code, format!("{field} must not be empty")))
    } else {
        Ok(v)
    }
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SourceBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    pointer: String,
}

#[derive(Debug, Deserialize)]
struct FaqBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    question: String,
    #[serde(default)]
    answer: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    languages: Vec<String>,
    #[serde(default)]
    source_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    match_value: String,
    #[serde(default)]
    destination_kind: String,
    #[serde(default)]
    destination_ref: String,
    #[serde(default)]
    priority: i64,
}

#[derive(Debug, Deserialize)]
struct EvaluateBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    reported_intent: Option<String>,
    #[serde(default)]
    reported_name: Option<String>,
    #[serde(default)]
    reported_confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct CoverageBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default = "default_true")]
    always_on: bool,
    #[serde(default)]
    hours: Option<HoursRecord>,
}

#[derive(Debug, Deserialize)]
struct SessionBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    caller: String,
    #[serde(default)]
    called_number: Option<String>,
    #[serde(default)]
    kb_entry_ids_consulted: Vec<String>,
    #[serde(default)]
    reported_intent: Option<String>,
    #[serde(default)]
    reported_name: Option<String>,
    #[serde(default)]
    reported_confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct BookingBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    requested_slot: String,
    #[serde(default)]
    requester: String,
    #[serde(default)]
    calendar_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BookingDecisionBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    decision: String,
    #[serde(default)]
    decided_by: Option<String>,
    #[serde(default)]
    calendar_event_ref: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IntakeBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    caller: String,
    #[serde(default)]
    caller_name: String,
    #[serde(default)]
    contact: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    additional_fields: Vec<IntakeField>,
}

#[derive(Debug, Deserialize)]
struct FollowUpBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    intake_id: Option<String>,
    #[serde(default)]
    recipient: String,
    #[serde(default)]
    template_ref: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AfterHoursBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    at_unix: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct OverflowBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    queue_ref: String,
    #[serde(default)]
    caller: String,
    #[serde(default)]
    wait_seconds_reported: Option<i64>,
    #[serde(default)]
    queue_position_reported: Option<i64>,
    #[serde(default)]
    called_number: Option<String>,
    #[serde(default)]
    reported_intent: Option<String>,
    #[serde(default)]
    reported_name: Option<String>,
    #[serde(default)]
    reported_confidence: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct TransferBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    caller_name: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    running_summary: String,
    #[serde(default)]
    destination_ref: Option<String>,
}


#[derive(Debug, Deserialize)]
struct LanguageConfigBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    supported_languages: Vec<String>,
    #[serde(default)]
    fallback_language: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LanguageReportBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    reported_language: String,
    #[serde(default)]
    reported_source: String,
}

#[derive(Debug, Deserialize)]
struct SpamConfigBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    flag_threshold: Option<f64>,
    #[serde(default)]
    block_threshold: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct SpamEvaluateBody {
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    caller: String,
    #[serde(default)]
    signals: SpamSignals,
    #[serde(default)]
    attendant_queue_ref: Option<String>,
    #[serde(default)]
    attendant_extension_ref: Option<String>,
}

fn validate_session_ref(data: &StoreData, tenant: &str, session_id: &str) -> Result<(), Response> {
    match data.sessions.get(session_id) {
        Some(s) if s.tenant_id == tenant => Ok(()),
        _ => Err(bad_request("invalid_session", format!("session {session_id} is not a session of this tenant"))),
    }
}

fn validate_optional_refs(
    data: &StoreData,
    tenant: &str,
    session_id: &Option<String>,
    intake_id: &Option<String>,
) -> Result<(), Response> {
    if let Some(id) = session_id {
        validate_session_ref(data, tenant, id)?;
    }
    if let Some(id) = intake_id {
        match data.intakes.get(id) {
            Some(i) if i.tenant_id == tenant => {}
            _ => return Err(bad_request("invalid_intake", format!("intake {id} is not an intake of this tenant"))),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers — KB sources
// ---------------------------------------------------------------------------

fn create_source(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: SourceBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let kind = match body.kind.trim() {
        "site_content" | "uploaded_document" => body.kind.trim().to_string(),
        _ => {
            return bad_request(
                "invalid_source_kind",
                "kind must be site_content or uploaded_document",
            )
        }
    };
    let title = match require_nonempty(&body.title, "invalid_title", "title") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pointer = match require_nonempty(&body.pointer, "invalid_pointer", "pointer") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = now_unix();
    let source = KbSource {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        kind,
        title,
        pointer,
        created_at: now,
        updated_at: now,
    };
    let view = source.view();
    let mut data = shared.data.lock().unwrap();
    data.sources.insert(source.id.clone(), source);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_sources(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data
        .sources
        .values()
        .filter(|s| s.tenant_id == tenant)
        .map(|s| s.view())
        .collect();
    Response::json(200, json!({ "tenant_id": tenant, "sources": items }))
}

fn get_source(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.sources.get(id) {
        Some(s) if s.tenant_id == tenant => Response::json(200, s.view()),
        _ => not_found("kb source"),
    }
}

fn update_source(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: SourceBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let kind = match body.kind.trim() {
        "site_content" | "uploaded_document" => body.kind.trim().to_string(),
        _ => {
            return bad_request(
                "invalid_source_kind",
                "kind must be site_content or uploaded_document",
            )
        }
    };
    let title = match require_nonempty(&body.title, "invalid_title", "title") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let pointer = match require_nonempty(&body.pointer, "invalid_pointer", "pointer") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(existing) = data.sources.get(id) else {
        return not_found("kb source");
    };
    if existing.tenant_id != tenant {
        return not_found("kb source");
    }
    let mut updated = existing.clone();
    updated.kind = kind;
    updated.title = title;
    updated.pointer = pointer;
    updated.updated_at = now_unix();
    let view = updated.view();
    data.sources.insert(id.to_string(), updated);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_source(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let mut data = shared.data.lock().unwrap();
    match data.sources.get(id) {
        Some(s) if s.tenant_id == tenant => {
            data.sources.remove(id);
            shared.persist(&data);
            Response::json(200, json!({ "deleted": true, "id": id }))
        }
        _ => not_found("kb source"),
    }
}

// ---------------------------------------------------------------------------
// Handlers — FAQ entries + lookup
// ---------------------------------------------------------------------------

fn validate_faq_body(
    data: &StoreData,
    tenant: &str,
    body: &FaqBody,
) -> Result<(String, String), Response> {
    let question = require_nonempty(&body.question, "invalid_question", "question")?;
    let answer = require_nonempty(&body.answer, "invalid_answer", "answer")?;
    if let Some(source_id) = &body.source_id {
        match data.sources.get(source_id) {
            Some(s) if s.tenant_id == tenant => {}
            _ => return Err(bad_request("invalid_source_id", "source_id names no KB source of this tenant")),
        }
    }
    Ok((question, answer))
}

fn create_faq(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: FaqBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let mut data = shared.data.lock().unwrap();
    let (question, answer) = match validate_faq_body(&data, &tenant, &body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = now_unix();
    let entry = FaqEntry {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        question,
        answer,
        tags: body.tags.clone(),
        languages: body.languages.clone(),
        source_id: body.source_id.clone(),
        created_at: now,
        updated_at: now,
    };
    let view = entry.view();
    data.faqs.insert(entry.id.clone(), entry);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_faqs(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let tag = query_param(&request.query, "tag");
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data
        .faqs
        .values()
        .filter(|f| f.tenant_id == tenant)
        .filter(|f| match &tag {
            Some(t) => f.tags.iter().any(|x| x.eq_ignore_ascii_case(t)),
            None => true,
        })
        .map(|f| f.view())
        .collect();
    Response::json(200, json!({ "tenant_id": tenant, "faqs": items }))
}

fn lookup_faq(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let Some(q) = query_param(&request.query, "q") else {
        return bad_request("missing_query", "a q query parameter is required");
    };
    let data = shared.data.lock().unwrap();
    let matches: Vec<Value> = data
        .faqs
        .values()
        .filter(|f| f.tenant_id == tenant && faq_matches(f, &q))
        .map(|f| f.view())
        .collect();
    Response::json(
        200,
        json!({
            "tenant_id": tenant,
            "query": q,
            "matches": matches,
            "answer_origin": "tenant_stored_text_verbatim",
            "seams": seams_json(),
        }),
    )
}

fn get_faq(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.faqs.get(id) {
        Some(f) if f.tenant_id == tenant => Response::json(200, f.view()),
        _ => not_found("faq entry"),
    }
}

fn update_faq(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: FaqBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let mut data = shared.data.lock().unwrap();
    let Some(existing) = data.faqs.get(id).cloned() else {
        return not_found("faq entry");
    };
    if existing.tenant_id != tenant {
        return not_found("faq entry");
    }
    let (question, answer) = match validate_faq_body(&data, &tenant, &body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut updated = existing;
    updated.question = question;
    updated.answer = answer;
    updated.tags = body.tags.clone();
    updated.languages = body.languages.clone();
    updated.source_id = body.source_id.clone();
    updated.updated_at = now_unix();
    let view = updated.view();
    data.faqs.insert(id.to_string(), updated);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_faq(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let mut data = shared.data.lock().unwrap();
    match data.faqs.get(id) {
        Some(f) if f.tenant_id == tenant => {
            data.faqs.remove(id);
            shared.persist(&data);
            Response::json(200, json!({ "deleted": true, "id": id }))
        }
        _ => not_found("faq entry"),
    }
}

// ---------------------------------------------------------------------------
// Handlers — routing rules + evaluate
// ---------------------------------------------------------------------------

fn validate_rule_body(body: &RuleBody) -> Result<(String, String, String, String), Response> {
    let kind = match body.kind.trim() {
        "intent" | "caller_name" => body.kind.trim().to_string(),
        _ => return Err(bad_request("invalid_rule_kind", "kind must be intent or caller_name")),
    };
    let destination_kind = match body.destination_kind.trim() {
        "person_extension" | "queue" => body.destination_kind.trim().to_string(),
        _ => {
            return Err(bad_request(
                "invalid_destination_kind",
                "destination_kind must be person_extension or queue",
            ))
        }
    };
    let match_value = require_nonempty(&body.match_value, "invalid_match_value", "match_value")?;
    let destination_ref =
        require_nonempty(&body.destination_ref, "invalid_destination_ref", "destination_ref")?;
    Ok((kind, match_value, destination_kind, destination_ref))
}

fn create_rule(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: RuleBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let (kind, match_value, destination_kind, destination_ref) = match validate_rule_body(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = now_unix();
    let rule = RoutingRule {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        kind,
        match_value,
        destination_kind,
        destination_ref,
        priority: body.priority,
        created_at: now,
        updated_at: now,
    };
    let view = rule.view();
    let mut data = shared.data.lock().unwrap();
    data.rules.insert(rule.id.clone(), rule);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_rules(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data
        .rules
        .values()
        .filter(|r| r.tenant_id == tenant)
        .map(|r| r.view())
        .collect();
    Response::json(200, json!({ "tenant_id": tenant, "routing_rules": items }))
}

fn get_rule(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.rules.get(id) {
        Some(r) if r.tenant_id == tenant => Response::json(200, r.view()),
        _ => not_found("routing rule"),
    }
}

fn update_rule(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: RuleBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let (kind, match_value, destination_kind, destination_ref) = match validate_rule_body(&body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut data = shared.data.lock().unwrap();
    let Some(existing) = data.rules.get(id).cloned() else {
        return not_found("routing rule");
    };
    if existing.tenant_id != tenant {
        return not_found("routing rule");
    }
    let mut updated = existing;
    updated.kind = kind;
    updated.match_value = match_value;
    updated.destination_kind = destination_kind;
    updated.destination_ref = destination_ref;
    updated.priority = body.priority;
    updated.updated_at = now_unix();
    let view = updated.view();
    data.rules.insert(id.to_string(), updated);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_rule(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let mut data = shared.data.lock().unwrap();
    match data.rules.get(id) {
        Some(r) if r.tenant_id == tenant => {
            data.rules.remove(id);
            shared.persist(&data);
            Response::json(200, json!({ "deleted": true, "id": id }))
        }
        _ => not_found("routing rule"),
    }
}

fn evaluate(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: EvaluateBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let data = shared.data.lock().unwrap();
    let rules: Vec<RoutingRule> = data.rules.values().cloned().collect();
    let decision = evaluate_routing(
        &rules,
        &tenant,
        body.reported_intent.as_deref(),
        body.reported_name.as_deref(),
        body.reported_confidence,
    );
    Response::json(
        200,
        json!({
            "tenant_id": tenant,
            "decision": decision.view(),
            "intent_origin": "adapter_reported_only",
            "seams": seams_json(),
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers — coverage
// ---------------------------------------------------------------------------

fn default_coverage(tenant: &str) -> Coverage {
    Coverage { tenant_id: tenant.to_string(), always_on: true, hours: None, updated_at: 0 }
}

fn get_coverage(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let coverage = data.coverage.get(&tenant).cloned().unwrap_or_else(|| default_coverage(&tenant));
    Response::json(200, coverage.view())
}

fn put_coverage(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: CoverageBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    if let Some(hours) = &body.hours {
        for w in &hours.windows {
            if w.weekday > 6 || w.start_minute > 1439 || w.end_minute > 1440 {
                return bad_request(
                    "invalid_hours_window",
                    "windows need weekday 0..=6, start_minute 0..=1439, end_minute 0..=1440",
                );
            }
        }
    }
    let coverage = Coverage {
        tenant_id: tenant.clone(),
        always_on: body.always_on,
        hours: body.hours.clone(),
        updated_at: now_unix(),
    };
    let view = coverage.view();
    let mut data = shared.data.lock().unwrap();
    data.coverage.insert(tenant, coverage);
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers — answering sessions
// ---------------------------------------------------------------------------

fn create_session(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let body: SessionBody = match request.json_body() {
        Ok(b) => b,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = body_tenant(&body.tenant, request);
    let caller = match require_nonempty(&body.caller, "invalid_caller", "caller") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let now = now_unix();
    let mut data = shared.data.lock().unwrap();
    // Every consulted KB entry must be one of this tenant's entries:
    // a session may not cite knowledge it could not have served.
    for id in &body.kb_entry_ids_consulted {
        match data.faqs.get(id) {
            Some(f) if f.tenant_id == tenant => {}
            _ => {
                return bad_request(
                    "invalid_kb_entry",
                    format!("kb entry {id} is not a FAQ entry of this tenant"),
                )
            }
        }
    }
    let rules: Vec<RoutingRule> = data.rules.values().cloned().collect();
    let decision = evaluate_routing(
        &rules,
        &tenant,
        body.reported_intent.as_deref(),
        body.reported_name.as_deref(),
        body.reported_confidence,
    );
    let after_hours = match data.coverage.get(&tenant).and_then(|c| c.hours.as_ref()) {
        Some(hours) => is_after_hours(hours, now),
        None => false,
    };
    let session = Session {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        caller,
        called_number: body.called_number.clone(),
        kb_entry_ids_consulted: body.kb_entry_ids_consulted.clone(),
        reported_intent: body.reported_intent.clone(),
        reported_name: body.reported_name.clone(),
        reported_confidence: body.reported_confidence,
        decision,
        after_hours,
        created_at: now,
    };
    let view = session.view();
    data.sessions.insert(session.id.clone(), session);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_sessions(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data
        .sessions
        .values()
        .filter(|s| s.tenant_id == tenant)
        .map(|s| s.view())
        .collect();
    Response::json(200, json!({ "tenant_id": tenant, "sessions": items }))
}

fn get_session(
    shared: &Shared,
    config: &AiReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.sessions.get(id) {
        Some(s) if s.tenant_id == tenant => Response::json(200, s.view()),
        _ => not_found("answering session"),
    }
}


// ---------------------------------------------------------------------------
// Handlers — CM-19 bookings + decision ingest
// ---------------------------------------------------------------------------

fn create_booking(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: BookingBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let requested_slot = match require_nonempty(&body.requested_slot, "invalid_requested_slot", "requested_slot") { Ok(v) => v, Err(r) => return r };
    let requester = match require_nonempty(&body.requester, "invalid_requester", "requester") { Ok(v) => v, Err(r) => return r };
    let session_id = match require_nonempty(&body.session_id, "invalid_session", "session_id") { Ok(v) => v, Err(r) => return r };
    let mut data = shared.data.lock().unwrap();
    if let Err(r) = validate_session_ref(&data, &tenant, &session_id) { return r; }
    let now = now_unix();
    let booking = BookingRequest { id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id, requested_slot, requester, calendar_ref: body.calendar_ref.clone(), status: "requested".to_string(), created_at: now, updated_at: now };
    let view = booking.view();
    data.bookings.insert(booking.id.clone(), booking);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_bookings(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.bookings.values().filter(|b| b.tenant_id == tenant).map(|b| b.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "bookings": items }))
}

fn get_booking(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.bookings.get(id) { Some(b) if b.tenant_id == tenant => Response::json(200, b.view()), _ => not_found("booking request") }
}

fn ingest_booking_decision(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: BookingDecisionBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let decision = match body.decision.trim() { "confirmed" | "declined" => body.decision.trim().to_string(), _ => return bad_request("invalid_decision", "decision must be confirmed or declined") };
    let mut data = shared.data.lock().unwrap();
    let Some(existing) = data.bookings.get(id).cloned() else { return not_found("booking request") };
    if existing.tenant_id != tenant { return not_found("booking request"); }
    let Some(new_status) = booking_transition(&existing.status, &decision) else {
        return typed(409, "booking_already_decided", format!("booking is already {}", existing.status));
    };
    let now = now_unix();
    let record = BookingDecision { id: Uuid::new_v4().to_string(), tenant_id: tenant, booking_id: id.to_string(), decision: decision.clone(), decided_by: body.decided_by.clone(), calendar_event_ref: body.calendar_event_ref.clone(), note: body.note.clone(), created_at: now };
    let decision_view = record.view();
    let mut updated = existing;
    updated.status = new_status;
    updated.updated_at = now;
    if let Some(ev) = &body.calendar_event_ref { updated.calendar_ref = Some(ev.clone()); }
    let booking_view = updated.view();
    data.bookings.insert(id.to_string(), updated);
    data.booking_decisions.insert(record.id.clone(), record);
    shared.persist(&data);
    Response::json(201, json!({ "decision_record": decision_view, "booking": booking_view }))
}

fn list_booking_decisions(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.booking_decisions.values().filter(|d| d.tenant_id == tenant).map(|d| d.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "booking_decisions": items }))
}

// ---------------------------------------------------------------------------
// Handlers — CM-19 intakes + follow-ups
// ---------------------------------------------------------------------------

fn create_intake(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: IntakeBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let caller = match require_nonempty(&body.caller, "invalid_caller", "caller") { Ok(v) => v, Err(r) => return r };
    let caller_name = match require_nonempty(&body.caller_name, "invalid_caller_name", "caller_name") { Ok(v) => v, Err(r) => return r };
    let contact = match require_nonempty(&body.contact, "invalid_contact", "contact") { Ok(v) => v, Err(r) => return r };
    let reason = match require_nonempty(&body.reason, "invalid_reason", "reason") { Ok(v) => v, Err(r) => return r };
    for f in &body.additional_fields {
        if f.name.trim().is_empty() { return bad_request("invalid_additional_field", "additional_fields entries need a non-empty name"); }
    }
    let mut data = shared.data.lock().unwrap();
    if let Err(r) = validate_optional_refs(&data, &tenant, &body.session_id, &None) { return r; }
    let intake = IntakeRecord { id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id: body.session_id.clone(), caller, caller_name, contact, reason, additional_fields: body.additional_fields.clone(), created_at: now_unix() };
    let view = intake.view();
    data.intakes.insert(intake.id.clone(), intake);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_intakes(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.intakes.values().filter(|i| i.tenant_id == tenant).map(|i| i.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "intakes": items }))
}

fn get_intake(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.intakes.get(id) { Some(i) if i.tenant_id == tenant => Response::json(200, i.view()), _ => not_found("intake record") }
}

fn create_follow_up(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: FollowUpBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let recipient = match require_nonempty(&body.recipient, "invalid_recipient", "recipient") { Ok(v) => v, Err(r) => return r };
    let has_template = body.template_ref.as_deref().map(|t| !t.trim().is_empty()).unwrap_or(false);
    let has_text = body.text.as_deref().map(|t| !t.trim().is_empty()).unwrap_or(false);
    if !has_template && !has_text { return bad_request("invalid_follow_up", "a template_ref or a literal text is required"); }
    let mut data = shared.data.lock().unwrap();
    if let Err(r) = validate_optional_refs(&data, &tenant, &body.session_id, &body.intake_id) { return r; }
    let rec = FollowUpRecord { id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id: body.session_id.clone(), intake_id: body.intake_id.clone(), recipient, template_ref: body.template_ref.clone(), text: body.text.clone(), created_at: now_unix() };
    let view = rec.view();
    data.follow_ups.insert(rec.id.clone(), rec);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_follow_ups(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.follow_ups.values().filter(|f| f.tenant_id == tenant).map(|f| f.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "follow_ups": items }))
}

fn get_follow_up(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.follow_ups.get(id) { Some(f) if f.tenant_id == tenant => Response::json(200, f.view()), _ => not_found("follow-up record") }
}

// ---------------------------------------------------------------------------
// Handlers — CM-19 after-hours actions + overflow + transfers
// ---------------------------------------------------------------------------

fn create_after_hours_action(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: AfterHoursBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let mut data = shared.data.lock().unwrap();
    let mut caller = body.caller.clone();
    if let Some(sid) = &body.session_id {
        if let Err(r) = validate_session_ref(&data, &tenant, sid) { return r; }
        if caller.is_none() { caller = Some(data.sessions.get(sid).unwrap().caller.clone()); }
    }
    let caller = match caller.as_deref().map(|c| c.trim()).filter(|c| !c.is_empty()) { Some(c) => c.to_string(), None => return bad_request("invalid_caller", "caller is required when no session_id is given") };
    let at = body.at_unix.unwrap_or_else(now_unix);
    let hours = data.coverage.get(&tenant).and_then(|c| c.hours.clone());
    let (after, actions) = evaluate_after_hours(hours.as_ref(), at);
    let rec = AfterHoursAction { id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id: body.session_id.clone(), caller, after_hours: after, actions, evaluated_at_unix: at, created_at: now_unix() };
    let view = rec.view();
    data.after_hours_actions.insert(rec.id.clone(), rec);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_after_hours_actions(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.after_hours_actions.values().filter(|a| a.tenant_id == tenant).map(|a| a.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "after_hours_actions": items }))
}

fn get_after_hours_action(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.after_hours_actions.get(id) { Some(a) if a.tenant_id == tenant => Response::json(200, a.view()), _ => not_found("after-hours action") }
}

fn create_overflow_decision(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: OverflowBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let queue_ref = match require_nonempty(&body.queue_ref, "invalid_queue_ref", "queue_ref") { Ok(v) => v, Err(r) => return r };
    let caller = match require_nonempty(&body.caller, "invalid_caller", "caller") { Ok(v) => v, Err(r) => return r };
    let now = now_unix();
    let mut data = shared.data.lock().unwrap();
    let rules: Vec<RoutingRule> = data.rules.values().cloned().collect();
    let decision = evaluate_routing(&rules, &tenant, body.reported_intent.as_deref(), body.reported_name.as_deref(), body.reported_confidence);
    let after_hours = match data.coverage.get(&tenant).and_then(|c| c.hours.as_ref()) { Some(h) => is_after_hours(h, now), None => false };
    let session = Session { id: Uuid::new_v4().to_string(), tenant_id: tenant.clone(), caller: caller.clone(), called_number: body.called_number.clone(), kb_entry_ids_consulted: Vec::new(), reported_intent: body.reported_intent.clone(), reported_name: body.reported_name.clone(), reported_confidence: body.reported_confidence, decision, after_hours, created_at: now };
    let rec = OverflowDecision { id: Uuid::new_v4().to_string(), tenant_id: tenant, queue_ref, caller, wait_seconds_reported: body.wait_seconds_reported, queue_position_reported: body.queue_position_reported, session_id: session.id.clone(), created_at: now };
    let view = rec.view(&session);
    data.sessions.insert(session.id.clone(), session);
    data.overflow_decisions.insert(rec.id.clone(), rec);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_overflow_decisions(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.overflow_decisions.values().filter(|o| o.tenant_id == tenant).filter_map(|o| data.sessions.get(&o.session_id).map(|sess| o.view(sess))).collect();
    Response::json(200, json!({ "tenant_id": tenant, "overflow_decisions": items }))
}

fn get_overflow_decision(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.overflow_decisions.get(id) {
        Some(o) if o.tenant_id == tenant => match data.sessions.get(&o.session_id) { Some(sess) => Response::json(200, o.view(sess)), None => not_found("overflow decision session") },
        _ => not_found("overflow decision"),
    }
}

fn create_transfer(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: TransferBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let caller_name = match require_nonempty(&body.caller_name, "invalid_caller_name", "caller_name") { Ok(v) => v, Err(r) => return r };
    let reason = match require_nonempty(&body.reason, "invalid_reason", "reason") { Ok(v) => v, Err(r) => return r };
    // Running summary is stored VERBATIM (not trimmed, never generated).
    if body.running_summary.is_empty() { return bad_request("invalid_running_summary", "running_summary must not be empty"); }
    let mut data = shared.data.lock().unwrap();
    if let Err(r) = validate_optional_refs(&data, &tenant, &body.session_id, &None) { return r; }
    let rec = TransferRecord { id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id: body.session_id.clone(), caller_name, reason, running_summary: body.running_summary.clone(), destination_ref: body.destination_ref.clone(), created_at: now_unix() };
    let view = rec.view();
    data.transfers.insert(rec.id.clone(), rec);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_transfers(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.transfers.values().filter(|t| t.tenant_id == tenant).map(|t| t.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "transfers": items }))
}

fn get_transfer(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.transfers.get(id) { Some(t) if t.tenant_id == tenant => Response::json(200, t.view()), _ => not_found("transfer record") }
}


// ---------------------------------------------------------------------------
// Handlers — CM-20 language config + session language + KB availability
// ---------------------------------------------------------------------------

fn get_language_config(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.language_configs.get(&tenant) {
        Some(c) => Response::json(200, c.view()),
        None => Response::json(200, json!({
            "tenant_id": tenant, "supported_languages": [], "fallback_language": Value::Null,
            "config_origin": "not_configured", "language_detection_seam": "not_wired",
            "detection_engine": "none", "updated_at": 0,
        })),
    }
}

fn put_language_config(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: LanguageConfigBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let mut langs: Vec<String> = Vec::new();
    for l in &body.supported_languages {
        let v = l.trim().to_string();
        if v.is_empty() { return bad_request("invalid_supported_language", "supported_languages entries must not be empty"); }
        if !langs.iter().any(|x| x.eq_ignore_ascii_case(&v)) { langs.push(v); }
    }
    let fallback = match &body.fallback_language {
        Some(f) if !f.trim().is_empty() => Some(f.trim().to_string()),
        _ => None,
    };
    let cfg = LanguageConfig { tenant_id: tenant.clone(), supported_languages: langs, fallback_language: fallback, updated_at: now_unix() };
    let view = cfg.view();
    let mut data = shared.data.lock().unwrap();
    data.language_configs.insert(tenant, cfg);
    shared.persist(&data);
    Response::json(200, view)
}

fn report_session_language(shared: &Shared, config: &AiReceptionistConfig, request: &Request, session_id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: LanguageReportBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let reported_language = match require_nonempty(&body.reported_language, "invalid_reported_language", "reported_language") { Ok(v) => v, Err(r) => return r };
    let reported_source = match require_nonempty(&body.reported_source, "invalid_reported_source", "reported_source") { Ok(v) => v, Err(r) => return r };
    let mut data = shared.data.lock().unwrap();
    if let Err(r) = validate_session_ref(&data, &tenant, session_id) { return r; }
    let cfg = data.language_configs.get(&tenant).cloned();
    let outcome = language_coverage_outcome(cfg.as_ref(), &reported_language);
    let now = now_unix();
    let event = LanguageSwitchEvent {
        language: reported_language, source: reported_source,
        outcome: outcome.outcome, effective_language: outcome.effective_language,
        fallback_applied: outcome.fallback_applied, recorded_at: now,
    };
    let key = format!("{tenant}\u{1}{session_id}");
    let rec = data.session_languages.entry(key).or_insert_with(|| SessionLanguage {
        id: Uuid::new_v4().to_string(), tenant_id: tenant.clone(), session_id: session_id.to_string(),
        history: Vec::new(), created_at: now, updated_at: now,
    });
    rec.history.push(event);
    rec.updated_at = now;
    let view = rec.view();
    shared.persist(&data);
    Response::json(201, view)
}

fn get_session_language(shared: &Shared, config: &AiReceptionistConfig, request: &Request, session_id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    if let Err(r) = validate_session_ref(&data, &tenant, session_id) { return r; }
    let key = format!("{tenant}\u{1}{session_id}");
    match data.session_languages.get(&key) {
        Some(rec) => Response::json(200, rec.view()),
        None => Response::json(200, no_language_view(&tenant, session_id)),
    }
}

fn list_session_languages(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.session_languages.values().filter(|r| r.tenant_id == tenant).map(|r| r.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "session_languages": items, "language_detection_seam": "not_wired", "detection_engine": "none" }))
}

fn faq_language_availability(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let Some(lang) = query_param(&request.query, "language") else {
        return bad_request("missing_language", "a language query parameter is required");
    };
    let data = shared.data.lock().unwrap();
    match data.faqs.get(id) {
        Some(f) if f.tenant_id == tenant => Response::json(200, json!({
            "tenant_id": tenant, "faq_id": f.id, "language": lang,
            "answer_available_in_language": answer_available_in_language(f, &lang),
            "entry_languages": f.languages,
            "availability_origin": "pure_check_over_tenant_declared_language_tags",
            "translation_seam": "not_wired",
            "missing_translation_handling": "reported_as_missing_never_machine_translated",
        })),
        _ => not_found("faq entry"),
    }
}

// ---------------------------------------------------------------------------
// Handlers — CM-20 spam config + verdict records
// ---------------------------------------------------------------------------

fn get_spam_config(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.spam_configs.get(&tenant) {
        Some(c) => Response::json(200, c.view()),
        None => {
            let (flag, block) = default_spam_thresholds();
            Response::json(200, json!({
                "tenant_id": tenant, "flag_threshold": flag, "block_threshold": block,
                "config_origin": "not_configured_service_defaults_apply",
                "enforcement_seam": "not_wired", "updated_at": 0,
            }))
        }
    }
}

fn put_spam_config(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: SpamConfigBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let (dflag, dblock) = default_spam_thresholds();
    let flag = body.flag_threshold.unwrap_or(dflag);
    let block = body.block_threshold.unwrap_or(dblock);
    if !(0.0..=1.0).contains(&flag) || !(0.0..=1.0).contains(&block) || flag > block {
        return bad_request("invalid_spam_thresholds", "thresholds must satisfy 0 <= flag_threshold <= block_threshold <= 1");
    }
    let cfg = SpamConfig { tenant_id: tenant.clone(), flag_threshold: flag, block_threshold: block, updated_at: now_unix() };
    let view = cfg.view();
    let mut data = shared.data.lock().unwrap();
    data.spam_configs.insert(tenant, cfg);
    shared.persist(&data);
    Response::json(200, view)
}

fn create_spam_verdict(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let body: SpamEvaluateBody = match request.json_body() { Ok(b) => b, Err(e) => return Response::from_error(&e) };
    let tenant = body_tenant(&body.tenant, request);
    let caller = match require_nonempty(&body.caller, "invalid_caller", "caller") { Ok(v) => v, Err(r) => return r };
    if let Some(rep) = body.signals.caller_id_reputation_score {
        if !(0.0..=1.0).contains(&rep) { return bad_request("invalid_reputation_score", "caller_id_reputation_score must be within 0.0..=1.0 when reported"); }
    }
    let mut data = shared.data.lock().unwrap();
    if let Some(sid) = &body.session_id {
        if let Err(r) = validate_session_ref(&data, &tenant, sid) { return r; }
    }
    let (flag, block, origin) = match data.spam_configs.get(&tenant) {
        Some(c) => (c.flag_threshold, c.block_threshold, "tenant_configured"),
        None => { let (f, b) = default_spam_thresholds(); (f, b, "service_defaults_no_tenant_config") }
    };
    let evaluation = evaluate_spam(&body.signals, flag, block, origin);
    let rec = SpamVerdictRecord {
        id: Uuid::new_v4().to_string(), tenant_id: tenant, session_id: body.session_id.clone(),
        caller, signals: body.signals.clone(), evaluation,
        attendant_queue_ref: body.attendant_queue_ref.clone(),
        attendant_extension_ref: body.attendant_extension_ref.clone(),
        created_at: now_unix(),
    };
    let view = rec.view();
    data.spam_verdicts.insert(rec.id.clone(), rec);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_spam_verdicts(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    let items: Vec<Value> = data.spam_verdicts.values().filter(|v| v.tenant_id == tenant).map(|v| v.view()).collect();
    Response::json(200, json!({ "tenant_id": tenant, "spam_verdicts": items, "enforcement_seam": "not_wired" }))
}

fn get_spam_verdict(shared: &Shared, config: &AiReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    let tenant = tenant_param(request);
    let data = shared.data.lock().unwrap();
    match data.spam_verdicts.get(id) { Some(v) if v.tenant_id == tenant => Response::json(200, v.view()), _ => not_found("spam verdict record") }
}

fn hygiene_capabilities(config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    Response::json(200, json!({
        "service": "il-ai-receptionist-service", "spec_row": "CM-20", "gap": "G-CM3", "scope": "language_and_front_door_hygiene",
        "not_in_scope": ["CM-21"],
        "features": {
            "session_language": "adapter_reported_only_with_ordered_switch_history_no_detection",
            "no_language_state": "language_null_typed_no_language_reported_never_a_guessed_default",
            "supported_languages": "tenant_declared_configuration",
            "language_not_covered": "typed_outcome_with_tenant_configured_fallback_only",
            "kb_language_coverage": "pure_check_over_tenant_declared_entry_language_tags_missing_reported_never_translated",
            "spam_scoring": "pure_evaluation_over_adapter_reported_signals_only",
            "spam_verdicts": ["allow", "flag", "block_recommended", "unscored_no_signals_reported"],
            "missing_signals": "listed_as_not_reported_and_contribute_nothing",
            "enforcement": "verdict_records_only_never_blocks_a_live_call",
            "attendant_layer": "cm2_refs_carried_as_data_no_cross_service_call",
        },
        "seams": hygiene_seams_json(),
    }))
}

fn actions_capabilities(config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) { return r; }
    Response::json(200, json!({
        "service": "il-ai-receptionist-service", "spec_row": "CM-19", "gap": "G-CM3", "scope": "actions",
        "not_in_scope": ["CM-20", "CM-21"],
        "features": {
            "appointment_booking": "requests_only_never_self_confirming",
            "booking_decisions": "explicit_adapter_or_calendar_ingest_only",
            "intake_lead_capture": "caller_supplied_fields_as_reported_no_enrichment",
            "sms_follow_ups": "records_only_not_delivered",
            "after_hours_coverage": "action_decisions_from_cm18_is_after_hours",
            "queue_overflow_destination": "decision_records_in_cm18_session_shape_no_call_moved",
            "warm_transfers": "context_bundle_verbatim_requested_not_executed",
        },
        "seams": actions_seams_json(),
    }))
}

// ---------------------------------------------------------------------------
// Handlers — capabilities + landing + routing
// ---------------------------------------------------------------------------

fn capabilities(config: &AiReceptionistConfig, request: &Request) -> Response {
    if let Err(r) = config.auth.authenticate(request) {
        return r;
    }
    Response::json(
        200,
        json!({
            "service": "il-ai-receptionist-service",
            "spec_row": "CM-18",
            "gap": "G-CM3",
            "scope": "answering_only",
            "not_in_scope": ["CM-19", "CM-20", "CM-21"],
            "features": {
                "knowledge_base_per_tenant": true,
                "kb_sources": ["site_content", "uploaded_document"],
                "kb_content_handling": "pointer_only_never_fetched",
                "faq_answers": "tenant_stored_text_verbatim",
                "routing": ["intent", "caller_name"],
                "coverage": "24/7_declared_config",
            },
            "seams": seams_json(),
        }),
    )
}

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Interstitium AI Receptionist</title></head>
<body><h1>Interstitium AI Receptionist</h1>
<p>CM-18 answering-decision service: per-tenant knowledge base,
intent + name routing, answering-session records. No LLM, ASR, TTS
or media is wired (llm_seam / asr_seam / tts_seam: not_wired,
dialog_engine: none); sessions are decision records only.</p>
</body></html>"#;

fn route(shared: &Shared, config: &AiReceptionistConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-ai-receptionist-service",
                "Interstitium AI Receptionist",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("GET", ["api", "v1", "capabilities"]) => capabilities(config, request),
        ("POST", ["api", "v1", "kb", "sources"]) => create_source(shared, config, request),
        ("GET", ["api", "v1", "kb", "sources"]) => list_sources(shared, config, request),
        ("GET", ["api", "v1", "kb", "sources", id]) => get_source(shared, config, request, id),
        ("PUT", ["api", "v1", "kb", "sources", id]) => update_source(shared, config, request, id),
        ("DELETE", ["api", "v1", "kb", "sources", id]) => {
            delete_source(shared, config, request, id)
        }
        ("POST", ["api", "v1", "faq"]) => create_faq(shared, config, request),
        ("GET", ["api", "v1", "faq"]) => list_faqs(shared, config, request),
        ("GET", ["api", "v1", "faq", "lookup"]) => lookup_faq(shared, config, request),
        ("GET", ["api", "v1", "faq", id]) => get_faq(shared, config, request, id),
        ("PUT", ["api", "v1", "faq", id]) => update_faq(shared, config, request, id),
        ("DELETE", ["api", "v1", "faq", id]) => delete_faq(shared, config, request, id),
        ("POST", ["api", "v1", "routing-rules"]) => create_rule(shared, config, request),
        ("GET", ["api", "v1", "routing-rules"]) => list_rules(shared, config, request),
        ("GET", ["api", "v1", "routing-rules", id]) => get_rule(shared, config, request, id),
        ("PUT", ["api", "v1", "routing-rules", id]) => update_rule(shared, config, request, id),
        ("DELETE", ["api", "v1", "routing-rules", id]) => delete_rule(shared, config, request, id),
        ("POST", ["api", "v1", "routing", "evaluate"]) => evaluate(shared, config, request),
        ("GET", ["api", "v1", "coverage"]) => get_coverage(shared, config, request),
        ("PUT", ["api", "v1", "coverage"]) => put_coverage(shared, config, request),
        ("POST", ["api", "v1", "sessions"]) => create_session(shared, config, request),
        ("GET", ["api", "v1", "actions", "capabilities"]) => actions_capabilities(config, request),
        ("POST", ["api", "v1", "bookings"]) => create_booking(shared, config, request),
        ("GET", ["api", "v1", "bookings"]) => list_bookings(shared, config, request),
        ("GET", ["api", "v1", "bookings", id]) => get_booking(shared, config, request, id),
        ("POST", ["api", "v1", "bookings", id, "decisions"]) => ingest_booking_decision(shared, config, request, id),
        ("GET", ["api", "v1", "booking-decisions"]) => list_booking_decisions(shared, config, request),
        ("POST", ["api", "v1", "intakes"]) => create_intake(shared, config, request),
        ("GET", ["api", "v1", "intakes"]) => list_intakes(shared, config, request),
        ("GET", ["api", "v1", "intakes", id]) => get_intake(shared, config, request, id),
        ("POST", ["api", "v1", "follow-ups"]) => create_follow_up(shared, config, request),
        ("GET", ["api", "v1", "follow-ups"]) => list_follow_ups(shared, config, request),
        ("GET", ["api", "v1", "follow-ups", id]) => get_follow_up(shared, config, request, id),
        ("POST", ["api", "v1", "after-hours", "evaluate"]) => create_after_hours_action(shared, config, request),
        ("GET", ["api", "v1", "after-hours", "actions"]) => list_after_hours_actions(shared, config, request),
        ("GET", ["api", "v1", "after-hours", "actions", id]) => get_after_hours_action(shared, config, request, id),
        ("POST", ["api", "v1", "overflow", "decisions"]) => create_overflow_decision(shared, config, request),
        ("GET", ["api", "v1", "overflow", "decisions"]) => list_overflow_decisions(shared, config, request),
        ("GET", ["api", "v1", "overflow", "decisions", id]) => get_overflow_decision(shared, config, request, id),
        ("POST", ["api", "v1", "transfers"]) => create_transfer(shared, config, request),
        ("GET", ["api", "v1", "transfers"]) => list_transfers(shared, config, request),
        ("GET", ["api", "v1", "transfers", id]) => get_transfer(shared, config, request, id),
        ("GET", ["api", "v1", "hygiene", "capabilities"]) => hygiene_capabilities(config, request),
        ("GET", ["api", "v1", "language-config"]) => get_language_config(shared, config, request),
        ("PUT", ["api", "v1", "language-config"]) => put_language_config(shared, config, request),
        ("POST", ["api", "v1", "sessions", id, "language"]) => report_session_language(shared, config, request, id),
        ("GET", ["api", "v1", "sessions", id, "language"]) => get_session_language(shared, config, request, id),
        ("GET", ["api", "v1", "session-languages"]) => list_session_languages(shared, config, request),
        ("GET", ["api", "v1", "faq", id, "language-availability"]) => faq_language_availability(shared, config, request, id),
        ("GET", ["api", "v1", "spam-config"]) => get_spam_config(shared, config, request),
        ("PUT", ["api", "v1", "spam-config"]) => put_spam_config(shared, config, request),
        ("POST", ["api", "v1", "spam", "evaluate"]) => create_spam_verdict(shared, config, request),
        ("GET", ["api", "v1", "spam", "verdicts"]) => list_spam_verdicts(shared, config, request),
        ("GET", ["api", "v1", "spam", "verdicts", id]) => get_spam_verdict(shared, config, request, id),
        ("GET", ["api", "v1", "sessions"]) => list_sessions(shared, config, request),
        ("GET", ["api", "v1", "sessions", id]) => get_session(shared, config, request, id),
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: AiReceptionistConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium AI Receptionist", "il-ai-receptionist-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, kind: &str, value: &str, dest_ref: &str, priority: i64) -> RoutingRule {
        RoutingRule {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            kind: kind.to_string(),
            match_value: value.to_string(),
            destination_kind: if kind == "intent" { "queue".to_string() } else { "person_extension".to_string() },
            destination_ref: dest_ref.to_string(),
            priority,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn evaluate_routes_on_intent_with_adapter_confidence() {
        let rules = vec![rule("r-1", "intent", "billing", "queue-billing", 0)];
        let d = evaluate_routing(&rules, "interstitium-labs", Some("Billing"), None, Some(0.87));
        assert_eq!(d.outcome, "routed");
        assert_eq!(d.destination_ref.as_deref(), Some("queue-billing"));
        assert_eq!(d.rule_id.as_deref(), Some("r-1"));
        assert_eq!(d.matched_by.as_deref(), Some("intent"));
        assert_eq!(d.confidence, Some(0.87));
    }

    #[test]
    fn evaluate_never_invents_confidence() {
        let rules = vec![rule("r-1", "intent", "billing", "queue-billing", 0)];
        let d = evaluate_routing(&rules, "interstitium-labs", Some("billing"), None, None);
        assert_eq!(d.outcome, "routed");
        assert_eq!(d.confidence, None);
    }

    #[test]
    fn evaluate_name_match_wins_over_intent() {
        let rules = vec![
            rule("r-1", "intent", "sales", "queue-sales", 10),
            rule("r-2", "caller_name", "Ada Lovelace", "ext-204", 0),
        ];
        let d = evaluate_routing(
            &rules,
            "interstitium-labs",
            Some("sales"),
            Some("ada lovelace"),
            None,
        );
        assert_eq!(d.outcome, "routed");
        assert_eq!(d.matched_by.as_deref(), Some("caller_name"));
        assert_eq!(d.destination_ref.as_deref(), Some("ext-204"));
    }

    #[test]
    fn evaluate_priority_orders_within_a_kind() {
        let rules = vec![
            rule("r-1", "intent", "support", "queue-general", 1),
            rule("r-2", "intent", "support", "queue-vip", 9),
        ];
        let d = evaluate_routing(&rules, "interstitium-labs", Some("support"), None, None);
        assert_eq!(d.rule_id.as_deref(), Some("r-2"));
        assert_eq!(d.destination_ref.as_deref(), Some("queue-vip"));
    }

    #[test]
    fn evaluate_no_intent_is_a_typed_unrouted_outcome() {
        let rules = vec![rule("r-1", "intent", "billing", "queue-billing", 0)];
        let d = evaluate_routing(&rules, "interstitium-labs", None, None, None);
        assert_eq!(d.outcome, "no_intent_reported");
        assert_eq!(d.destination_ref, None);
        assert_eq!(d.rule_id, None);
    }

    #[test]
    fn evaluate_unmatched_and_cross_tenant_are_unrouted() {
        let rules = vec![rule("r-1", "intent", "billing", "queue-billing", 0)];
        let d = evaluate_routing(&rules, "interstitium-labs", Some("catering"), None, None);
        assert_eq!(d.outcome, "no_rule_matched");
        assert_eq!(d.destination_ref, None);
        // Another tenant's rules never route this tenant's call.
        let d = evaluate_routing(&rules, "other-tenant", Some("billing"), None, None);
        assert_eq!(d.outcome, "no_rule_matched");
    }

    #[test]
    fn faq_lookup_matches_question_and_tags_case_insensitively() {
        let entry = FaqEntry {
            id: "f-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            question: "What are your opening hours?".to_string(),
            answer: "We are open 9 to 5.".to_string(),
            tags: vec!["hours".to_string(), "location".to_string()],
            languages: vec!["en".to_string()],
            source_id: None,
            created_at: 1,
            updated_at: 1,
        };
        assert!(faq_matches(&entry, "OPENING"));
        assert!(faq_matches(&entry, "location"));
        assert!(!faq_matches(&entry, "pricing"));
        assert!(!faq_matches(&entry, ""));
        assert!(!faq_matches(&entry, "   "));
    }

    #[test]
    fn after_hours_uses_the_fixed_offset_windows() {
        // Monday 2026-11-16 14:00 UTC = unix 1794837600 is inside a
        // Mon 09:00-17:00 UTC window; 20:00 UTC is outside it.
        let hours = HoursRecord {
            utc_offset_minutes: 0,
            windows: vec![DayWindow { weekday: 1, start_minute: 540, end_minute: 1020 }],
        };
        assert_eq!(weekday_of(1_794_837_600, 0), 1);
        assert!(!is_after_hours(&hours, 1_794_837_600));
        assert!(is_after_hours(&hours, 1_794_837_600 + 6 * 3600));
        // An empty window set is always after hours.
        let empty = HoursRecord { utc_offset_minutes: 0, windows: vec![] };
        assert!(is_after_hours(&empty, 1_794_837_600));
        // A wrapping 22:00-06:00 window covers 23:00 and 05:00.
        let wrap = HoursRecord {
            utc_offset_minutes: 0,
            windows: vec![DayWindow { weekday: 1, start_minute: 1320, end_minute: 360 }],
        };
        let monday_2300 = 1_794_837_600 + 9 * 3600;
        let tuesday_0500 = monday_2300 + 6 * 3600;
        assert!(!is_after_hours(&wrap, monday_2300));
        assert!(!is_after_hours(&wrap, tuesday_0500));
    }

    #[test]
    fn cm19_booking_never_self_confirms() {
        assert_eq!(booking_transition("requested", "confirmed").as_deref(), Some("confirmed"));
        assert_eq!(booking_transition("requested", "declined").as_deref(), Some("declined"));
        assert_eq!(booking_transition("requested", "requested"), None);
        assert_eq!(booking_transition("confirmed", "declined"), None);
        assert_eq!(booking_transition("declined", "confirmed"), None);
        assert_eq!(booking_transition("requested", "booked"), None);
    }

    #[test]
    fn cm19_after_hours_actions_reuse_cm18_function() {
        let hours = HoursRecord { utc_offset_minutes: 0, windows: vec![DayWindow { weekday: 1, start_minute: 540, end_minute: 1020 }] };
        // Monday 2026-11-16 14:00 UTC inside hours; 20:00 outside.
        let (after, actions) = evaluate_after_hours(Some(&hours), 1_794_837_600);
        assert!(!after);
        assert!(actions.is_empty());
        let (after, actions) = evaluate_after_hours(Some(&hours), 1_794_837_600 + 6 * 3600);
        assert!(after);
        assert_eq!(actions, vec!["intake_capture".to_string(), "sms_follow_up_record".to_string()]);
        // No hours record: never after hours (the CM-18 session rule).
        let (after, actions) = evaluate_after_hours(None, 1_794_837_600);
        assert!(!after);
        assert!(actions.is_empty());
        assert_eq!(after_hours_action_set(true).len(), 2);
        assert!(after_hours_action_set(false).is_empty());
    }

    #[test]
    fn cm19_actions_seams_are_named_not_wired() {
        let seams = actions_seams_json();
        assert_eq!(seams["calendar_seam"], "not_wired");
        assert_eq!(seams["sms_seam"], "not_wired");
        assert_eq!(seams["messaging_seam"], "not_wired");
        assert_eq!(seams["media_seam"], "not_wired");
    }


    #[test]
    fn cm20_coverage_covered_not_covered_fallback_and_unconfigured() {
        let cfg = LanguageConfig {
            tenant_id: "interstitium-labs".to_string(),
            supported_languages: vec!["en".to_string(), "es".to_string()],
            fallback_language: Some("en".to_string()),
            updated_at: 1,
        };
        let o = language_coverage_outcome(Some(&cfg), "ES");
        assert_eq!(o.outcome, "language_covered");
        assert_eq!(o.effective_language.as_deref(), Some("es"));
        assert!(!o.fallback_applied);
        let o = language_coverage_outcome(Some(&cfg), "fr");
        assert_eq!(o.outcome, "language_not_covered");
        assert_eq!(o.effective_language.as_deref(), Some("en"));
        assert!(o.fallback_applied);
        let no_fb = LanguageConfig { fallback_language: None, ..cfg.clone() };
        let o = language_coverage_outcome(Some(&no_fb), "fr");
        assert_eq!(o.outcome, "language_not_covered");
        assert_eq!(o.effective_language, None);
        assert!(!o.fallback_applied);
        let o = language_coverage_outcome(None, "fr");
        assert_eq!(o.outcome, "language_coverage_not_configured");
        assert_eq!(o.effective_language.as_deref(), Some("fr"));
    }

    #[test]
    fn cm20_answer_availability_is_a_pure_tag_check() {
        let entry = FaqEntry {
            id: "f-9".to_string(), tenant_id: "interstitium-labs".to_string(),
            question: "Hours?".to_string(), answer: "9 to 5.".to_string(),
            tags: vec![], languages: vec!["en".to_string(), "es".to_string()],
            source_id: None, created_at: 1, updated_at: 1,
        };
        assert!(answer_available_in_language(&entry, "ES"));
        assert!(answer_available_in_language(&entry, "en"));
        assert!(!answer_available_in_language(&entry, "fr"));
        assert!(!answer_available_in_language(&entry, ""));
    }

    #[test]
    fn cm20_spam_evaluation_scores_only_reported_signals() {
        // Full house, worst signals: attestation C (0.5*.4) + reputation 0.1
        // (0.9*.4) + 2 known flags (1.0*.2) = 0.76 -> block_recommended.
        let signals = SpamSignals {
            stir_shaken_attestation: Some("C".to_string()),
            caller_id_reputation_score: Some(0.1),
            call_pattern_flags: vec!["high_call_volume".to_string(), "invalid_number_format".to_string()],
        };
        let e = evaluate_spam(&signals, 0.40, 0.70, "tenant_configured");
        assert_eq!(e.verdict, "block_recommended");
        assert!((e.score.unwrap() - 0.76).abs() < 1e-9);
        assert!(e.not_reported.is_empty());
        // Clean caller: A attestation + reputation 0.95 -> 0.02 -> allow.
        let signals = SpamSignals {
            stir_shaken_attestation: Some("A".to_string()),
            caller_id_reputation_score: Some(0.95),
            call_pattern_flags: vec![],
        };
        let e = evaluate_spam(&signals, 0.40, 0.70, "tenant_configured");
        assert_eq!(e.verdict, "allow");
        assert_eq!(e.not_reported, vec!["call_pattern_flags".to_string()]);
        // Missing signals contribute nothing and are listed.
        let signals = SpamSignals { stir_shaken_attestation: Some("C".to_string()), caller_id_reputation_score: None, call_pattern_flags: vec![] };
        let e = evaluate_spam(&signals, 0.40, 0.70, "tenant_configured");
        assert_eq!(e.score, Some(0.5));
        assert_eq!(e.verdict, "flag");
        assert_eq!(e.not_reported.len(), 2);
        // Nothing reported: unscored typed verdict, no score invented.
        let e = evaluate_spam(&SpamSignals::default(), 0.40, 0.70, "tenant_configured");
        assert_eq!(e.score, None);
        assert_eq!(e.verdict, "unscored_no_signals_reported");
        assert_eq!(e.not_reported.len(), 3);
        // Unknown flags are named unrecognized and contribute nothing.
        let signals = SpamSignals { stir_shaken_attestation: None, caller_id_reputation_score: None, call_pattern_flags: vec!["mystery_flag".to_string()] };
        let e = evaluate_spam(&signals, 0.40, 0.70, "tenant_configured");
        assert_eq!(e.unrecognized_flags, vec!["mystery_flag".to_string()]);
        assert_eq!(e.score, Some(0.0));
        assert_eq!(e.verdict, "allow");
    }

    #[test]
    fn cm20_hygiene_seams_are_named_not_wired() {
        let seams = hygiene_seams_json();
        assert_eq!(seams["language_detection_seam"], "not_wired");
        assert_eq!(seams["detection_engine"], "none");
        assert_eq!(seams["translation_seam"], "not_wired");
        assert_eq!(seams["enforcement_seam"], "not_wired");
        assert_eq!(seams["attendant_seam"], "not_wired");
    }

    #[test]
    fn seams_are_named_and_never_wired() {
        let seams = seams_json();
        assert_eq!(seams["llm_seam"], "not_wired");
        assert_eq!(seams["asr_seam"], "not_wired");
        assert_eq!(seams["tts_seam"], "not_wired");
        assert_eq!(seams["dialog_engine"], "none");
        assert_eq!(seams["media_seam"], "not_wired");
        assert_eq!(seams["answering"], "decision_records_only");
    }
}
