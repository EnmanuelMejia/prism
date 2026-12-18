//! `il-receptionist-service` — Interstitium Receptionist: the
//! deterministic auto-attendant / IVR engine of the communications
//! suite (spec §2.12), built as a service layer over `il-carrier-core`
//! (spec §2.13). Lane L-12, 2026-11-17.
//!
//! NAMING NOTE (read before claiming rows): this crate's Wave-1 stub
//! was scoped to G-CM3 (the *AI* receptionist, CM-18..CM-21). This lane
//! does NOT build that. Per the lane brief, this service implements the
//! *deterministic* auto-attendant of CM-2 — menu trees, DTMF digit
//! handling, business-hours schedules — plus the queue and voicemail
//! slices below. There is no LLM, no ASR/TTS speech pipeline, and no
//! audio synthesis anywhere in this crate: prompts are text only, and
//! any future speech rendering is another row's build (G-CM3).
//!
//! Implemented in this slice:
//!
//! - **Auto-attendant + multi-level IVR (CM-2 slice)** — attendants
//!   {id, tenant, name, entry_did, root_menu_id, hours_schedule_id?,
//!   fallback_action}; menus {id, tenant, prompt_text (TTS *text* —
//!   text only), options[{digit, action}], timeout_action,
//!   invalid_retry_limit}; actions RouteToNumber / RouteToQueue /
//!   RouteToVoicemail / SubMenu / PlayMessage{then next} / Disconnect.
//!   Menu graphs are validated on save: dangling submenu / queue /
//!   voicemail-box / schedule references, unreachable menus, and menu
//!   trees that cannot terminate are rejected with typed errors.
//! - **Business hours (CM-2 slice)** — schedules {weekly windows per
//!   weekday, holiday override dates, fixed UTC offset in minutes} and
//!   the pure `is_open(schedule, at_unix)` function. Timezone handling
//!   is a FIXED UTC offset per schedule by design: IANA zone names and
//!   DST transitions are a named remainder, not faked here.
//! - **Call queues (CM-5 slice)** — queues {id, tenant, name,
//!   member_dids (ordered), strategy RingAll | RoundRobin |
//!   LongestIdle} and the pure `next_target(queue, state)` selection
//!   function over caller-supplied state (deterministic; unit-tested
//!   per strategy). NOT in this slice: queue greetings / hold music,
//!   position + wait announcements, callback-from-queue, overflow
//!   destinations.
//! - **Voicemail boxes (CM-6 slice)** — boxes {id, tenant, owner_did}
//!   and message records {id, box_id, caller, at, duration_secs?,
//!   audio_ref (opaque), read} with list + mark-read. Records only:
//!   no transcription (CM-7 — a Scribe/other-row build, not claimed),
//!   no per-state greetings, no voicemail-to-email, no MWI, no visual
//!   voicemail UI.
//! - **Session engine (the IVR runtime core)** — a deterministic state
//!   machine `step(session, input, ctx, queue_states) -> Vec<Effect>`
//!   with input Digit | Timeout | Invalid and effects PlayPrompt |
//!   Route | RecordVoicemail | End. Route effects resolve through
//!   carrier-core's `RoutingEngine` + `attest` guard against the
//!   service's persisted copy of the canonical registry, so
//!   attestation + failover semantics stay the program's single
//!   implementation. No telephony is driven: sessions are exercised
//!   over HTTP (`POST /api/v1/sessions`,
//!   `POST /api/v1/sessions/{id}/input`) with no live call leg.
//! - **Number management (supporting, as in il-messaging-service)** —
//!   `POST /api/v1/numbers` registers a DID into this service's
//!   persisted copy of the canonical registry. This is NOT carrier
//!   provisioning (CM-22): no carrier API is called.
//!
//! NOT claimed here: CM-2 speech menus and dial-by-name directory;
//! CM-3 answering rules / call forwarding (per-user time-of-day and
//! caller rules, simultaneous/sequential ring, find-me/follow-me) —
//! the attendant fallback + hours gate in this slice is attendant-level
//! configuration, not the CM-3 per-user rule engine; CM-18/CM-19/CM-20
//! AI receptionist answering/actions/language; CM-21 call
//! intelligence; CM-24 multi-site scoping (tenants exist, sites do
//! not); any SIP/media behavior (D7 stays open).
//!
//! Auth: Bearer <redacted>, the suite pattern — tokens are validated
//! against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service
//! tokens injected via configuration
//! (`IL_RECEPTIONIST_SERVICE_TOKENS`, comma-separated; tests inject
//! theirs directly). Missing/invalid token -> 401 on every API route.
//! Tenant isolation is by 404, not 403 (per the messaging precedent):
//! another tenant's resource does not exist as far as the requester
//! is told.
//!
//! Persistence rides `il-platform`'s JSON document store: one JSON
//! document, atomically rewritten per mutation.

use il_carrier_core::{
    Attestation, AttestationProfile, Carrier, CarrierError, E911Registration, E911Status, Number,
    NumberKind, NumberRegistry, RoutingEngine,
};
use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Tenant used when a request does not name one (the launch business
/// tenant, spec §2.12/§2.13).
pub const DEFAULT_TENANT: &str = "interstitium-labs";

// ---------------------------------------------------------------------------
// Auth (suite Bearer <redacted>, same as il-messaging-service)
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
        let tokens: Vec<String> = std::env::var("IL_RECEPTIONIST_SERVICE_TOKENS")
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

pub struct ReceptionistConfig {
    pub auth: ServiceAuth,
}

impl ReceptionistConfig {
    pub fn from_env() -> ReceptionistConfig {
        ReceptionistConfig { auth: ServiceAuth::from_env() }
    }

    pub fn new(auth: ServiceAuth) -> ReceptionistConfig {
        ReceptionistConfig { auth }
    }
}

// ---------------------------------------------------------------------------
// Persisted number records (serde mirrors of the carrier-core model —
// carrier-core deliberately carries no serde, so services mirror its
// public fields; same mirror as il-messaging-service)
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

// ---------------------------------------------------------------------------
// Attendant model: actions, menus, attendants
// ---------------------------------------------------------------------------

/// One step an attendant can take. Serialized as
/// `{"type": "RouteToNumber", "did": "..."}` etc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Action {
    RouteToNumber { did: String },
    RouteToQueue { queue_id: String },
    RouteToVoicemail { box_id: String },
    SubMenu { menu_id: String },
    /// Play a text prompt, then continue with `next`.
    PlayMessage { text: String, next: Box<Action> },
    Disconnect,
}

impl Action {
    fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Follow the PlayMessage chain to the terminal action at its end.
    fn terminal(&self) -> &Action {
        match self {
            Action::PlayMessage { next, .. } => next.terminal(),
            other => other,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MenuOption {
    pub digit: String,
    pub action: Action,
}

/// One IVR menu. Menus are tenant-scoped configuration data, shared by
/// any attendant of the tenant whose graph reaches them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MenuRecord {
    pub id: String,
    pub tenant_id: String,
    /// Prompt text (TTS text — text only; no audio synthesis here).
    pub prompt_text: String,
    #[serde(default)]
    pub options: Vec<MenuOption>,
    pub timeout_action: Action,
    /// Retries granted after an invalid digit before the attendant's
    /// fallback action runs: invalid #limit still re-prompts, invalid
    /// #limit+1 falls back.
    pub invalid_retry_limit: u32,
    pub created_at: i64,
}

impl MenuRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "prompt_text": self.prompt_text,
            "options": self.options.iter().map(|o| json!({ "digit": o.digit, "action": o.action.json() })).collect::<Vec<_>>(),
            "timeout_action": self.timeout_action.json(),
            "invalid_retry_limit": self.invalid_retry_limit,
            "created_at": self.created_at,
        })
    }

    /// Every action this menu can take (options + timeout).
    fn actions(&self) -> Vec<&Action> {
        let mut v: Vec<&Action> = self.options.iter().map(|o| &o.action).collect();
        v.push(&self.timeout_action);
        v
    }
}

/// An auto-attendant: the entry point bound to one DID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttendantRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub entry_did: String,
    pub root_menu_id: String,
    #[serde(default)]
    pub hours_schedule_id: Option<String>,
    pub fallback_action: Action,
    pub created_at: i64,
}

impl AttendantRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "entry_did": self.entry_did,
            "root_menu_id": self.root_menu_id,
            "hours_schedule_id": self.hours_schedule_id,
            "fallback_action": self.fallback_action.json(),
            "created_at": self.created_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Queues
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStrategy {
    RingAll,
    RoundRobin,
    LongestIdle,
}

pub fn strategy_str(s: QueueStrategy) -> &'static str {
    match s {
        QueueStrategy::RingAll => "RingAll",
        QueueStrategy::RoundRobin => "RoundRobin",
        QueueStrategy::LongestIdle => "LongestIdle",
    }
}

pub fn parse_strategy(s: &str) -> Option<QueueStrategy> {
    match s {
        "RingAll" => Some(QueueStrategy::RingAll),
        "RoundRobin" => Some(QueueStrategy::RoundRobin),
        "LongestIdle" => Some(QueueStrategy::LongestIdle),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// Ordered member DIDs; order is the strategy tie-break order.
    #[serde(default)]
    pub member_dids: Vec<String>,
    /// "RingAll" | "RoundRobin" | "LongestIdle"
    pub strategy: String,
    pub created_at: i64,
}

impl QueueRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "member_dids": self.member_dids,
            "strategy": self.strategy,
            "created_at": self.created_at,
        })
    }

    fn strategy_enum(&self) -> QueueStrategy {
        parse_strategy(&self.strategy).unwrap_or(QueueStrategy::RingAll)
    }
}

/// Caller-supplied queue runtime state for [`next_target`]. The service
/// persists one per queue; the pure function never reads a clock or a
/// store, so selection is fully deterministic given (queue, state).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QueueState {
    #[serde(default)]
    pub cursor: usize,
    #[serde(default)]
    pub last_rung_at: BTreeMap<String, i64>,
}

/// The result of one queue selection: the DID(s) to ring, in order,
/// plus the advanced state the caller must persist.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueSelection {
    pub targets: Vec<String>,
    pub state: QueueState,
}

/// Pure queue target selection, per strategy:
///
/// - `RingAll` — every member, in member order; state unchanged.
/// - `RoundRobin` — the member at `state.cursor` (mod len); the new
///   state's cursor advances by one.
/// - `LongestIdle` — the member whose `last_rung_at` is smallest (a
///   member never rung counts as idle since forever and wins; ties
///   break by member order); the new state records the chosen member
///   as rung at (max recorded rung + 1), a logical clock that keeps
///   the function deterministic without reading wall time.
///
/// An empty queue selects nothing (`None`).
pub fn next_target(queue: &QueueRecord, state: &QueueState) -> Option<QueueSelection> {
    if queue.member_dids.is_empty() {
        return None;
    }
    match queue.strategy_enum() {
        QueueStrategy::RingAll => Some(QueueSelection {
            targets: queue.member_dids.clone(),
            state: state.clone(),
        }),
        QueueStrategy::RoundRobin => {
            let idx = state.cursor % queue.member_dids.len();
            let mut next = state.clone();
            next.cursor = state.cursor + 1;
            Some(QueueSelection { targets: vec![queue.member_dids[idx].clone()], state: next })
        }
        QueueStrategy::LongestIdle => {
            let mut best: Option<(usize, &String)> = None;
            let mut best_idle = i64::MAX;
            for (i, did) in queue.member_dids.iter().enumerate() {
                let idle_since = state.last_rung_at.get(did).copied().unwrap_or(i64::MIN);
                if idle_since < best_idle {
                    best_idle = idle_since;
                    best = Some((i, did));
                }
            }
            let (_, chosen) = best?;
            let mut next = state.clone();
            let tick = next.last_rung_at.values().max().copied().unwrap_or(0) + 1;
            next.last_rung_at.insert(chosen.clone(), tick);
            Some(QueueSelection { targets: vec![chosen.clone()], state: next })
        }
    }
}

// ---------------------------------------------------------------------------
// Voicemail boxes + message records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmBoxRecord {
    pub id: String,
    pub tenant_id: String,
    pub owner_did: String,
    pub created_at: i64,
}

impl VmBoxRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "owner_did": self.owner_did,
            "created_at": self.created_at,
        })
    }
}

/// A voicemail message record. Records only — `audio_ref` is an opaque
/// reference; no transcription is performed or claimed (CM-7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmMessageRecord {
    pub id: String,
    pub box_id: String,
    pub tenant_id: String,
    pub caller: String,
    pub at: i64,
    #[serde(default)]
    pub duration_secs: Option<u32>,
    pub audio_ref: String,
    pub read: bool,
}

impl VmMessageRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "box_id": self.box_id,
            "tenant_id": self.tenant_id,
            "caller": self.caller,
            "at": self.at,
            "duration_secs": self.duration_secs,
            "audio_ref": self.audio_ref,
            "read": self.read,
        })
    }
}

// ---------------------------------------------------------------------------
// Business-hours schedules
// ---------------------------------------------------------------------------

/// One weekly window: weekday 0=Monday .. 6=Sunday, minutes of day
/// [start_min, end_min) in the schedule's fixed-offset local time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DayWindow {
    pub weekday: u8,
    pub start_min: u16,
    pub end_min: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// Fixed UTC offset in minutes for this schedule's local time.
    /// IANA zones / DST are a named remainder — not faked here.
    pub utc_offset_minutes: i32,
    #[serde(default)]
    pub windows: Vec<DayWindow>,
    /// Holiday override dates, local "YYYY-MM-DD": closed all day.
    #[serde(default)]
    pub holidays: Vec<String>,
    pub created_at: i64,
}

impl ScheduleRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "utc_offset_minutes": self.utc_offset_minutes,
            "windows": self.windows.iter().map(|w| json!({ "weekday": w.weekday, "start_min": w.start_min, "end_min": w.end_min })).collect::<Vec<_>>(),
            "holidays": self.holidays,
            "created_at": self.created_at,
        })
    }
}

/// Civil date (proleptic Gregorian) for a day count since 1970-01-01,
/// as "YYYY-MM-DD" (Howard Hinnant's civil-from-days algorithm).
pub fn civil_date(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}")
}

/// Pure business-hours check: is `at_unix` inside the schedule?
/// Local time = UTC + the schedule's fixed offset. A holiday date is
/// closed all day, overriding any weekly window.
pub fn is_open(schedule: &ScheduleRecord, at_unix: i64) -> bool {
    let local = at_unix + (schedule.utc_offset_minutes as i64) * 60;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let minute_of_day = (secs / 60) as u16;
    if schedule.holidays.iter().any(|h| h == &civil_date(days)) {
        return false;
    }
    // 1970-01-01 was a Thursday; weekday 0=Monday .. 6=Sunday.
    let weekday = (days + 3).rem_euclid(7) as u8;
    schedule
        .windows
        .iter()
        .any(|w| w.weekday == weekday && w.start_min <= minute_of_day && minute_of_day < w.end_min)
}

// ---------------------------------------------------------------------------
// Menu graph validation
// ---------------------------------------------------------------------------

/// Validate one attendant's menu graph against the tenant's menus,
/// queues, boxes and schedules. Returns the list of problem codes
/// (empty = valid). Checks: root menu exists; the hours schedule
/// exists; every SubMenu / RouteToQueue / RouteToVoicemail reference
/// (in options, timeout actions, PlayMessage chains and the fallback)
/// resolves tenant-scoped; every menu of the tenant reachable from
/// the root or the fallback (an orphan menu is a configuration error,
/// per the lane brief's unreachable-menu rule); and every reachable
/// menu can terminate — a cycle of submenus with no terminal action
/// anywhere is rejected, as is a fallback that cannot terminate.
pub fn validate_graph(
    attendant: &AttendantRecord,
    menus: &[MenuRecord],
    queues: &[QueueRecord],
    boxes: &[VmBoxRecord],
    schedules: &[ScheduleRecord],
) -> Result<(), Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let menu_by_id: HashMap<&str, &MenuRecord> =
        menus.iter().map(|m| (m.id.as_str(), m)).collect();
    let queue_ids: HashSet<&str> = queues.iter().map(|q| q.id.as_str()).collect();
    let box_ids: HashSet<&str> = boxes.iter().map(|b| b.id.as_str()).collect();

    if let Some(sid) = &attendant.hours_schedule_id {
        if !schedules.iter().any(|s| &s.id == sid) {
            errors.push(format!("dangling_schedule:{sid}"));
        }
    }
    if !menu_by_id.contains_key(attendant.root_menu_id.as_str()) {
        errors.push(format!("root_menu_missing:{}", attendant.root_menu_id));
        return Err(errors);
    }

    // Reference integrity for every action of every menu + fallback.
    fn check_action(
        action: &Action,
        menu_by_id: &HashMap<&str, &MenuRecord>,
        queue_ids: &HashSet<&str>,
        box_ids: &HashSet<&str>,
        errors: &mut Vec<String>,
    ) {
        match action.terminal() {
            Action::SubMenu { menu_id } => {
                if !menu_by_id.contains_key(menu_id.as_str()) {
                    errors.push(format!("dangling_submenu:{menu_id}"));
                }
            }
            Action::RouteToQueue { queue_id } => {
                if !queue_ids.contains(queue_id.as_str()) {
                    errors.push(format!("dangling_queue:{queue_id}"));
                }
            }
            Action::RouteToVoicemail { box_id } => {
                if !box_ids.contains(box_id.as_str()) {
                    errors.push(format!("dangling_voicemail_box:{box_id}"));
                }
            }
            _ => {}
        }
    }
    for menu in menus {
        for action in menu.actions() {
            check_action(action, &menu_by_id, &queue_ids, &box_ids, &mut errors);
        }
    }
    check_action(&attendant.fallback_action, &menu_by_id, &queue_ids, &box_ids, &mut errors);

    // Reachability: BFS from the root, plus the fallback's submenu.
    let mut reachable: HashSet<&str> = HashSet::new();
    let mut frontier: VecDeque<&str> = VecDeque::new();
    frontier.push_back(attendant.root_menu_id.as_str());
    if let Action::SubMenu { menu_id } = attendant.fallback_action.terminal() {
        frontier.push_back(menu_id.as_str());
    }
    while let Some(id) = frontier.pop_front() {
        if !reachable.insert(id) {
            continue;
        }
        if let Some(menu) = menu_by_id.get(id) {
            for action in menu.actions() {
                if let Action::SubMenu { menu_id } = action.terminal() {
                    frontier.push_back(menu_id.as_str());
                }
            }
        }
    }
    for menu in menus {
        if !reachable.contains(menu.id.as_str()) {
            errors.push(format!("unreachable_menu:{}", menu.id));
        }
    }

    // Termination: a menu terminates if any of its actions resolves
    // (through PlayMessage) to a non-SubMenu action, or to a submenu
    // that terminates. Fixpoint over the reachable set.
    let mut terminating: HashSet<&str> = HashSet::new();
    loop {
        let mut grew = false;
        for menu in menus {
            if terminating.contains(menu.id.as_str()) {
                continue;
            }
            let can = menu.actions().iter().any(|a| match a.terminal() {
                Action::SubMenu { menu_id } => terminating.contains(menu_id.as_str()),
                _ => true,
            });
            if can {
                terminating.insert(menu.id.as_str());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    for id in &reachable {
        if menu_by_id.contains_key(id) && !terminating.contains(id) {
            errors.push(format!("non_terminating_menu:{id}"));
        }
    }
    match attendant.fallback_action.terminal() {
        Action::SubMenu { menu_id } => {
            if menu_by_id.contains_key(menu_id.as_str()) && !terminating.contains(menu_id.as_str()) {
                errors.push("fallback_non_terminating".to_string());
            }
        }
        _ => {}
    }

    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

// ---------------------------------------------------------------------------
// Session engine — the deterministic IVR runtime core
// ---------------------------------------------------------------------------

/// A live (or finished) IVR session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub attendant_id: String,
    #[serde(default)]
    pub caller: Option<String>,
    pub current_menu_id: String,
    #[serde(default)]
    pub invalid_count: u32,
    #[serde(default)]
    pub ended: bool,
    #[serde(default)]
    pub end_reason: Option<String>,
    pub created_at: i64,
}

impl SessionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "attendant_id": self.attendant_id,
            "caller": self.caller,
            "current_menu_id": self.current_menu_id,
            "invalid_count": self.invalid_count,
            "ended": self.ended,
            "end_reason": self.end_reason,
            "created_at": self.created_at,
        })
    }
}

/// Caller input to the session engine.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionInput {
    Digit(String),
    Timeout,
    Invalid,
}

/// One effect the engine asks its host to perform. The engine itself
/// performs no I/O: prompts are text, routes are carrier-core
/// decisions, voicemail is a record instruction.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    PlayPrompt { text: String },
    Route {
        target_did: String,
        /// All DIDs to ring (RingAll queues yield more than one).
        targets: Vec<String>,
        carrier: String,
        trunk_priority: u32,
        attestation: String,
        outbound_per_min_micro_usd: u32,
    },
    RecordVoicemail { box_id: String },
    End { reason: String },
}

impl Effect {
    fn json(&self) -> Value {
        match self {
            Effect::PlayPrompt { text } => json!({ "type": "PlayPrompt", "text": text }),
            Effect::Route { target_did, targets, carrier, trunk_priority, attestation, outbound_per_min_micro_usd } => json!({
                "type": "Route",
                "target_did": target_did,
                "targets": targets,
                "carrier": carrier,
                "trunk_priority": trunk_priority,
                "attestation": attestation,
                "outbound_per_min_micro_usd": outbound_per_min_micro_usd,
            }),
            Effect::RecordVoicemail { box_id } => {
                json!({ "type": "RecordVoicemail", "box_id": box_id })
            }
            Effect::End { reason } => json!({ "type": "End", "reason": reason }),
        }
    }
}

fn effects_json(effects: &[Effect]) -> Value {
    json!(effects.iter().map(|e| e.json()).collect::<Vec<_>>())
}

/// Everything `step`/`begin_session` resolve against: the attendant,
/// the tenant's menus + queues, and carrier-core's registry + routing
/// engine. Borrowed, deterministic, no I/O.
pub struct EngineContext<'a> {
    pub attendant: &'a AttendantRecord,
    pub menus: &'a [MenuRecord],
    pub queues: &'a [QueueRecord],
    pub registry: &'a NumberRegistry,
    pub routing: &'a RoutingEngine,
}

impl<'a> EngineContext<'a> {
    fn menu(&self, id: &str) -> Option<&'a MenuRecord> {
        self.menus.iter().find(|m| m.id == id)
    }
    fn queue(&self, id: &str) -> Option<&'a QueueRecord> {
        self.queues.iter().find(|q| q.id == id)
    }
}

fn end_session(session: &mut SessionRecord, reason: &str) -> Effect {
    session.ended = true;
    session.end_reason = Some(reason.to_string());
    Effect::End { reason: reason.to_string() }
}

/// Resolve a route through carrier-core: the attendant's entry DID is
/// the caller ID presented, `target` is the destination. Attestation +
/// failover semantics are carrier-core's, unchanged.
fn route_effect(
    session: &mut SessionRecord,
    ctx: &EngineContext,
    target: &str,
    targets: Vec<String>,
    reason: &str,
) -> Vec<Effect> {
    match ctx.routing.select(ctx.registry, &ctx.attendant.entry_did, target) {
        Ok(decision) => {
            let attestation = match decision.attestation {
                Attestation::A => "A",
            };
            let route = Effect::Route {
                target_did: target.to_string(),
                targets,
                carrier: carrier_str(decision.carrier).to_string(),
                trunk_priority: decision.trunk_priority,
                attestation: attestation.to_string(),
                outbound_per_min_micro_usd: decision.route.outbound_per_min_micro_usd,
            };
            let end = end_session(session, reason);
            vec![route, end]
        }
        Err(_) => {
            let end = end_session(session, "route_failed");
            vec![end]
        }
    }
}

/// Apply one action to the session, producing its effects. `via` is
/// "menu" for menu-chosen actions or "fallback" when the attendant's
/// fallback action is running (end reasons record which).
fn apply_action(
    session: &mut SessionRecord,
    ctx: &EngineContext,
    queue_states: &mut BTreeMap<String, QueueState>,
    action: &Action,
    via: &str,
) -> Vec<Effect> {
    match action {
        Action::PlayMessage { text, next } => {
            let mut effects = vec![Effect::PlayPrompt { text: text.clone() }];
            effects.extend(apply_action(session, ctx, queue_states, next, via));
            effects
        }
        Action::SubMenu { menu_id } => match ctx.menu(menu_id) {
            Some(menu) => {
                session.current_menu_id = menu.id.clone();
                session.invalid_count = 0;
                vec![Effect::PlayPrompt { text: menu.prompt_text.clone() }]
            }
            None => vec![end_session(session, "menu_missing")],
        },
        Action::RouteToNumber { did } => {
            route_effect(session, ctx, did, vec![did.clone()], "routed_to_number")
        }
        Action::RouteToQueue { queue_id } => match ctx.queue(queue_id) {
            Some(queue) => {
                let state = queue_states.get(queue_id).cloned().unwrap_or_default();
                match next_target(queue, &state) {
                    Some(selection) => {
                        queue_states.insert(queue_id.clone(), selection.state);
                        let primary = selection.targets[0].clone();
                        route_effect(session, ctx, &primary, selection.targets, "routed_to_queue")
                    }
                    None => vec![end_session(session, "queue_empty")],
                }
            }
            None => vec![end_session(session, "queue_missing")],
        },
        Action::RouteToVoicemail { box_id } => {
            let reason = if via == "fallback" { "fallback_voicemail" } else { "voicemail" };
            let end = end_session(session, reason);
            vec![Effect::RecordVoicemail { box_id: box_id.clone() }, end]
        }
        Action::Disconnect => {
            let reason = if via == "fallback" { "fallback_disconnect" } else { "disconnect" };
            vec![end_session(session, reason)]
        }
    }
}

fn invalid_path(
    session: &mut SessionRecord,
    ctx: &EngineContext,
    queue_states: &mut BTreeMap<String, QueueState>,
    menu: &MenuRecord,
) -> Vec<Effect> {
    session.invalid_count += 1;
    if session.invalid_count <= menu.invalid_retry_limit {
        vec![Effect::PlayPrompt { text: menu.prompt_text.clone() }]
    } else {
        let fallback = ctx.attendant.fallback_action.clone();
        apply_action(session, ctx, queue_states, &fallback, "fallback")
    }
}

/// Advance the session by one input. Deterministic: the same
/// (session, input, context, queue states) always yields the same
/// effects.
pub fn step(
    session: &mut SessionRecord,
    input: &SessionInput,
    ctx: &EngineContext,
    queue_states: &mut BTreeMap<String, QueueState>,
) -> Vec<Effect> {
    if session.ended {
        return vec![Effect::End { reason: "session_already_ended".to_string() }];
    }
    let menu = match ctx.menu(&session.current_menu_id) {
        Some(m) => m.clone(),
        None => return vec![end_session(session, "menu_missing")],
    };
    match input {
        SessionInput::Digit(digit) => {
            match menu.options.iter().find(|o| &o.digit == digit) {
                Some(option) => {
                    let action = option.action.clone();
                    apply_action(session, ctx, queue_states, &action, "menu")
                }
                None => invalid_path(session, ctx, queue_states, &menu),
            }
        }
        SessionInput::Invalid => invalid_path(session, ctx, queue_states, &menu),
        SessionInput::Timeout => {
            let action = menu.timeout_action.clone();
            apply_action(session, ctx, queue_states, &action, "menu")
        }
    }
}

/// Open a session on an attendant at `at_unix`. When the attendant has
/// a business-hours schedule and it is closed at `at_unix`, the
/// fallback action runs immediately (after-hours coverage); otherwise
/// the root menu's prompt plays.
pub fn begin_session(
    id: String,
    caller: Option<String>,
    at_unix: i64,
    schedule: Option<&ScheduleRecord>,
    ctx: &EngineContext,
    queue_states: &mut BTreeMap<String, QueueState>,
) -> (SessionRecord, Vec<Effect>) {
    let attendant = ctx.attendant;
    let mut session = SessionRecord {
        id,
        tenant_id: attendant.tenant_id.clone(),
        attendant_id: attendant.id.clone(),
        caller,
        current_menu_id: attendant.root_menu_id.clone(),
        invalid_count: 0,
        ended: false,
        end_reason: None,
        created_at: at_unix,
    };
    let closed = attendant.hours_schedule_id.is_some()
        && schedule.map(|s| !is_open(s, at_unix)).unwrap_or(true);
    if closed {
        let fallback = attendant.fallback_action.clone();
        let effects = apply_action(&mut session, ctx, queue_states, &fallback, "fallback");
        return (session, effects);
    }
    let effects = match ctx.menu(&attendant.root_menu_id) {
        Some(menu) => vec![Effect::PlayPrompt { text: menu.prompt_text.clone() }],
        None => vec![end_session(&mut session, "menu_missing")],
    };
    (session, effects)
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default, Clone)]
struct Store {
    numbers: Vec<NumberRecord>,
    attendants: Vec<AttendantRecord>,
    menus: Vec<MenuRecord>,
    queues: Vec<QueueRecord>,
    boxes: Vec<VmBoxRecord>,
    vm_messages: Vec<VmMessageRecord>,
    schedules: Vec<ScheduleRecord>,
    sessions: Vec<SessionRecord>,
    queue_states: BTreeMap<String, QueueState>,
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

    fn tenant_menus(&self, tenant: &str) -> Vec<MenuRecord> {
        self.menus.iter().filter(|m| m.tenant_id == tenant).cloned().collect()
    }
    fn tenant_queues(&self, tenant: &str) -> Vec<QueueRecord> {
        self.queues.iter().filter(|q| q.tenant_id == tenant).cloned().collect()
    }
    fn tenant_boxes(&self, tenant: &str) -> Vec<VmBoxRecord> {
        self.boxes.iter().filter(|b| b.tenant_id == tenant).cloned().collect()
    }
    fn tenant_schedules(&self, tenant: &str) -> Vec<ScheduleRecord> {
        self.schedules.iter().filter(|s| s.tenant_id == tenant).cloned().collect()
    }

    /// Validate every attendant graph of a tenant against a candidate
    /// store state (used to accept/reject a mutation atomically).
    fn validate_tenant(&self, tenant: &str) -> Result<(), Vec<String>> {
        let menus = self.tenant_menus(tenant);
        let queues = self.tenant_queues(tenant);
        let boxes = self.tenant_boxes(tenant);
        let schedules = self.tenant_schedules(tenant);
        for attendant in self.attendants.iter().filter(|a| a.tenant_id == tenant) {
            validate_graph(attendant, &menus, &queues, &boxes, &schedules)?;
        }
        Ok(())
    }
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn graph_invalid_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("menu graph invalid: {}", problems.join(", ")),
            "code": "menu_graph_invalid",
            "details": problems,
        }),
    )
}

fn carrier_error_response(err: &CarrierError) -> Response {
    match err {
        CarrierError::DuplicateDid { .. } => typed_response(409, "duplicate_did", &err.to_string()),
        CarrierError::NumberNotFound { .. } => {
            typed_response(404, "number_not_found", &err.to_string())
        }
        CarrierError::TenantMismatch { .. } => {
            typed_response(403, "tenant_mismatch", &err.to_string())
        }
        CarrierError::AttestationRefused { .. } => {
            typed_response(403, "attestation_refused", &err.to_string())
        }
        CarrierError::NoHealthyTrunk => typed_response(503, "no_healthy_trunk", &err.to_string()),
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

fn authed(config: &ReceptionistConfig, request: &Request) -> Option<Response> {
    match config.auth.authenticate(request) {
        Ok(_) => None,
        Err(e) => Some(Response::from_error(&e)),
    }
}

// ---------------------------------------------------------------------------
// Numbers (supporting — same shape as il-messaging-service)
// ---------------------------------------------------------------------------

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

fn assign_number(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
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
        reg.assign(number).map_err(|e| PlatformError::new(409, e.to_string()))?;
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

fn list_numbers(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let nums: Vec<Value> = s
            .numbers
            .iter()
            .filter(|n| n.tenant_id == tenant)
            .map(number_json)
            .collect();
        Response::json(200, json!(nums))
    })
}

// ---------------------------------------------------------------------------
// Attendants CRUD (graph-validated on save)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AttendantRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    name: String,
    entry_did: String,
    root_menu_id: String,
    #[serde(default)]
    hours_schedule_id: Option<String>,
    fallback_action: Action,
}

fn attendant_from_req(req: &AttendantRequest, existing: Option<&AttendantRecord>) -> AttendantRecord {
    AttendantRecord {
        id: existing
            .map(|e| e.id.clone())
            .or_else(|| req.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: existing
            .map(|e| e.tenant_id.clone())
            .unwrap_or_else(|| req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string())),
        name: req.name.clone(),
        entry_did: req.entry_did.clone(),
        root_menu_id: req.root_menu_id.clone(),
        hours_schedule_id: req.hours_schedule_id.clone(),
        fallback_action: req.fallback_action.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or_else(now_unix),
    }
}

fn create_attendant(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: AttendantRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() || req.entry_did.trim().is_empty() {
        return typed_response(400, "bad_request", "an attendant name and entry_did are required");
    }
    let rec = attendant_from_req(&req, None);
    let tenant = rec.tenant_id.clone();
    let body = rec.json();
    let result = store.mutate(|s| {
        if s.attendants.iter().any(|a| a.id == rec.id) {
            return Err(PlatformError::conflict("attendant id already exists"));
        }
        let mut candidate = s.clone();
        candidate.attendants.push(rec.clone());
        candidate
            .validate_tenant(&tenant)
            .map_err(|problems| PlatformError::new(400, problems.join(",")))?;
        s.attendants.push(rec.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) if e.status == 400 => {
            let problems: Vec<String> = e.message.split(',').map(|p| p.to_string()).collect();
            graph_invalid_response(&problems)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_attendants(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let items: Vec<Value> =
            s.attendants.iter().filter(|a| a.tenant_id == tenant).map(|a| a.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_attendant(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.attendants.iter().find(|a| a.id == id && a.tenant_id == tenant) {
        Some(a) => Response::json(200, a.json()),
        None => typed_response(404, "attendant_not_found", "attendant not found"),
    })
}

fn update_attendant(
    store: &Shared,
    config: &ReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: AttendantRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let existing = store.read(|s| {
        s.attendants.iter().find(|a| a.id == id && a.tenant_id == tenant).cloned()
    });
    let existing = match existing {
        Some(a) => a,
        None => return typed_response(404, "attendant_not_found", "attendant not found"),
    };
    let rec = attendant_from_req(&req, Some(&existing));
    let body = rec.json();
    let result = store.mutate(|s| {
        let mut candidate = s.clone();
        if let Some(slot) = candidate.attendants.iter_mut().find(|a| a.id == id) {
            *slot = rec.clone();
        }
        candidate
            .validate_tenant(&tenant)
            .map_err(|problems| PlatformError::new(400, problems.join(",")))?;
        if let Some(slot) = s.attendants.iter_mut().find(|a| a.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) if e.status == 400 => {
            let problems: Vec<String> = e.message.split(',').map(|p| p.to_string()).collect();
            graph_invalid_response(&problems)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_attendant(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.attendants.len();
        s.attendants.retain(|a| !(a.id == id && a.tenant_id == tenant));
        if s.attendants.len() == before {
            return Err(PlatformError::not_found("attendant not found"));
        }
        s.sessions.retain(|sess| sess.attendant_id != id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) => {
            if e.status == 404 {
                typed_response(404, "attendant_not_found", "attendant not found")
            } else {
                Response::from_error(&e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Menus CRUD (any save re-validates the tenant's attendant graphs)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MenuRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    prompt_text: String,
    #[serde(default)]
    options: Vec<MenuOption>,
    timeout_action: Action,
    #[serde(default)]
    invalid_retry_limit: Option<u32>,
}

fn menu_from_req(req: &MenuRequest, existing: Option<&MenuRecord>) -> MenuRecord {
    MenuRecord {
        id: existing
            .map(|e| e.id.clone())
            .or_else(|| req.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: existing
            .map(|e| e.tenant_id.clone())
            .unwrap_or_else(|| req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string())),
        prompt_text: req.prompt_text.clone(),
        options: req.options.clone(),
        timeout_action: req.timeout_action.clone(),
        invalid_retry_limit: req.invalid_retry_limit.unwrap_or(2),
        created_at: existing.map(|e| e.created_at).unwrap_or_else(now_unix),
    }
}

/// Apply a menu mutation to a candidate store and validate the
/// tenant's graphs; commit only when valid.
fn mutate_menu(
    store: &Shared,
    tenant: &str,
    change: impl FnOnce(&mut Store) -> Result<(), PlatformError>,
) -> Result<(), Response> {
    let result = store.mutate(|s| {
        let mut candidate = s.clone();
        change(&mut candidate)?;
        candidate
            .validate_tenant(tenant)
            .map_err(|problems| PlatformError::new(400, problems.join(",")))?;
        *s = candidate;
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.status == 400 => {
            let problems: Vec<String> = e.message.split(',').map(|p| p.to_string()).collect();
            Err(graph_invalid_response(&problems))
        }
        Err(e) => Err(Response::from_error(&e)),
    }
}

fn create_menu(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: MenuRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.prompt_text.trim().is_empty() {
        return typed_response(400, "bad_request", "a menu prompt_text is required");
    }
    let rec = menu_from_req(&req, None);
    let tenant = rec.tenant_id.clone();
    let body = rec.json();
    let stored = rec.clone();
    match mutate_menu(store, &tenant, move |s| {
        if s.menus.iter().any(|m| m.id == stored.id) {
            return Err(PlatformError::conflict("menu id already exists"));
        }
        s.menus.push(stored);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(resp) => resp,
    }
}

fn list_menus(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let items: Vec<Value> =
            s.menus.iter().filter(|m| m.tenant_id == tenant).map(|m| m.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_menu(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.menus.iter().find(|m| m.id == id && m.tenant_id == tenant) {
        Some(m) => Response::json(200, m.json()),
        None => typed_response(404, "menu_not_found", "menu not found"),
    })
}

fn update_menu(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: MenuRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let existing =
        store.read(|s| s.menus.iter().find(|m| m.id == id && m.tenant_id == tenant).cloned());
    let existing = match existing {
        Some(m) => m,
        None => return typed_response(404, "menu_not_found", "menu not found"),
    };
    let rec = menu_from_req(&req, Some(&existing));
    let body = rec.json();
    let stored = rec.clone();
    match mutate_menu(store, &tenant, move |s| {
        if let Some(slot) = s.menus.iter_mut().find(|m| m.id == stored.id) {
            *slot = stored;
        }
        Ok(())
    }) {
        Ok(()) => Response::json(200, body),
        Err(resp) => resp,
    }
}

fn delete_menu(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let exists = store.read(|s| s.menus.iter().any(|m| m.id == id && m.tenant_id == tenant));
    if !exists {
        return typed_response(404, "menu_not_found", "menu not found");
    }
    match mutate_menu(store, &tenant, move |s| {
        s.menus.retain(|m| m.id != id);
        Ok(())
    }) {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// Queues CRUD
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct QueueRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    name: String,
    #[serde(default)]
    member_dids: Vec<String>,
    strategy: String,
}

fn queue_from_req(req: &QueueRequest, existing: Option<&QueueRecord>) -> QueueRecord {
    QueueRecord {
        id: existing
            .map(|e| e.id.clone())
            .or_else(|| req.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: existing
            .map(|e| e.tenant_id.clone())
            .unwrap_or_else(|| req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string())),
        name: req.name.clone(),
        member_dids: req.member_dids.clone(),
        strategy: req.strategy.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or_else(now_unix),
    }
}

fn create_queue(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: QueueRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a queue name is required");
    }
    if parse_strategy(&req.strategy).is_none() {
        return typed_response(
            400,
            "bad_strategy",
            "strategy must be RingAll, RoundRobin or LongestIdle",
        );
    }
    let rec = queue_from_req(&req, None);
    let body = rec.json();
    let result = store.mutate(|s| {
        if s.queues.iter().any(|q| q.id == rec.id) {
            return Err(PlatformError::conflict("queue id already exists"));
        }
        s.queues.push(rec.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_queues(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let items: Vec<Value> =
            s.queues.iter().filter(|q| q.tenant_id == tenant).map(|q| q.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_queue(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.queues.iter().find(|q| q.id == id && q.tenant_id == tenant) {
        Some(q) => Response::json(200, q.json()),
        None => typed_response(404, "queue_not_found", "queue not found"),
    })
}

fn update_queue(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: QueueRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if parse_strategy(&req.strategy).is_none() {
        return typed_response(
            400,
            "bad_strategy",
            "strategy must be RingAll, RoundRobin or LongestIdle",
        );
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let existing =
        store.read(|s| s.queues.iter().find(|q| q.id == id && q.tenant_id == tenant).cloned());
    let existing = match existing {
        Some(q) => q,
        None => return typed_response(404, "queue_not_found", "queue not found"),
    };
    let rec = queue_from_req(&req, Some(&existing));
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.queues.iter_mut().find(|q| q.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_queue(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.queues.len();
        s.queues.retain(|q| !(q.id == id && q.tenant_id == tenant));
        if s.queues.len() == before {
            return Err(PlatformError::not_found("queue not found"));
        }
        s.queue_states.remove(id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) => {
            if e.status == 404 {
                typed_response(404, "queue_not_found", "queue not found")
            } else {
                Response::from_error(&e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Voicemail boxes + messages
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct BoxRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    owner_did: String,
}

fn create_box(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: BoxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.owner_did.trim().is_empty() {
        return typed_response(400, "bad_request", "an owner_did is required");
    }
    let rec = VmBoxRecord {
        id: req.id.clone().unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string()),
        owner_did: req.owner_did.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        if s.boxes.iter().any(|b| b.id == rec.id) {
            return Err(PlatformError::conflict("box id already exists"));
        }
        s.boxes.push(rec.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_boxes(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let items: Vec<Value> =
            s.boxes.iter().filter(|b| b.tenant_id == tenant).map(|b| b.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_box(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.boxes.iter().find(|b| b.id == id && b.tenant_id == tenant) {
        Some(b) => Response::json(200, b.json()),
        None => typed_response(404, "box_not_found", "box not found"),
    })
}

fn delete_box(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.boxes.len();
        s.boxes.retain(|b| !(b.id == id && b.tenant_id == tenant));
        if s.boxes.len() == before {
            return Err(PlatformError::not_found("box not found"));
        }
        s.vm_messages.retain(|m| m.box_id != id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) => {
            if e.status == 404 {
                typed_response(404, "box_not_found", "box not found")
            } else {
                Response::from_error(&e)
            }
        }
    }
}

#[derive(Deserialize)]
struct VmMessageRequest {
    #[serde(default)]
    tenant: Option<String>,
    caller: String,
    #[serde(default)]
    at: Option<i64>,
    #[serde(default)]
    duration_secs: Option<u32>,
    audio_ref: String,
}

fn record_vm_message(
    store: &Shared,
    config: &ReceptionistConfig,
    request: &Request,
    box_id: &str,
) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: VmMessageRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.caller.trim().is_empty() || req.audio_ref.trim().is_empty() {
        return typed_response(400, "bad_request", "a caller and an audio_ref are required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let box_rec = store.read(|s| {
        s.boxes.iter().find(|b| b.id == box_id && b.tenant_id == tenant).cloned()
    });
    if box_rec.is_none() {
        return typed_response(404, "box_not_found", "box not found");
    }
    let rec = VmMessageRecord {
        id: Uuid::new_v4().to_string(),
        box_id: box_id.to_string(),
        tenant_id: tenant,
        caller: req.caller.clone(),
        at: req.at.unwrap_or_else(now_unix),
        duration_secs: req.duration_secs,
        audio_ref: req.audio_ref.clone(),
        read: false,
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        s.vm_messages.push(rec.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_vm_messages(
    store: &Shared,
    config: &ReceptionistConfig,
    request: &Request,
    box_id: &str,
) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        if !s.boxes.iter().any(|b| b.id == box_id && b.tenant_id == tenant) {
            return typed_response(404, "box_not_found", "box not found");
        }
        let items: Vec<Value> = s
            .vm_messages
            .iter()
            .filter(|m| m.box_id == box_id && m.tenant_id == tenant)
            .map(|m| m.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn mark_vm_read(
    store: &Shared,
    config: &ReceptionistConfig,
    request: &Request,
    box_id: &str,
    message_id: &str,
) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        if !s.boxes.iter().any(|b| b.id == box_id && b.tenant_id == tenant) {
            return Err(PlatformError::not_found("box not found"));
        }
        match s
            .vm_messages
            .iter_mut()
            .find(|m| m.id == message_id && m.box_id == box_id && m.tenant_id == tenant)
        {
            Some(m) => {
                m.read = true;
                Ok(m.json())
            }
            None => Err(PlatformError::not_found("voicemail message not found")),
        }
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) => {
            if e.status == 404 {
                typed_response(404, "not_found", &e.message)
            } else {
                Response::from_error(&e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Schedules CRUD
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ScheduleRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    name: String,
    utc_offset_minutes: i32,
    #[serde(default)]
    windows: Vec<DayWindow>,
    #[serde(default)]
    holidays: Vec<String>,
}

fn schedule_from_req(req: &ScheduleRequest, existing: Option<&ScheduleRecord>) -> ScheduleRecord {
    ScheduleRecord {
        id: existing
            .map(|e| e.id.clone())
            .or_else(|| req.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        tenant_id: existing
            .map(|e| e.tenant_id.clone())
            .unwrap_or_else(|| req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string())),
        name: req.name.clone(),
        utc_offset_minutes: req.utc_offset_minutes,
        windows: req.windows.clone(),
        holidays: req.holidays.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or_else(now_unix),
    }
}

fn validate_schedule(req: &ScheduleRequest) -> Option<Response> {
    if req.name.trim().is_empty() {
        return Some(typed_response(400, "bad_request", "a schedule name is required"));
    }
    if !(-840..=840).contains(&req.utc_offset_minutes) {
        return Some(typed_response(
            400,
            "bad_offset",
            "utc_offset_minutes must be within -840..=840",
        ));
    }
    for w in &req.windows {
        if w.weekday > 6 || w.end_min > 1440 || w.start_min >= w.end_min {
            return Some(typed_response(
                400,
                "bad_window",
                "windows need weekday 0..=6 and 0 <= start_min < end_min <= 1440",
            ));
        }
    }
    None
}

fn create_schedule(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: ScheduleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if let Some(resp) = validate_schedule(&req) {
        return resp;
    }
    let rec = schedule_from_req(&req, None);
    let body = rec.json();
    let result = store.mutate(|s| {
        if s.schedules.iter().any(|x| x.id == rec.id) {
            return Err(PlatformError::conflict("schedule id already exists"));
        }
        s.schedules.push(rec.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_schedules(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let items: Vec<Value> =
            s.schedules.iter().filter(|x| x.tenant_id == tenant).map(|x| x.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_schedule(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.schedules.iter().find(|x| x.id == id && x.tenant_id == tenant) {
        Some(x) => Response::json(200, x.json()),
        None => typed_response(404, "schedule_not_found", "schedule not found"),
    })
}

fn update_schedule(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: ScheduleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if let Some(resp) = validate_schedule(&req) {
        return resp;
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let existing =
        store.read(|s| s.schedules.iter().find(|x| x.id == id && x.tenant_id == tenant).cloned());
    let existing = match existing {
        Some(x) => x,
        None => return typed_response(404, "schedule_not_found", "schedule not found"),
    };
    let rec = schedule_from_req(&req, Some(&existing));
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.schedules.iter_mut().find(|x| x.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_schedule(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let before = s.schedules.len();
        s.schedules.retain(|x| !(x.id == id && x.tenant_id == tenant));
        if s.schedules.len() == before {
            return Err(PlatformError::not_found("schedule not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) => {
            if e.status == 404 {
                typed_response(404, "schedule_not_found", "schedule not found")
            } else {
                Response::from_error(&e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sessions — drive a full call flow over HTTP, no telephony
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateSessionRequest {
    attendant_id: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    caller: Option<String>,
}

fn create_session(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: CreateSessionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    // Snapshot everything the engine resolves against.
    let snapshot = store.read(|s| {
        let attendant =
            s.attendants.iter().find(|a| a.id == req.attendant_id && a.tenant_id == tenant).cloned();
        attendant.map(|attendant| {
            let schedule = attendant
                .hours_schedule_id
                .as_ref()
                .and_then(|sid| s.schedules.iter().find(|x| &x.id == sid).cloned());
            (
                attendant,
                s.tenant_menus(&tenant),
                s.tenant_queues(&tenant),
                schedule,
                s.registry(),
                s.queue_states.clone(),
            )
        })
    });
    let (attendant, menus, queues, schedule, registry, mut queue_states) = match snapshot {
        Some(parts) => parts,
        None => return typed_response(404, "attendant_not_found", "attendant not found"),
    };
    let routing = RoutingEngine::launch_default();
    let ctx = EngineContext { attendant: &attendant, menus: &menus, queues: &queues, registry: &registry, routing: &routing };
    let (session, effects) = begin_session(
        Uuid::new_v4().to_string(),
        req.caller.clone(),
        now_unix(),
        schedule.as_ref(),
        &ctx,
        &mut queue_states,
    );
    let body = json!({ "session": session.json(), "effects": effects_json(&effects) });
    let stored = session.clone();
    let result = store.mutate(|s| {
        s.sessions.push(stored);
        s.queue_states = queue_states;
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_session(store: &Shared, config: &ReceptionistConfig, request: &Request, id: &str) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.sessions.iter().find(|x| x.id == id && x.tenant_id == tenant) {
        Some(x) => Response::json(200, x.json()),
        None => typed_response(404, "session_not_found", "session not found"),
    })
}

#[derive(Deserialize)]
struct SessionInputRequest {
    #[serde(default)]
    digit: Option<String>,
    #[serde(default)]
    input_type: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn session_input(
    store: &Shared,
    config: &ReceptionistConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Some(r) = authed(config, request) {
        return r;
    }
    let req: SessionInputRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let input = if let Some(d) = &req.digit {
        SessionInput::Digit(d.clone())
    } else {
        match req.input_type.as_deref() {
            Some("timeout") => SessionInput::Timeout,
            Some("invalid") => SessionInput::Invalid,
            Some("digit") => match &req.digit {
                Some(d) => SessionInput::Digit(d.clone()),
                None => return typed_response(400, "bad_request", "a digit is required"),
            },
            _ => {
                return typed_response(
                    400,
                    "bad_request",
                    "provide {digit} or {input_type: timeout|invalid}",
                )
            }
        }
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let snapshot = store.read(|s| {
        let session = s.sessions.iter().find(|x| x.id == id && x.tenant_id == tenant).cloned();
        session.and_then(|session| {
            let attendant = s
                .attendants
                .iter()
                .find(|a| a.id == session.attendant_id && a.tenant_id == tenant)
                .cloned()?;
            Some((
                session,
                attendant,
                s.tenant_menus(&tenant),
                s.tenant_queues(&tenant),
                s.registry(),
                s.queue_states.clone(),
            ))
        })
    });
    let (mut session, attendant, menus, queues, registry, mut queue_states) = match snapshot {
        Some(parts) => parts,
        None => return typed_response(404, "session_not_found", "session not found"),
    };
    let routing = RoutingEngine::launch_default();
    let ctx = EngineContext { attendant: &attendant, menus: &menus, queues: &queues, registry: &registry, routing: &routing };
    let effects = step(&mut session, &input, &ctx, &mut queue_states);
    let body = json!({ "session": session.json(), "effects": effects_json(&effects) });
    let stored = session.clone();
    let result = store.mutate(|s| {
        if let Some(slot) = s.sessions.iter_mut().find(|x| x.id == id) {
            *slot = stored;
        }
        s.queue_states = queue_states;
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Receptionist</title></head>
<body>
<h1>Interstitium Receptionist</h1>
<p>The deterministic auto-attendant / IVR engine of the Interstitium
Labs communications suite: multi-level menu trees, business-hours
schedules, call queues and voicemail boxes, driven by a pure session
state machine whose route effects resolve through the carrier-core
routing + attestation guard. Prompts are text; no live call leg is
driven by this service, and the AI receptionist (CM-18..CM-21) is a
separate build.</p>
</body>
</html>"#;

fn route(store: &Shared, config: &ReceptionistConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-receptionist-service",
                "Interstitium Receptionist",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("POST", ["api", "v1", "numbers"]) => assign_number(store, config, request),
        ("GET", ["api", "v1", "numbers"]) => list_numbers(store, config, request),
        ("POST", ["api", "v1", "attendants"]) => create_attendant(store, config, request),
        ("GET", ["api", "v1", "attendants"]) => list_attendants(store, config, request),
        ("GET", ["api", "v1", "attendants", id]) => get_attendant(store, config, request, id),
        ("PUT", ["api", "v1", "attendants", id]) => update_attendant(store, config, request, id),
        ("DELETE", ["api", "v1", "attendants", id]) => delete_attendant(store, config, request, id),
        ("POST", ["api", "v1", "menus"]) => create_menu(store, config, request),
        ("GET", ["api", "v1", "menus"]) => list_menus(store, config, request),
        ("GET", ["api", "v1", "menus", id]) => get_menu(store, config, request, id),
        ("PUT", ["api", "v1", "menus", id]) => update_menu(store, config, request, id),
        ("DELETE", ["api", "v1", "menus", id]) => delete_menu(store, config, request, id),
        ("POST", ["api", "v1", "queues"]) => create_queue(store, config, request),
        ("GET", ["api", "v1", "queues"]) => list_queues(store, config, request),
        ("GET", ["api", "v1", "queues", id]) => get_queue(store, config, request, id),
        ("PUT", ["api", "v1", "queues", id]) => update_queue(store, config, request, id),
        ("DELETE", ["api", "v1", "queues", id]) => delete_queue(store, config, request, id),
        ("POST", ["api", "v1", "boxes"]) => create_box(store, config, request),
        ("GET", ["api", "v1", "boxes"]) => list_boxes(store, config, request),
        ("GET", ["api", "v1", "boxes", id]) => get_box(store, config, request, id),
        ("DELETE", ["api", "v1", "boxes", id]) => delete_box(store, config, request, id),
        ("POST", ["api", "v1", "boxes", id, "messages"]) => {
            record_vm_message(store, config, request, id)
        }
        ("GET", ["api", "v1", "boxes", id, "messages"]) => {
            list_vm_messages(store, config, request, id)
        }
        ("POST", ["api", "v1", "boxes", id, "messages", mid, "read"]) => {
            mark_vm_read(store, config, request, id, mid)
        }
        ("POST", ["api", "v1", "schedules"]) => create_schedule(store, config, request),
        ("GET", ["api", "v1", "schedules"]) => list_schedules(store, config, request),
        ("GET", ["api", "v1", "schedules", id]) => get_schedule(store, config, request, id),
        ("PUT", ["api", "v1", "schedules", id]) => update_schedule(store, config, request, id),
        ("DELETE", ["api", "v1", "schedules", id]) => {
            delete_schedule(store, config, request, id)
        }
        ("POST", ["api", "v1", "sessions"]) => create_session(store, config, request),
        ("GET", ["api", "v1", "sessions", id]) => get_session(store, config, request, id),
        ("POST", ["api", "v1", "sessions", id, "input"]) => {
            session_input(store, config, request, id)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: ReceptionistConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Receptionist", "il-receptionist-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu(id: &str, options: Vec<(&str, Action)>, timeout: Action) -> MenuRecord {
        MenuRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            prompt_text: format!("prompt for {id}"),
            options: options
                .into_iter()
                .map(|(d, a)| MenuOption { digit: d.to_string(), action: a })
                .collect(),
            timeout_action: timeout,
            invalid_retry_limit: 2,
            created_at: 0,
        }
    }

    fn attendant(root: &str, fallback: Action) -> AttendantRecord {
        AttendantRecord {
            id: "att-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "Main".to_string(),
            entry_did: "+14075550100".to_string(),
            root_menu_id: root.to_string(),
            hours_schedule_id: None,
            fallback_action: fallback,
            created_at: 0,
        }
    }

    fn queue(id: &str, strategy: &str, members: &[&str]) -> QueueRecord {
        QueueRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: id.to_string(),
            member_dids: members.iter().map(|m| m.to_string()).collect(),
            strategy: strategy.to_string(),
            created_at: 0,
        }
    }

    #[test]
    fn queue_ring_all_returns_everyone_and_keeps_state() {
        let q = queue("q", "RingAll", &["+1a", "+1b", "+1c"]);
        let state = QueueState::default();
        let sel = next_target(&q, &state).unwrap();
        assert_eq!(sel.targets, vec!["+1a", "+1b", "+1c"]);
        assert_eq!(sel.state, state, "RingAll does not advance state");
    }

    #[test]
    fn queue_round_robin_walks_members_in_order_and_wraps() {
        let q = queue("q", "RoundRobin", &["+1a", "+1b"]);
        let mut state = QueueState::default();
        let first = next_target(&q, &state).unwrap();
        assert_eq!(first.targets, vec!["+1a"]);
        state = first.state;
        let second = next_target(&q, &state).unwrap();
        assert_eq!(second.targets, vec!["+1b"]);
        state = second.state;
        let third = next_target(&q, &state).unwrap();
        assert_eq!(third.targets, vec!["+1a"], "cursor wraps modulo member count");
    }

    #[test]
    fn queue_longest_idle_picks_never_rung_then_least_recent() {
        let q = queue("q", "LongestIdle", &["+1a", "+1b", "+1c"]);
        let mut state = QueueState::default();
        // Everyone idle since forever: member order breaks the tie.
        let first = next_target(&q, &state).unwrap();
        assert_eq!(first.targets, vec!["+1a"]);
        state = first.state;
        // +1b and +1c still never rung; +1b is first of those.
        let second = next_target(&q, &state).unwrap();
        assert_eq!(second.targets, vec!["+1b"]);
        state = second.state;
        let third = next_target(&q, &state).unwrap();
        assert_eq!(third.targets, vec!["+1c"]);
        state = third.state;
        // Now +1a was rung longest ago.
        let fourth = next_target(&q, &state).unwrap();
        assert_eq!(fourth.targets, vec!["+1a"]);
    }

    #[test]
    fn queue_empty_selects_nothing() {
        let q = queue("q", "RingAll", &[]);
        assert!(next_target(&q, &QueueState::default()).is_none());
    }

    fn weekday_schedule() -> ScheduleRecord {
        // Mon..Fri 09:00-17:00 UTC, no holidays.
        ScheduleRecord {
            id: "sched-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "Business hours".to_string(),
            utc_offset_minutes: 0,
            windows: (0..5)
                .map(|weekday| DayWindow { weekday, start_min: 540, end_min: 1020 })
                .collect(),
            holidays: vec![],
            created_at: 0,
        }
    }

    // 2026-11-16 is a Monday; 2026-11-15 a Sunday; 2026-11-17 a Tuesday.
    const MON_NOON_UTC: i64 = 1_794_830_400;
    const MON_0800_UTC: i64 = 1_794_816_000;
    const SUN_NOON_UTC: i64 = 1_794_744_000;

    #[test]
    fn hours_open_inside_weekday_window_closed_outside_and_weekends() {
        let s = weekday_schedule();
        assert!(is_open(&s, MON_NOON_UTC), "Monday noon is inside 09:00-17:00");
        assert!(!is_open(&s, MON_0800_UTC), "Monday 08:00 is before the window");
        assert!(!is_open(&s, SUN_NOON_UTC), "Sunday has no window");
    }

    #[test]
    fn hours_holiday_override_closes_an_open_day() {
        let mut s = weekday_schedule();
        s.holidays = vec!["2026-11-16".to_string()];
        assert!(!is_open(&s, MON_NOON_UTC), "holiday override closes Monday noon");
    }

    #[test]
    fn hours_fixed_offset_shifts_the_local_day() {
        let mut s = weekday_schedule();
        s.utc_offset_minutes = -300; // UTC-5: Monday noon UTC is 07:00 local.
        assert!(!is_open(&s, MON_NOON_UTC));
        s.utc_offset_minutes = 120; // UTC+2: Monday 08:00 UTC is 10:00 local.
        assert!(is_open(&s, MON_0800_UTC));
    }

    #[test]
    fn civil_date_matches_known_days() {
        assert_eq!(civil_date(0), "1970-01-01");
        assert_eq!(civil_date(MON_NOON_UTC.div_euclid(86_400)), "2026-11-16");
        assert_eq!(civil_date(SUN_NOON_UTC.div_euclid(86_400)), "2026-11-15");
    }

    #[test]
    fn validation_rejects_dangling_submenu() {
        let menus = vec![menu(
            "root",
            vec![("1", Action::SubMenu { menu_id: "ghost".to_string() })],
            Action::Disconnect,
        )];
        let att = attendant("root", Action::Disconnect);
        let errs = validate_graph(&att, &menus, &[], &[], &[]).unwrap_err();
        assert!(errs.iter().any(|e| e == "dangling_submenu:ghost"), "{errs:?}");
    }

    #[test]
    fn validation_rejects_unreachable_menu() {
        let menus = vec![
            menu("root", vec![("1", Action::Disconnect)], Action::Disconnect),
            menu("orphan", vec![("1", Action::Disconnect)], Action::Disconnect),
        ];
        let att = attendant("root", Action::Disconnect);
        let errs = validate_graph(&att, &menus, &[], &[], &[]).unwrap_err();
        assert!(errs.iter().any(|e| e == "unreachable_menu:orphan"), "{errs:?}");
    }

    #[test]
    fn validation_rejects_non_terminating_cycle() {
        // root -> a -> root ... with every action a submenu hop and the
        // timeout also a hop: no terminal action exists anywhere.
        let menus = vec![
            menu(
                "root",
                vec![("1", Action::SubMenu { menu_id: "a".to_string() })],
                Action::SubMenu { menu_id: "a".to_string() },
            ),
            menu(
                "a",
                vec![("1", Action::SubMenu { menu_id: "root".to_string() })],
                Action::SubMenu { menu_id: "root".to_string() },
            ),
        ];
        let att = attendant("root", Action::Disconnect);
        let errs = validate_graph(&att, &menus, &[], &[], &[]).unwrap_err();
        assert!(errs.iter().any(|e| e.starts_with("non_terminating_menu:")), "{errs:?}");
    }

    #[test]
    fn validation_accepts_a_terminating_tree() {
        let menus = vec![
            menu(
                "root",
                vec![
                    ("1", Action::SubMenu { menu_id: "sub".to_string() }),
                    ("2", Action::RouteToVoicemail { box_id: "box-1".to_string() }),
                ],
                Action::Disconnect,
            ),
            menu(
                "sub",
                vec![("1", Action::RouteToNumber { did: "+16175550199".to_string() })],
                Action::Disconnect,
            ),
        ];
        let boxes = vec![VmBoxRecord {
            id: "box-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            owner_did: "+14075550100".to_string(),
            created_at: 0,
        }];
        let att = attendant("root", Action::RouteToVoicemail { box_id: "box-1".to_string() });
        assert!(validate_graph(&att, &menus, &[], &boxes, &[]).is_ok());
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
