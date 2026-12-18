//! `il-account-protection` — Interstitium Account Protection (spec §2.0
//! G-S1 shared infra / §2.5 P-16, the Proton Sentinel analogue for the
//! Pass account).
//!
//! A deterministic, explainable risk-rules core plus a minimal API.
//! There is **no opaque score**: every decision is the composition of
//! named rule hits, each hit carries its severity and the evidence that
//! produced it, and the decision is a pure function of the hits —
//! any hard hit → [`Decision::Lock`]; otherwise any soft hit →
//! [`Decision::StepUp`]; otherwise [`Decision::Allow`].
//!
//! Mapping to the wider program (stated, not implied):
//! - **G-S1 shared**: this service is the shared account-protection
//!   plane; other services ingest the same event kinds and read the
//!   same decision shape. In this slice the store is in-memory and
//!   account tokens are issued by a bootstrap register endpoint — in
//!   production, tokens are issued by `il-auth-service` and the store
//!   is shared/persistent (see the crate README-level notes in
//!   `main.rs`). Neither changes the rules core or the API contract.
//! - **2FA**: [`Decision::StepUp`] is the 2FA hook — the calling
//!   surface requires a second factor before proceeding; it is a
//!   signal, not an implementation of 2FA itself.
//! - **Exposure**: the binary binds a loopback address by default and
//!   is intended to be reached tailnet-only (Tailscale), never on a
//!   public interface; that deployment property lives in `main.rs`'s
//!   default + docs, not in the rules.
//!
//! API (v1, JSON):
//! - `GET  /health`
//! - `POST /api/v1/accounts/register` — `{ account_id }` → bootstrap
//!   Bearer token (test/dev enrolment; production issuance is G-S1's).
//! - `POST /api/v1/events` — Bearer, account-scoped: one event
//!   `{ kind, at, ip_geo?, device_id? }`. A body naming a different
//!   `account_id` than the token's is refused (403).
//! - `GET  /api/v1/events` — Bearer: the account's ingested events.
//! - `GET  /api/v1/decision` — Bearer: `{ account_id, decision, hits }`
//!   evaluated at the server's current time.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    LoginSuccess,
    LoginFailure,
    NewDevice,
    PasswordChange,
    ExportPerformed,
}

/// One ingested account event. `at` is unix seconds; `ip_geo` is the
/// `(lat, lon)` of the source IP when known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub kind: EventKind,
    pub at: i64,
    #[serde(default)]
    pub ip_geo: Option<(f64, f64)>,
    #[serde(default)]
    pub device_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Rules core (deterministic, explainable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Soft,
    Hard,
}

/// One named rule that fired, with the evidence for the firing. Every
/// point of influence on the decision is attributable to one of these —
/// there is no other input to the decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleHit {
    /// Stable rule name: `impossible_travel`, `failure_burst`,
    /// `new_device_plus_new_geo`, or `export_after_dormancy`.
    pub rule: String,
    pub severity: Severity,
    /// Human-readable evidence (distances, speeds, counts, windows).
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    /// Caller must require a second factor (2FA step-up) before proceeding.
    StepUp,
    /// Caller must block / lock the account pending owner action.
    Lock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evaluation {
    pub decision: Decision,
    pub hits: Vec<RuleHit>,
}

/// Great-circle distance in kilometres (haversine, R = 6371 km).
pub fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lon1) = (a.0.to_radians(), a.1.to_radians());
    let (lat2, lon2) = (b.0.to_radians(), b.1.to_radians());
    let dlat = lat2 - lat1;
    let dlon = lon2 - lon1;
    let h = (dlat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

pub const IMPOSSIBLE_TRAVEL_KMH: f64 = 900.0;
pub const FAILURE_BURST_COUNT: usize = 5;
pub const FAILURE_BURST_WINDOW_SECS: i64 = 10 * 60;
pub const NEW_GEO_DISTANCE_KM: f64 = 500.0;
pub const DORMANCY_SECS: i64 = 30 * 24 * 60 * 60;

fn centroid(points: &[(f64, f64)]) -> (f64, f64) {
    let n = points.len() as f64;
    (
        points.iter().map(|p| p.0).sum::<f64>() / n,
        points.iter().map(|p| p.1).sum::<f64>() / n,
    )
}

/// Evaluate the rules over one account's events as of `now` (unix
/// seconds). Events after `now` are ignored. Pure and deterministic:
/// the same events + `now` always yield the same evaluation.
pub fn evaluate_events(events: &[Event], now: i64) -> Evaluation {
    let mut sorted: Vec<&Event> = events.iter().filter(|e| e.at <= now).collect();
    sorted.sort_by_key(|e| e.at);
    let mut hits: Vec<RuleHit> = Vec::new();

    // -- impossible_travel (hard) -------------------------------------
    // Consecutive geo-located successful logins whose implied speed
    // exceeds 900 km/h.
    let geo_logins: Vec<&Event> = sorted
        .iter()
        .copied()
        .filter(|e| e.kind == EventKind::LoginSuccess && e.ip_geo.is_some())
        .collect();
    for pair in geo_logins.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let (ga, gb) = (a.ip_geo.unwrap(), b.ip_geo.unwrap());
        let dist = haversine_km(ga, gb);
        let dt = b.at - a.at;
        let fires = if dt <= 0 {
            dist > 1.0
        } else {
            dist / (dt as f64 / 3600.0) > IMPOSSIBLE_TRAVEL_KMH
        };
        if fires {
            let speed = if dt > 0 {
                format!("{:.0} km/h", dist / (dt as f64 / 3600.0))
            } else {
                "infinite speed (same instant)".to_string()
            };
            hits.push(RuleHit {
                rule: "impossible_travel".to_string(),
                severity: Severity::Hard,
                detail: format!(
                    "successful logins {dist:.0} km apart with Δt={dt}s imply {speed} (> 900 km/h)"
                ),
            });
        }
    }

    // -- failure_burst (soft) -----------------------------------------
    // ≥5 login failures in any 10-minute window.
    let failures: Vec<i64> = sorted
        .iter()
        .filter(|e| e.kind == EventKind::LoginFailure)
        .map(|e| e.at)
        .collect();
    for (i, at) in failures.iter().enumerate() {
        let count = failures
            .iter()
            .filter(|t| **t >= at - FAILURE_BURST_WINDOW_SECS && **t <= *at)
            .count();
        let _ = i;
        if count >= FAILURE_BURST_COUNT {
            hits.push(RuleHit {
                rule: "failure_burst".to_string(),
                severity: Severity::Soft,
                detail: format!(
                    "{count} login failures within {FAILURE_BURST_WINDOW_SECS}s ending at {at}"
                ),
            });
            break; // one hit per rule is enough; evidence names the window
        }
    }

    // -- new_device_plus_new_geo (soft) -------------------------------
    // A first-seen device whose geo is >500 km from the home centroid
    // (the centroid of the account's earlier successful-login geos).
    {
        let mut seen_devices: HashSet<&str> = HashSet::new();
        let mut home_geos: Vec<(f64, f64)> = Vec::new();
        for event in &sorted {
            if let (Some(device), Some(geo)) = (&event.device_id, event.ip_geo) {
                if !seen_devices.contains(device.as_str()) && !home_geos.is_empty() {
                    let home = centroid(&home_geos);
                    let dist = haversine_km(home, geo);
                    if dist > NEW_GEO_DISTANCE_KM {
                        hits.push(RuleHit {
                            rule: "new_device_plus_new_geo".to_string(),
                            severity: Severity::Soft,
                            detail: format!(
                                "first-seen device '{device}' at {dist:.0} km from home centroid (> 500 km)"
                            ),
                        });
                    }
                }
            }
            if let Some(device) = &event.device_id {
                seen_devices.insert(device.as_str());
            }
            if event.kind == EventKind::LoginSuccess {
                if let Some(geo) = event.ip_geo {
                    home_geos.push(geo);
                }
            }
        }
    }

    // -- export_after_dormancy (hard) ---------------------------------
    // An export with no successful login in the prior 30 days (including
    // the case of no successful login ever before the export).
    for event in &sorted {
        if event.kind != EventKind::ExportPerformed {
            continue;
        }
        let window_start = event.at - DORMANCY_SECS;
        let recent_login = sorted
            .iter()
            .any(|e| e.kind == EventKind::LoginSuccess && e.at >= window_start && e.at < event.at);
        if !recent_login {
            hits.push(RuleHit {
                rule: "export_after_dormancy".to_string(),
                severity: Severity::Hard,
                detail: format!(
                    "export at {} with no successful login in the prior 30 days",
                    event.at
                ),
            });
        }
    }

    let decision = if hits.iter().any(|h| h.severity == Severity::Hard) {
        Decision::Lock
    } else if !hits.is_empty() {
        Decision::StepUp
    } else {
        Decision::Allow
    };
    Evaluation { decision, hits }
}

// ---------------------------------------------------------------------------
// Sentinel sign-in gate (spec §2.0 row 6 / G-S1 / quirk Q-28)
// ---------------------------------------------------------------------------
//
// Q-28 states the reference behaviour this slice implements: Sentinel
// can block a sign-in EVEN WHEN THE PASSWORD IS CORRECT, suspicious
// attempts draw stricter challenges, and the challenge rate rises for
// accounts without a second factor. The gate is a pure function of
// the explainable [`Evaluation`] plus three caller-supplied facts —
// there is no ML model and no opaque score here: G-S1 is partial
// parity by design, and the 24/7 human-analyst half of the reference
// product is not software and is never claimed.

/// The challenge a [`SignInOutcome::RequireStepUp`] decision demands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    /// The account's enrolled second factor (the normal step-up).
    SecondFactor,
    /// No second factor is enrolled, so the attempt must clear an
    /// enhanced verification instead — the stricter challenge Q-28
    /// describes for accounts without 2FA.
    EnhancedVerification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInOutcome {
    Allow,
    /// The password itself was wrong; risk state is irrelevant.
    DenyWrongPassword,
    RequireStepUp,
    /// Blocked on a hard rule hit despite a correct password (Q-28).
    BlockRisk,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignInDecision {
    pub outcome: SignInOutcome,
    /// Set exactly when `outcome` is `RequireStepUp`.
    pub challenge: Option<ChallengeKind>,
    /// The rule hits behind the decision (empty on a clean allow).
    pub hits: Vec<RuleHit>,
    /// Human-readable reason naming the deciding rule(s).
    pub reason: String,
}

impl SignInDecision {
    pub fn is_allowed(&self) -> bool {
        self.outcome == SignInOutcome::Allow
    }
}

/// Decide one sign-in attempt. Precedence is fixed and stated:
/// a wrong password is denied first (risk never rescues or worsens a
/// credential failure); a hard evaluation then blocks even a correct
/// password; a soft evaluation requires a step-up — the enrolled
/// second factor when the account has one, an enhanced verification
/// when it does not — unless that step-up already completed; a clean
/// evaluation allows.
pub fn decide_signin(
    evaluation: &Evaluation,
    password_correct: bool,
    has_second_factor: bool,
    step_up_completed: bool,
) -> SignInDecision {
    let hits = evaluation.hits.clone();
    if !password_correct {
        return SignInDecision {
            outcome: SignInOutcome::DenyWrongPassword,
            challenge: None,
            hits,
            reason: "password incorrect".to_string(),
        };
    }
    match evaluation.decision {
        Decision::Lock => {
            let names = hits
                .iter()
                .filter(|h| h.severity == Severity::Hard)
                .map(|h| h.rule.as_str())
                .collect::<Vec<&str>>()
                .join(", ");
            SignInDecision {
                outcome: SignInOutcome::BlockRisk,
                challenge: None,
                hits,
                reason: format!(
                    "sign-in blocked despite a correct password: hard rule hit(s) {names}"
                ),
            }
        }
        Decision::StepUp => {
            if step_up_completed {
                SignInDecision {
                    outcome: SignInOutcome::Allow,
                    challenge: None,
                    hits,
                    reason: "step-up challenge completed for a soft rule hit".to_string(),
                }
            } else if has_second_factor {
                SignInDecision {
                    outcome: SignInOutcome::RequireStepUp,
                    challenge: Some(ChallengeKind::SecondFactor),
                    hits,
                    reason: "soft rule hit: second-factor step-up required".to_string(),
                }
            } else {
                SignInDecision {
                    outcome: SignInOutcome::RequireStepUp,
                    challenge: Some(ChallengeKind::EnhancedVerification),
                    hits,
                    reason: "soft rule hit and no second factor enrolled: enhanced verification required".to_string(),
                }
            }
        }
        Decision::Allow => SignInDecision {
            outcome: SignInOutcome::Allow,
            challenge: None,
            hits,
            reason: "no rule hits".to_string(),
        },
    }
}

/// One row of the security-events dashboard view (Q-28: the reference
/// exposes a security-events dashboard with device detail). Newest
/// first, events after `now` excluded. Raw coordinates are NEVER
/// carried — the view records only that a location was observed; the
/// event model carries no OS field, so none is presented.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEventView {
    pub at: i64,
    pub kind: EventKind,
    pub device_id: Option<String>,
    pub has_geo: bool,
}

pub fn security_events_view(events: &[Event], now: i64) -> Vec<SecurityEventView> {
    let mut view: Vec<SecurityEventView> = events
        .iter()
        .filter(|e| e.at <= now)
        .map(|e| SecurityEventView {
            at: e.at,
            kind: e.kind,
            device_id: e.device_id.clone(),
            has_geo: e.ip_geo.is_some(),
        })
        .collect();
    view.sort_by_key(|v| std::cmp::Reverse(v.at));
    view
}

// ---------------------------------------------------------------------------
// Login alerts (spec §2.0 row 5 login alerts / row 6 alert slice)
// ---------------------------------------------------------------------------
//
// The alert PLAN for one account: which security events and rule hits
// the owner must be told about, derived purely from the ingested
// events and the explainable [`Evaluation`]. Three event kinds always
// alert — a first-seen device, a password change, and a data export —
// and every rule hit in the current evaluation alerts once, carrying
// its rule name and severity so the owner sees the same evidence the
// decision used. Repeated alerts of the same kind for the same device
// inside the suppression window collapse to the first one, so a burst
// of duplicate events cannot flood the owner; an alert exactly at the
// window boundary is a new alert. Raw coordinates are NEVER carried —
// only the `has_geo` flag, as in [`security_events_view`].
//
// This is the plan only: delivery (the reference product mails the
// account's own addresses) is a seam — no alert is sent, delivered,
// or claimed delivered by this code, exactly as il-breach-watch's
// alert-via-own-mail remains a named remainder there.

/// Same kind + same device alerts closer together than this collapse.
pub const ALERT_SUPPRESSION_WINDOW_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    NewDevice,
    PasswordChanged,
    DataExport,
    /// One alert per rule hit in the current evaluation.
    RuleHit,
}

/// One planned owner alert. `rule`/`severity` are set exactly for
/// [`AlertKind::RuleHit`] alerts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginAlert {
    pub kind: AlertKind,
    pub at: i64,
    pub device_id: Option<String>,
    pub has_geo: bool,
    pub rule: Option<String>,
    pub severity: Option<Severity>,
    pub detail: String,
}

/// Plan the owner alerts for one account's events as of `now` (unix
/// seconds). Events after `now` are excluded. Newest first. Pure and
/// deterministic.
pub fn plan_login_alerts(events: &[Event], now: i64) -> Vec<LoginAlert> {
    let mut sorted: Vec<&Event> = events.iter().filter(|e| e.at <= now).collect();
    sorted.sort_by_key(|e| e.at);
    let mut alerts: Vec<LoginAlert> = Vec::new();
    let mut last_alert_at: HashMap<(AlertKind, Option<String>), i64> = HashMap::new();
    for event in &sorted {
        let kind = match event.kind {
            EventKind::NewDevice => AlertKind::NewDevice,
            EventKind::PasswordChange => AlertKind::PasswordChanged,
            EventKind::ExportPerformed => AlertKind::DataExport,
            EventKind::LoginSuccess | EventKind::LoginFailure => continue,
        };
        let key = (kind, event.device_id.clone());
        if let Some(last) = last_alert_at.get(&key) {
            if event.at - last < ALERT_SUPPRESSION_WINDOW_SECS {
                continue; // duplicate inside the window: first one stands
            }
        }
        last_alert_at.insert(key, event.at);
        let detail = match kind {
            AlertKind::NewDevice => format!(
                "new device signed in: {}",
                event.device_id.as_deref().unwrap_or("unknown device")
            ),
            AlertKind::PasswordChanged => "account password was changed".to_string(),
            AlertKind::DataExport => "account data export was performed".to_string(),
            AlertKind::RuleHit => unreachable!("rule alerts are planned below"),
        };
        alerts.push(LoginAlert {
            kind,
            at: event.at,
            device_id: event.device_id.clone(),
            has_geo: event.ip_geo.is_some(),
            rule: None,
            severity: None,
            detail,
        });
    }
    // One alert per rule hit in the current evaluation, stamped at the
    // newest event the evaluation could see.
    if let Some(latest) = sorted.last() {
        let evaluation = evaluate_events(events, now);
        for hit in &evaluation.hits {
            alerts.push(LoginAlert {
                kind: AlertKind::RuleHit,
                at: latest.at,
                device_id: None,
                has_geo: false,
                rule: Some(hit.rule.clone()),
                severity: Some(hit.severity),
                detail: hit.detail.clone(),
            });
        }
    }
    alerts.sort_by_key(|a| std::cmp::Reverse(a.at));
    alerts
}

/// Stateful wrapper: events per account, evaluated on demand.
#[derive(Default)]
pub struct RiskEngine {
    events: HashMap<String, Vec<Event>>,
}

impl RiskEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ingest(&mut self, account_id: &str, event: Event) {
        self.events
            .entry(account_id.to_string())
            .or_default()
            .push(event);
    }

    pub fn events(&self, account_id: &str) -> &[Event] {
        self.events
            .get(account_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn evaluate(&self, account_id: &str, now: i64) -> Evaluation {
        evaluate_events(self.events(account_id), now)
    }
}

// ---------------------------------------------------------------------------
// HTTP service (std::net, Wave-1 pattern shared with il-pass-service)
// ---------------------------------------------------------------------------

const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct Store {
    /// account_id → SHA-256 hash of its Bearer token (raw token never stored).
    token_hashes: HashMap<String, String>,
    engine: RiskEngine,
}

struct Server {
    store: Mutex<Store>,
}

fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    B64.encode(hasher.finalize())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct Response {
    status: u16,
    body: String,
}

impl Response {
    fn json(status: u16, value: Value) -> Response {
        Response {
            status,
            body: value.to_string(),
        }
    }
    fn error(status: u16, message: &str) -> Response {
        Response::json(status, json!({ "error": message }))
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_BODY_BYTES + 65536 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let path = target.split('?').next().unwrap_or("").to_string();
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

fn write_response(stream: &mut TcpStream, response: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

/// Serve forever on `listener` (in-memory store; see module docs).
pub fn serve(listener: TcpListener) {
    let server = Arc::new(Server {
        store: Mutex::new(Store::default()),
    });
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let server = Arc::clone(&server);
                std::thread::spawn(move || {
                    if let Some(request) = read_request(&mut stream) {
                        let response = route(&server, &request);
                        write_response(&mut stream, &response);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    format!(
        "Interstitium Account Protection — il-account-protection (Interstitium Labs)\n\
         Sentinel-style risk rules listening on {addr} (bind loopback / tailnet only)"
    )
}

fn authenticate(server: &Server, request: &Request) -> Result<String, Response> {
    let header = request
        .header("authorization")
        .ok_or_else(|| Response::error(401, "missing account token"))?;
    let token = header
        .strip_prefix("Bearer ")
        .ok_or_else(|| Response::error(401, "malformed account token"))?;
    let store = server.store.lock().unwrap();
    let hash = token_hash(token);
    store
        .token_hashes
        .iter()
        .find(|(_, h)| **h == hash)
        .map(|(account_id, _)| account_id.clone())
        .ok_or_else(|| Response::error(401, "invalid account token"))
}

fn route(server: &Server, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", ["health"]) => Response::json(
            200,
            json!({
                "service": "il-account-protection",
                "product": "Interstitium Account Protection",
                "brand": "Interstitium Labs",
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        ("POST", ["api", "v1", "accounts", "register"]) => register(server, request),
        ("POST", ["api", "v1", "events"]) => ingest_event(server, request),
        ("GET", ["api", "v1", "events"]) => list_events(server, request),
        ("GET", ["api", "v1", "decision"]) => decision(server, request),
        _ => Response::error(404, "not found"),
    }
}

#[derive(Deserialize)]
struct RegisterRequest {
    account_id: String,
}

fn register(server: &Server, request: &Request) -> Response {
    let req: RegisterRequest = match serde_json::from_slice(&request.body) {
        Ok(r) => r,
        Err(_) => return Response::error(400, "request body is not valid JSON for this endpoint"),
    };
    if req.account_id.trim().is_empty() {
        return Response::error(400, "account_id is required");
    }
    let mut store = server.store.lock().unwrap();
    if store.token_hashes.contains_key(&req.account_id) {
        return Response::error(409, "an account with this id already exists");
    }
    let token = B64.encode(il_crypto::random_bytes::<32>());
    store
        .token_hashes
        .insert(req.account_id.clone(), token_hash(&token));
    Response::json(201, json!({ "account_id": req.account_id, "token": token }))
}

#[derive(Deserialize)]
struct IngestRequest {
    /// Optional and checked: if present it must name the token's account.
    #[serde(default)]
    account_id: Option<String>,
    #[serde(flatten)]
    event: Event,
}

fn ingest_event(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: IngestRequest = match serde_json::from_slice(&request.body) {
        Ok(r) => r,
        Err(_) => return Response::error(400, "request body is not valid JSON for this endpoint"),
    };
    if let Some(claimed) = &req.account_id {
        if claimed != &account_id {
            return Response::error(403, "event account does not match the token's account");
        }
    }
    let mut store = server.store.lock().unwrap();
    store.engine.ingest(&account_id, req.event);
    Response::json(201, json!({ "accepted": true, "account_id": account_id }))
}

fn list_events(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    Response::json(
        200,
        serde_json::to_value(store.engine.events(&account_id)).unwrap(),
    )
}

fn decision(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    let evaluation = store.engine.evaluate(&account_id, now_unix());
    Response::json(
        200,
        json!({
            "account_id": account_id,
            "decision": evaluation.decision,
            "hits": evaluation.hits,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NYC: (f64, f64) = (40.7128, -74.0060);
    const NEAR_NYC: (f64, f64) = (40.7300, -73.9950);
    const LA: (f64, f64) = (34.0522, -118.2437);
    const T0: i64 = 1_700_000_000;

    fn ev(kind: EventKind, at: i64, geo: Option<(f64, f64)>, device: Option<&str>) -> Event {
        Event {
            kind,
            at,
            ip_geo: geo,
            device_id: device.map(|s| s.to_string()),
        }
    }

    fn success(at: i64, geo: Option<(f64, f64)>, device: Option<&str>) -> Event {
        ev(EventKind::LoginSuccess, at, geo, device)
    }

    fn rules(evaluation: &Evaluation) -> Vec<&str> {
        evaluation.hits.iter().map(|h| h.rule.as_str()).collect()
    }

    #[test]
    fn haversine_known_distance() {
        // NYC ↔ LA is ~3,970 km great-circle.
        let d = haversine_km(NYC, LA);
        assert!((3900.0..4050.0).contains(&d), "NYC-LA distance {d}");
        assert!(haversine_km(NYC, NEAR_NYC) < 5.0);
    }

    #[test]
    fn impossible_travel_fires_and_benign_twin_does_not() {
        // NYC → LA in 1 hour: ~3,970 km/h.
        let events = vec![
            success(T0, Some(NYC), None),
            success(T0 + 3600, Some(LA), None),
        ];
        let evaluation = evaluate_events(&events, T0 + 3600);
        assert_eq!(rules(&evaluation), vec!["impossible_travel"]);
        assert_eq!(evaluation.hits[0].severity, Severity::Hard);
        assert_eq!(evaluation.decision, Decision::Lock);

        // Benign twin: the same trip over 5 hours (~795 km/h) is a fast
        // flight, not impossible travel — no hits at all.
        let benign = vec![
            success(T0, Some(NYC), None),
            success(T0 + 5 * 3600, Some(LA), None),
        ];
        let evaluation = evaluate_events(&benign, T0 + 5 * 3600);
        assert!(
            evaluation.hits.is_empty(),
            "benign twin fired: {:?}",
            evaluation.hits
        );
        assert_eq!(evaluation.decision, Decision::Allow);
    }

    #[test]
    fn failure_burst_fires_and_benign_twins_do_not() {
        let mut events: Vec<Event> = (0..5)
            .map(|i| ev(EventKind::LoginFailure, T0 + i * 100, None, None))
            .collect();
        let evaluation = evaluate_events(&events, T0 + 1000);
        assert_eq!(rules(&evaluation), vec!["failure_burst"]);
        assert_eq!(evaluation.decision, Decision::StepUp);

        // Benign twin 1: only 4 failures.
        events.truncate(4);
        assert!(evaluate_events(&events, T0 + 1000).hits.is_empty());
        // Benign twin 2: 5 failures spread over an hour — no 10-min burst.
        let spread: Vec<Event> = (0..5)
            .map(|i| ev(EventKind::LoginFailure, T0 + i * 1800, None, None))
            .collect();
        assert!(evaluate_events(&spread, T0 + 7200).hits.is_empty());
    }

    #[test]
    fn new_device_plus_new_geo_fires_and_benign_twins_do_not() {
        let base = vec![
            success(T0, Some(NYC), Some("laptop")),
            success(T0 + 3600, Some(NYC), Some("laptop")),
        ];
        // First-seen device far from home.
        let mut events = base.clone();
        events.push(ev(
            EventKind::NewDevice,
            T0 + 7200,
            Some(LA),
            Some("new-phone"),
        ));
        let evaluation = evaluate_events(&events, T0 + 7200);
        assert_eq!(rules(&evaluation), vec!["new_device_plus_new_geo"]);
        assert_eq!(evaluation.decision, Decision::StepUp);

        // Benign twin 1: a first-seen device near home.
        let mut benign = base.clone();
        benign.push(ev(
            EventKind::NewDevice,
            T0 + 7200,
            Some(NEAR_NYC),
            Some("new-phone"),
        ));
        assert!(evaluate_events(&benign, T0 + 7200).hits.is_empty());
        // Benign twin 2: the KNOWN device far away, days later (no
        // impossible speed, and the device is not first-seen).
        let mut benign2 = base.clone();
        benign2.push(success(T0 + 10 * 24 * 3600, Some(LA), Some("laptop")));
        assert!(evaluate_events(&benign2, T0 + 10 * 24 * 3600)
            .hits
            .is_empty());
    }

    #[test]
    fn export_after_dormancy_fires_and_benign_twin_does_not() {
        // Last login 31 days before the export.
        let events = vec![
            success(T0, Some(NYC), Some("laptop")),
            ev(
                EventKind::ExportPerformed,
                T0 + 31 * 24 * 3600,
                None,
                Some("laptop"),
            ),
        ];
        let evaluation = evaluate_events(&events, T0 + 31 * 24 * 3600);
        assert_eq!(rules(&evaluation), vec!["export_after_dormancy"]);
        assert_eq!(evaluation.decision, Decision::Lock);

        // Benign twin: an export the day after a login.
        let benign = vec![
            success(T0, Some(NYC), Some("laptop")),
            ev(
                EventKind::ExportPerformed,
                T0 + 24 * 3600,
                None,
                Some("laptop"),
            ),
        ];
        assert!(evaluate_events(&benign, T0 + 24 * 3600).hits.is_empty());
    }

    #[test]
    fn decision_composition_soft_stepup_hard_lock() {
        // No events → Allow.
        assert_eq!(evaluate_events(&[], T0).decision, Decision::Allow);
        // A single soft hit → StepUp (failure burst fixture).
        let soft: Vec<Event> = (0..5)
            .map(|i| ev(EventKind::LoginFailure, T0 + i * 60, None, None))
            .collect();
        assert_eq!(evaluate_events(&soft, T0 + 600).decision, Decision::StepUp);
        // Soft + hard → Lock (burst, then a dormant export 40 days on).
        let mut mixed = soft.clone();
        mixed.push(ev(
            EventKind::ExportPerformed,
            T0 + 40 * 24 * 3600,
            None,
            None,
        ));
        let evaluation = evaluate_events(&mixed, T0 + 40 * 24 * 3600);
        assert_eq!(evaluation.decision, Decision::Lock);
        assert!(rules(&evaluation).contains(&"failure_burst"));
        assert!(rules(&evaluation).contains(&"export_after_dormancy"));
        // Every hit is named + severitied: the decision is explainable
        // end-to-end from the hits alone.
        for hit in &evaluation.hits {
            assert!(!hit.rule.is_empty() && !hit.detail.is_empty());
        }
    }

    fn soft_evaluation() -> Evaluation {
        let events: Vec<Event> = (0..5)
            .map(|i| ev(EventKind::LoginFailure, T0 + i * 60, None, None))
            .collect();
        evaluate_events(&events, T0 + 600)
    }

    fn hard_evaluation() -> Evaluation {
        let events = vec![
            success(T0, Some(NYC), None),
            success(T0 + 3600, Some(LA), None),
        ];
        evaluate_events(&events, T0 + 3600)
    }

    #[test]
    fn sentinel_wrong_password_denied_even_when_clean() {
        let clean = evaluate_events(&[], T0);
        let d = decide_signin(&clean, false, true, false);
        assert_eq!(d.outcome, SignInOutcome::DenyWrongPassword);
        assert!(!d.is_allowed());
        assert_eq!(d.challenge, None);
    }

    #[test]
    fn sentinel_correct_password_blocked_on_hard_hit() {
        // Q-28 headline: a correct password does not rescue a hard hit.
        let d = decide_signin(&hard_evaluation(), true, true, false);
        assert_eq!(d.outcome, SignInOutcome::BlockRisk);
        assert!(!d.is_allowed());
        assert!(d.reason.contains("impossible_travel"), "{}", d.reason);
        // A completed step-up does not lift a hard block either.
        let d2 = decide_signin(&hard_evaluation(), true, true, true);
        assert_eq!(d2.outcome, SignInOutcome::BlockRisk);
    }

    #[test]
    fn sentinel_soft_hit_requires_second_factor_step_up() {
        let d = decide_signin(&soft_evaluation(), true, true, false);
        assert_eq!(d.outcome, SignInOutcome::RequireStepUp);
        assert_eq!(d.challenge, Some(ChallengeKind::SecondFactor));
        assert!(!d.hits.is_empty());
    }

    #[test]
    fn sentinel_soft_hit_without_second_factor_gets_enhanced_challenge() {
        // Q-28: the challenge is stricter when no 2FA is enrolled.
        let d = decide_signin(&soft_evaluation(), true, false, false);
        assert_eq!(d.outcome, SignInOutcome::RequireStepUp);
        assert_eq!(d.challenge, Some(ChallengeKind::EnhancedVerification));
    }

    #[test]
    fn sentinel_completed_step_up_allows_soft_hit() {
        let d = decide_signin(&soft_evaluation(), true, true, true);
        assert_eq!(d.outcome, SignInOutcome::Allow);
        assert!(d.is_allowed());
        assert_eq!(d.challenge, None);
        // The hits stay attached: an allowed-after-step-up decision is
        // still explainable.
        assert!(!d.hits.is_empty());
    }

    #[test]
    fn sentinel_clean_signin_allows_with_or_without_second_factor() {
        let clean = evaluate_events(&[success(T0, Some(NYC), Some("laptop"))], T0);
        for has_2fa in [true, false] {
            let d = decide_signin(&clean, true, has_2fa, false);
            assert_eq!(d.outcome, SignInOutcome::Allow);
            assert!(d.hits.is_empty());
        }
    }

    #[test]
    fn security_events_view_newest_first_and_coordinate_free() {
        let events = vec![
            success(T0, Some(NYC), Some("laptop")),
            ev(EventKind::LoginFailure, T0 + 100, None, None),
            success(T0 + 200, Some(LA), Some("phone")),
            success(T0 + 999_999, Some(NYC), Some("future-device")),
        ];
        let view = security_events_view(&events, T0 + 200);
        assert_eq!(view.len(), 3, "future events are excluded");
        assert_eq!(view[0].at, T0 + 200);
        assert_eq!(view[0].device_id.as_deref(), Some("phone"));
        assert!(view[0].has_geo);
        assert_eq!(view[1].kind, EventKind::LoginFailure);
        assert!(!view[1].has_geo);
        assert_eq!(view[2].at, T0);
    }

    #[test]
    fn alerts_cover_new_device_password_change_and_export() {
        let events = vec![
            ev(EventKind::NewDevice, T0, Some(NYC), Some("new-phone")),
            // A login before the export keeps export_after_dormancy
            // from (correctly) adding a rule-hit alert to this fixture.
            success(T0 + 50, Some(NYC), Some("laptop")),
            ev(EventKind::PasswordChange, T0 + 100, None, Some("laptop")),
            ev(EventKind::ExportPerformed, T0 + 200, None, Some("laptop")),
        ];
        let alerts = plan_login_alerts(&events, T0 + 300);
        // The plain successful login alerts nothing; newest first.
        assert_eq!(alerts.len(), 3);
        assert_eq!(alerts[0].kind, AlertKind::DataExport);
        assert_eq!(alerts[0].at, T0 + 200);
        assert_eq!(alerts[1].kind, AlertKind::PasswordChanged);
        assert_eq!(alerts[2].kind, AlertKind::NewDevice);
        assert_eq!(alerts[2].device_id.as_deref(), Some("new-phone"));
        assert!(alerts[2].has_geo);
        assert!(alerts.iter().all(|a| a.rule.is_none() && a.severity.is_none()));
    }

    #[test]
    fn alerts_suppress_duplicates_within_the_window() {
        let events = vec![
            ev(EventKind::NewDevice, T0, None, Some("phone")),
            ev(EventKind::NewDevice, T0 + 3600, None, Some("phone")),
            ev(EventKind::NewDevice, T0 + 3700, None, Some("tablet")),
        ];
        let alerts = plan_login_alerts(&events, T0 + 3700);
        // The repeat for "phone" an hour later collapses; the different
        // device is its own alert.
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().any(|a| a.device_id.as_deref() == Some("phone")));
        assert!(alerts.iter().any(|a| a.device_id.as_deref() == Some("tablet")));
    }

    #[test]
    fn alerts_repeat_exactly_at_the_window_boundary() {
        let events = vec![
            ev(EventKind::PasswordChange, T0, None, Some("laptop")),
            ev(
                EventKind::PasswordChange,
                T0 + ALERT_SUPPRESSION_WINDOW_SECS,
                None,
                Some("laptop"),
            ),
        ];
        let alerts = plan_login_alerts(&events, T0 + ALERT_SUPPRESSION_WINDOW_SECS);
        assert_eq!(alerts.len(), 2, "the boundary is a new alert, not a duplicate");
    }

    #[test]
    fn alerts_carry_rule_hits_with_severity() {
        // Hard hit: impossible travel.
        let events = vec![
            success(T0, Some(NYC), None),
            success(T0 + 3600, Some(LA), None),
        ];
        let alerts = plan_login_alerts(&events, T0 + 3600);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::RuleHit);
        assert_eq!(alerts[0].rule.as_deref(), Some("impossible_travel"));
        assert_eq!(alerts[0].severity, Some(Severity::Hard));
        assert_eq!(alerts[0].at, T0 + 3600);
        // Soft hit: failure burst.
        let burst: Vec<Event> = (0..5)
            .map(|i| ev(EventKind::LoginFailure, T0 + i * 60, None, None))
            .collect();
        let alerts = plan_login_alerts(&burst, T0 + 600);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule.as_deref(), Some("failure_burst"));
        assert_eq!(alerts[0].severity, Some(Severity::Soft));
    }

    #[test]
    fn alerts_clean_history_and_future_events_yield_nothing() {
        let events = vec![
            success(T0, Some(NYC), Some("laptop")),
            success(T0 + 3600, Some(NEAR_NYC), Some("laptop")),
            ev(EventKind::NewDevice, T0 + 999_999, Some(LA), Some("future")),
        ];
        assert!(plan_login_alerts(&events, T0 + 3600).is_empty());
        assert!(plan_login_alerts(&[], T0).is_empty());
    }

    #[test]
    fn alerts_never_carry_coordinates() {
        let events = vec![ev(EventKind::NewDevice, T0, Some(NYC), Some("phone"))];
        let alerts = plan_login_alerts(&events, T0);
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].has_geo, "the flag is carried");
        let serialized = serde_json::to_string(&alerts).unwrap();
        assert!(
            !serialized.contains("40.7128") && !serialized.contains("-74.006"),
            "raw coordinates leaked into the alert plan: {serialized}"
        );
    }

    #[test]
    fn alerts_unknown_device_still_alerts_and_dedups() {
        let events = vec![
            ev(EventKind::NewDevice, T0, None, None),
            ev(EventKind::NewDevice, T0 + 60, None, None),
        ];
        let alerts = plan_login_alerts(&events, T0 + 60);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].device_id, None);
    }

    #[test]
    fn engine_isolates_accounts() {
        let mut engine = RiskEngine::new();
        for i in 0..5 {
            engine.ingest(
                "acct-a",
                ev(EventKind::LoginFailure, T0 + i * 60, None, None),
            );
        }
        engine.ingest("acct-b", success(T0, Some(NYC), Some("laptop")));
        assert_eq!(
            engine.evaluate("acct-a", T0 + 600).decision,
            Decision::StepUp
        );
        assert_eq!(
            engine.evaluate("acct-b", T0 + 600).decision,
            Decision::Allow
        );
        assert_eq!(
            engine.evaluate("acct-never-seen", T0).decision,
            Decision::Allow
        );
        assert_eq!(engine.events("acct-a").len(), 5);
        assert_eq!(engine.events("acct-b").len(), 1);
    }
}
