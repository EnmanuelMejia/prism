//! `il-mail-jobs` — Interstitium Mail jobs: the mail queue /
//! scheduling worker over `il-mail-core` (spec §2.1, G-M3 rows
//! M-13/M-14/M-15; see the per-row accounting in the lane report).
//!
//! Implemented in this slice (Prism acceleration lane L-22,
//! 2026-11-17):
//!
//! - **Scheduled send (M-13)** — a `ScheduledSend` job binds one
//!   Queued (Outbox) message to a `run_at` instant. The pure
//!   scheduler [`tick`] decides, deterministically, what is due;
//!   the service executes due jobs through the transport seam.
//! - **Undo send (M-14)** — the delayed-submission mechanism of
//!   M-13 IS the undo window: while `now < run_at` (and the job is
//!   undispatched), the owner can recall the message with
//!   `POST /api/v1/jobs/{id}/undo` — the job is Cancelled and the
//!   message returns to Drafts. At or after `run_at` the window is
//!   closed (409 `undo_window_closed`). `DELETE /api/v1/jobs/{id}`
//!   cancels a Pending/Ready job at any time before dispatch and
//!   likewise restores the pre-job state (a scheduled message is
//!   recalled to Drafts; a snoozed message returns to its folder).
//! - **Snooze (M-15)** — a `Snooze` job moves a stored (Regular)
//!   message into the account's Snoozed folder at creation and
//!   returns it to its original folder at `run_at`. The core has
//!   no Snoozed system folder, so the service creates (once) a
//!   per-account custom folder named `Snoozed` — documented core
//!   gap, worked around at the service level, never hidden.
//!
//! Transport seam + send honesty (the fax/messaging rule, applied
//! verbatim): submission stops at the [`Transport`] trait. The
//! production implementation, [`NotWiredTransport`], returns the
//! typed [`TransportError::NotWired`] — no SMTP exists in this
//! build. A job is `Dispatched` and its message marked Sent (via
//! the core machine's `mark_sent`) ONLY on a transport's real
//! `Ok(Receipt)` confirmation, which in this build can only come
//! from a test double. On `NotWired` the job stays `Ready` with
//! `last_error = "transport_not_wired"`, attempts are NOT
//! incremented, and the message stays Queued — never Sent.
//!
//! Failure handling: a transport's other errors increment
//! `attempts`, record `last_error`, and reschedule with backoff —
//! `backoff_secs(attempt) = min(60 * 2^(attempt-1), 900)` seconds
//! (60, 120, 240, 480, 900, …). At [`MAX_ATTEMPTS`] (4) the job is
//! `Failed` and the core machine marks the message Failed (it
//! stays in Outbox, retryable from the portal by re-queueing).
//!
//! Time model: every instant is a caller-supplied unix second.
//! `POST /api/v1/tick {now}` drives the scheduler once for the
//! caller's account — the testable seam for time. A production
//! timer loop calling tick on an interval is a named remainder;
//! nothing here pretends a background loop exists.
//!
//! Substrate seed seams: this service owns its own JsonStore
//! (mailboxes + jobs per account). `POST /api/v1/messages`,
//! `POST /api/v1/drafts`, `POST /api/v1/drafts/{id}/queue` and
//! `GET /api/v1/messages/{id}` mirror the il-mail-portal API so a
//! mailbox can be seeded and message state read back (in tests,
//! and by any future portal↔jobs shared-store integration — that
//! integration is a named remainder, not claimed here).
//!
//! Core gaps worked around in the service (documented, as in the
//! portal): il-mail-core has no Queued→Draft recall primitive
//! (the undo path edits the pub `messages` vec in place after
//! Queued-state checks, exactly the portal's draft-update
//! workaround) and no Snoozed system folder (see M-15 above).
//!
//! Auth: Bearer tokens, the suite pattern (as `il-mail-portal`) —
//! validated against the auth service's introspection endpoint
//! when `IL_AUTH_INTROSPECT_URL` is configured, and/or against
//! configured token→identity pairs (`IL_MAIL_JOBS_TOKENS`,
//! comma-separated `token=identity` entries; a bare token maps to
//! `service-token`). The Bearer identity IS the account: jobs and
//! messages of another account are indistinguishable from
//! nonexistent — 404, never 403. Missing/invalid token → 401.
//!
//! Errors: typed JSON `{error, code}` everywhere (auth included).
//! Core `MailError`s map as in the portal: not-found → 404,
//! invalid → 400, state conflicts → 409, send validation → 422.
//!
//! Persistence: `il-platform`'s JSON document store — one
//! snapshot of every account's mailbox + jobs, rewritten per
//! mutation, restored exactly on restart (stable ids throughout).

use il_mail_core::{
    Attachment, FolderId, MailError, Mailbox, Message, MessageFlags, MessageId, SendStatus,
    SystemFolder,
};
use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Transport seam
// ---------------------------------------------------------------------------

/// A transport's confirmation that it accepted a message for
/// delivery. `id` is the transport-side receipt identifier,
/// recorded on the job verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
}

/// Why a dispatch did not confirm delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No transport is configured in this build (no SMTP exists).
    /// Typed, never a stringly failure: the job stays Ready and the
    /// message stays Queued.
    NotWired,
    /// A configured transport tried and failed (retryable until
    /// the attempt cap). Only test doubles produce this here.
    Failed(String),
}

impl TransportError {
    /// The stable `last_error` / code string for this error.
    pub fn code(&self) -> String {
        match self {
            TransportError::NotWired => "transport_not_wired".to_string(),
            TransportError::Failed(msg) => msg.clone(),
        }
    }
}

/// The submission seam. Implementations must return `Ok` ONLY
/// when the message was really accepted for delivery.
pub trait Transport: Send + Sync {
    fn dispatch(&self, message: &Message) -> Result<Receipt, TransportError>;
}

/// The production transport for this build: nothing is wired, so
/// every dispatch is the typed `NotWired` error.
pub struct NotWiredTransport;

impl Transport for NotWiredTransport {
    fn dispatch(&self, _message: &Message) -> Result<Receipt, TransportError> {
        Err(TransportError::NotWired)
    }
}

// ---------------------------------------------------------------------------
// Job model
// ---------------------------------------------------------------------------

/// Attempt cap for failing transports: at this many failed
/// attempts a job is `Failed` and its message is marked Failed.
pub const MAX_ATTEMPTS: u32 = 4;

/// Backoff after `attempts` failed attempts (attempts >= 1):
/// 60s, 120s, 240s, 480s, then capped at 900s.
pub fn backoff_secs(attempts: u32) -> i64 {
    if attempts == 0 {
        return 60;
    }
    let shift = (attempts - 1).min(10);
    (60i64 << shift).min(900)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// M-13: dispatch a Queued message at `run_at`.
    ScheduledSend,
    /// M-15: return a snoozed message to its folder at `run_at`.
    Snooze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Created, not yet due.
    Pending,
    /// Due (or awaiting a retry), not yet confirmed dispatched.
    Ready,
    /// Transport confirmed (send) or the return was performed
    /// (snooze). Terminal.
    Dispatched,
    /// Attempt cap reached, or the job's premise broke (message
    /// no longer in the required state). Terminal.
    Failed,
    /// Cancelled by the owner (incl. undo-send recall). Terminal.
    Cancelled,
}

/// One scheduled job, owned by one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub account: String,
    /// Internal id of the core message this job acts on (the
    /// Outbox message for `ScheduledSend`; the snoozed message
    /// for `Snooze`).
    pub message_id: String,
    pub kind: JobKind,
    /// When the job fires, unix seconds (caller-supplied).
    pub run_at: i64,
    pub state: JobState,
    /// Failed transport attempts (NotWired does not count).
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The transport receipt id, once Dispatched (for snooze:
    /// `snooze_returned:<folder_id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    /// Snooze only: the folder to return the message to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_folder_id: Option<String>,
    /// Snooze only: the account's Snoozed folder id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed_folder_id: Option<String>,
    /// Ready jobs: earliest next dispatch attempt (backoff).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// Scheduler core (pure)
// ---------------------------------------------------------------------------

/// One decision of the pure scheduler. The service executes these
/// in order; the scheduler itself mutates nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobAction {
    /// A scheduled send is due and its message is still Queued:
    /// drive it through the transport seam.
    Dispatch { job_id: String, message_id: String },
    /// A snooze is due and its message is still in the Snoozed
    /// folder: move it back to `return_folder_id`.
    ReturnSnoozed {
        job_id: String,
        message_id: String,
        return_folder_id: String,
    },
    /// The job's premise broke (message gone or no longer in the
    /// required state): fail the job with `reason` as last_error.
    FailJob { job_id: String, reason: String },
}

/// The pure scheduler: given the account's jobs and its mailbox
/// (the outbox state), decide what fires at `now`.
///
/// Deterministic: jobs are considered in `(run_at, id)` order and
/// the returned actions follow that order. Rules:
///
/// - `ScheduledSend`, Pending, `run_at <= now`: Dispatch if the
///   message is still Queued, else FailJob.
/// - `ScheduledSend`, Ready: Dispatch once any backoff instant
///   (`next_attempt_at`) has been reached, under the same message
///   check. (A Ready job with no `next_attempt_at` — the NotWired
///   case — is retried on every tick.)
/// - `Snooze`, Pending, `run_at <= now`: ReturnSnoozed if the
///   message is still in the Snoozed folder, else FailJob.
/// - Every other job (not due, terminal) produces no action.
pub fn tick(jobs: &[Job], mailbox: &Mailbox, now: i64) -> Vec<JobAction> {
    let mut ordered: Vec<&Job> = jobs.iter().collect();
    ordered.sort_by(|a, b| a.run_at.cmp(&b.run_at).then_with(|| a.id.cmp(&b.id)));
    let mut actions = Vec::new();
    for job in ordered {
        match job.kind {
            JobKind::ScheduledSend => {
                let due = match job.state {
                    JobState::Pending => job.run_at <= now,
                    JobState::Ready => job.next_attempt_at.map_or(true, |t| t <= now),
                    _ => false,
                };
                if !due {
                    continue;
                }
                let mid = MessageId(job.message_id.clone());
                match mailbox.message(&mid) {
                    Some(m) if m.send_status == SendStatus::Queued => {
                        actions.push(JobAction::Dispatch {
                            job_id: job.id.clone(),
                            message_id: job.message_id.clone(),
                        });
                    }
                    Some(_) => actions.push(JobAction::FailJob {
                        job_id: job.id.clone(),
                        reason: "message_not_queued".to_string(),
                    }),
                    None => actions.push(JobAction::FailJob {
                        job_id: job.id.clone(),
                        reason: "message_not_found".to_string(),
                    }),
                }
            }
            JobKind::Snooze => {
                if job.state != JobState::Pending || job.run_at > now {
                    continue;
                }
                let mid = MessageId(job.message_id.clone());
                let snoozed = FolderId(job.snoozed_folder_id.clone().unwrap_or_default());
                match mailbox.message(&mid) {
                    Some(m) if m.folder_id == snoozed => {
                        actions.push(JobAction::ReturnSnoozed {
                            job_id: job.id.clone(),
                            message_id: job.message_id.clone(),
                            return_folder_id: job
                                .return_folder_id
                                .clone()
                                .unwrap_or_else(|| "inbox".to_string()),
                        });
                    }
                    Some(_) => actions.push(JobAction::FailJob {
                        job_id: job.id.clone(),
                        reason: "message_not_in_snoozed_folder".to_string(),
                    }),
                    None => actions.push(JobAction::FailJob {
                        job_id: job.id.clone(),
                        reason: "message_not_found".to_string(),
                    }),
                }
            }
        }
    }
    actions
}

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity) — as il-mail-portal
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the mail
/// account identity it acts as. Only SHA-256 hashes of tokens are held.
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
        for entry in std::env::var("IL_MAIL_JOBS_TOKENS")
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
/// (same mechanism as `il-pass-service` / `il-mail-portal`).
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

pub struct JobsConfig {
    pub auth: ServiceAuth,
}

impl JobsConfig {
    pub fn from_env() -> JobsConfig {
        JobsConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AccountState {
    mailbox: Mailbox,
    #[serde(default)]
    jobs: Vec<Job>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// account identity id -> that account's mailbox + jobs.
    accounts: BTreeMap<String, AccountState>,
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
    transport: Arc<dyn Transport>,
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

/// Get the caller's account state, creating its mailbox (with the
/// core's system folders) on first sight. Caller holds the lock.
fn account_for<'a>(data: &'a mut StoreData, account: &str) -> &'a mut AccountState {
    data.accounts.entry(account.to_string()).or_insert_with(|| AccountState {
        mailbox: Mailbox::new(account.to_string()),
        jobs: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn mail_error_response(err: &MailError) -> Response {
    let (status, code) = match err {
        MailError::FolderNotFound => (404, "folder_not_found"),
        MailError::LabelNotFound => (404, "label_not_found"),
        MailError::MessageNotFound => (404, "message_not_found"),
        MailError::InvalidName => (400, "invalid_name"),
        MailError::NameConflict => (409, "name_conflict"),
        MailError::SystemFolderImmutable => (409, "system_folder_immutable"),
        MailError::FolderNotEmpty => (409, "folder_not_empty"),
        MailError::FolderCycle => (409, "folder_cycle"),
        MailError::InvalidMessageId => (400, "invalid_message_id"),
        MailError::NoRecipient => (422, "no_recipient"),
        MailError::MissingFrom => (422, "missing_from"),
        MailError::TooManyRecipients => (422, "too_many_recipients"),
        MailError::InvalidSendTransition(_) => (409, "invalid_send_transition"),
        MailError::NotQueueable => (409, "not_queueable"),
        MailError::Mime(_) => (400, "mime_error"),
    };
    typed(status, code, err.to_string())
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn auth(config: &JobsConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

fn job_json(job: &Job) -> Value {
    serde_json::to_value(job).unwrap()
}

fn message_json(message: &Message) -> Value {
    let mut value = serde_json::to_value(message).unwrap();
    value["etag"] = json!(message.etag());
    value
}

// ---------------------------------------------------------------------------
// Core-gap workarounds (documented in the crate docs)
// ---------------------------------------------------------------------------

/// Queued → Draft recall (M-14). The core has no such transition —
/// `queue_send` runs Draft→Queued and `mark_sent`/`mark_failed`
/// leave Queued only forward — so, after checking the message is
/// Queued, the service edits the record in place (the portal's
/// draft-update workaround). Returns false if not Queued.
fn recall_to_drafts(mailbox: &mut Mailbox, id: &MessageId, now: i64) -> bool {
    let drafts = mailbox.system_folder(SystemFolder::Drafts);
    match mailbox.messages.iter_mut().find(|m| &m.id == id) {
        Some(m) if m.send_status == SendStatus::Queued => {
            m.folder_id = drafts;
            m.send_status = SendStatus::Draft;
            m.updated_at = now;
            true
        }
        _ => false,
    }
}

/// The account's Snoozed folder: the core's system set has none,
/// so a per-account custom folder named `Snoozed` is created once
/// and reused (found by name thereafter).
fn snoozed_folder(mailbox: &mut Mailbox) -> Result<FolderId, MailError> {
    if let Some(f) = mailbox
        .folders
        .iter()
        .find(|f| f.system.is_none() && f.name.eq_ignore_ascii_case("Snoozed"))
    {
        return Ok(f.id.clone());
    }
    mailbox.create_folder("Snoozed", None)
}

// ---------------------------------------------------------------------------
// Message input (substrate seed seams, mirroring il-mail-portal)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct MessageInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    label_ids: Vec<il_mail_core::LabelId>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    date: Option<i64>,
    #[serde(default)]
    message_id_header: Option<String>,
    #[serde(default)]
    in_reply_to: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    flags: Option<MessageFlags>,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    body_html: Option<String>,
    #[serde(default)]
    attachments: Vec<Attachment>,
}

impl MessageInput {
    fn into_message(self, default_folder: FolderId, now: i64) -> Message {
        let date = self.date.unwrap_or(now);
        let message_id_header = match self.message_id_header {
            Some(h) if !h.trim().is_empty() => h,
            _ => format!("<{}@il-mail-jobs>", uuid::Uuid::new_v4().simple()),
        };
        Message {
            id: MessageId(
                self.id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            ),
            folder_id: self
                .folder_id
                .filter(|s| !s.trim().is_empty())
                .map(FolderId)
                .unwrap_or(default_folder),
            label_ids: self.label_ids,
            from: self.from.unwrap_or_default(),
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            subject: self.subject.unwrap_or_default(),
            date,
            message_id_header,
            in_reply_to: self.in_reply_to,
            references: self.references,
            flags: self.flags.unwrap_or_default(),
            body_text: self.body_text.unwrap_or_default(),
            body_html: self.body_html,
            attachments: self.attachments,
            size_bytes: 0,
            send_status: SendStatus::Regular,
            created_at: now,
            updated_at: now,
        }
    }
}

fn create_message(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    // Store a message in the caller's mailbox (substrate seed seam,
    // mirroring the portal's ingest endpoint).
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let input: MessageInput = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let inbox = account.mailbox.system_folder(SystemFolder::Inbox);
    let message = input.into_message(inbox, now_unix());
    match account.mailbox.add_message(message) {
        Ok(id) => {
            let stored = account.mailbox.message(&id).unwrap().clone();
            shared.persist(&data);
            Response::json(201, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

fn get_message(shared: &Shared, config: &JobsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    match account.mailbox.message(&MessageId(id.to_string())) {
        Some(message) => Response::json(200, message_json(message)),
        None => not_found("message"),
    }
}

fn create_draft(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let input: MessageInput = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let drafts = account.mailbox.system_folder(SystemFolder::Drafts);
    let message = input.into_message(drafts, now_unix());
    match account.mailbox.create_draft(message) {
        Ok(id) => {
            let stored = account.mailbox.message(&id).unwrap().clone();
            shared.persist(&data);
            Response::json(201, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

fn queue_draft(shared: &Shared, config: &JobsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    if account.mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    match account.mailbox.queue_send(&mid, now_unix()) {
        Ok(()) => {
            let stored = account.mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: jobs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateJobRequest {
    kind: JobKind,
    message_id: String,
    run_at: i64,
}

fn create_job(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateJobRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = now_unix();
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let mid = MessageId(req.message_id.clone());
    let Some(message) = account.mailbox.message(&mid).cloned() else {
        return not_found("message");
    };
    // One active job of a kind per message.
    if account.jobs.iter().any(|j| {
        j.message_id == req.message_id
            && j.kind == req.kind
            && matches!(j.state, JobState::Pending | JobState::Ready)
    }) {
        return typed(409, "duplicate_job", "an active job of this kind already exists for the message");
    }
    let mut job = Job {
        id: uuid::Uuid::new_v4().to_string(),
        account: caller.clone(),
        message_id: req.message_id.clone(),
        kind: req.kind,
        run_at: req.run_at,
        state: JobState::Pending,
        attempts: 0,
        last_error: None,
        receipt: None,
        return_folder_id: None,
        snoozed_folder_id: None,
        next_attempt_at: None,
        created_at: now,
        updated_at: now,
        dispatched_at: None,
    };
    match req.kind {
        JobKind::ScheduledSend => {
            // M-13 premise: the message must already be Queued
            // (the portal/core queue step happened first).
            if message.send_status != SendStatus::Queued {
                return typed(
                    409,
                    "message_not_queued",
                    "a scheduled send requires a queued (Outbox) message",
                );
            }
        }
        JobKind::Snooze => {
            // M-15 premise: a stored message (not in the send
            // pipeline). Snoozing moves it to Snoozed NOW; the job
            // is the timed return.
            if message.send_status != SendStatus::Regular {
                return typed(
                    409,
                    "message_not_snoozable",
                    "only a stored message can be snoozed",
                );
            }
            let snoozed = match snoozed_folder(&mut account.mailbox) {
                Ok(id) => id,
                Err(e) => return mail_error_response(&e),
            };
            if message.folder_id == snoozed {
                return typed(409, "already_snoozed", "the message is already snoozed");
            }
            job.return_folder_id = Some(message.folder_id.as_str().to_string());
            job.snoozed_folder_id = Some(snoozed.as_str().to_string());
            if let Err(e) = account.mailbox.move_message(&mid, &snoozed) {
                return mail_error_response(&e);
            }
        }
    }
    account.jobs.push(job.clone());
    shared.persist(&data);
    Response::json(201, job_json(&job))
}

fn list_jobs(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let mut jobs = account.jobs.clone();
    jobs.sort_by(|a, b| a.run_at.cmp(&b.run_at).then_with(|| a.id.cmp(&b.id)));
    let items: Vec<Value> = jobs.iter().map(job_json).collect();
    Response::json(200, json!({ "jobs": items }))
}

fn get_job(shared: &Shared, config: &JobsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    match account.jobs.iter().find(|j| j.id == id) {
        Some(job) => Response::json(200, job_json(job)),
        None => not_found("job"),
    }
}

/// Restore a cancelled job's pre-job state: a scheduled message is
/// recalled to Drafts (M-14); a snoozed message returns to its
/// original folder immediately. Caller holds the lock.
fn restore_on_cancel(account: &mut AccountState, job: &Job, now: i64) {
    let mid = MessageId(job.message_id.clone());
    match job.kind {
        JobKind::ScheduledSend => {
            recall_to_drafts(&mut account.mailbox, &mid, now);
        }
        JobKind::Snooze => {
            if let (Some(snoozed), Some(return_to)) =
                (&job.snoozed_folder_id, &job.return_folder_id)
            {
                let in_snoozed = account
                    .mailbox
                    .message(&mid)
                    .map(|m| m.folder_id.as_str() == snoozed.as_str())
                    .unwrap_or(false);
                if in_snoozed {
                    let _ =
                        account.mailbox.move_message(&mid, &FolderId(return_to.clone()));
                }
            }
        }
    }
}

fn cancel_job(shared: &Shared, config: &JobsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let now = now_unix();
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let Some(job) = account.jobs.iter().find(|j| j.id == id).cloned() else {
        return not_found("job");
    };
    if !matches!(job.state, JobState::Pending | JobState::Ready) {
        return typed(
            409,
            "job_not_cancellable",
            "only a pending or ready job can be cancelled",
        );
    }
    restore_on_cancel(account, &job, now);
    let job = account.jobs.iter_mut().find(|j| j.id == id).unwrap();
    job.state = JobState::Cancelled;
    job.updated_at = now;
    let out = job.clone();
    shared.persist(&data);
    Response::json(200, job_json(&out))
}

#[derive(Deserialize, Default)]
struct UndoRequest {
    #[serde(default)]
    now: Option<i64>,
}

fn undo_job(shared: &Shared, config: &JobsConfig, request: &Request, id: &str) -> Response {
    // M-14 undo send: recall a scheduled message to Drafts while
    // its undo window (now < run_at, undispatched) is still open.
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let now = if request.body.is_empty() {
        now_unix()
    } else {
        match json_body::<UndoRequest>(request) {
            Ok(r) => r.now.unwrap_or_else(now_unix),
            Err(resp) => return resp,
        }
    };
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let Some(job) = account.jobs.iter().find(|j| j.id == id).cloned() else {
        return not_found("job");
    };
    if job.kind != JobKind::ScheduledSend {
        return typed(409, "not_a_scheduled_send", "undo send applies to scheduled sends only");
    }
    if !matches!(job.state, JobState::Pending | JobState::Ready) || now >= job.run_at {
        return typed(
            409,
            "undo_window_closed",
            "the undo-send window closed at the scheduled dispatch time",
        );
    }
    let mid = MessageId(job.message_id.clone());
    if !recall_to_drafts(&mut account.mailbox, &mid, now) {
        return typed(
            409,
            "message_not_queued",
            "the message is no longer queued, so it cannot be recalled",
        );
    }
    let job = account.jobs.iter_mut().find(|j| j.id == id).unwrap();
    job.state = JobState::Cancelled;
    job.updated_at = now;
    let mut out = job_json(job);
    out["undone"] = json!(true);
    shared.persist(&data);
    Response::json(200, out)
}

// ---------------------------------------------------------------------------
// Handler: tick (execute the pure scheduler once, caller's account)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TickRequest {
    now: i64,
}

fn run_tick(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: TickRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = req.now;
    let mut data = shared.data.lock().unwrap();
    let account = account_for(&mut data, &caller);
    let actions = tick(&account.jobs, &account.mailbox, now);
    let mut results: Vec<Value> = Vec::new();
    for action in &actions {
        match action {
            JobAction::Dispatch { job_id, message_id } => {
                let mid = MessageId(message_id.clone());
                // Pending -> Ready on first due tick.
                if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id) {
                    job.state = JobState::Ready;
                    job.updated_at = now;
                }
                let Some(message) = account.mailbox.message(&mid).cloned() else {
                    continue;
                };
                let outcome = match shared.transport.dispatch(&message) {
                    Ok(receipt) => {
                        // The ONLY path to Sent in this service:
                        // a transport confirmed, so the core
                        // machine's mark_sent is driven.
                        match account.mailbox.mark_sent(&mid, now) {
                            Ok(()) => {
                                if let Some(job) =
                                    account.jobs.iter_mut().find(|j| &j.id == job_id)
                                {
                                    job.state = JobState::Dispatched;
                                    job.receipt = Some(receipt.id.clone());
                                    job.dispatched_at = Some(now);
                                    job.last_error = None;
                                    job.next_attempt_at = None;
                                    job.updated_at = now;
                                }
                                "dispatched"
                            }
                            Err(e) => {
                                if let Some(job) =
                                    account.jobs.iter_mut().find(|j| &j.id == job_id)
                                {
                                    job.state = JobState::Failed;
                                    job.last_error = Some(e.to_string());
                                    job.updated_at = now;
                                }
                                "failed"
                            }
                        }
                    }
                    Err(TransportError::NotWired) => {
                        // Honesty rule: no transport, no dispatch.
                        // The job stays Ready, the message stays
                        // Queued, and attempts are NOT incremented
                        // (nothing was attempted against a carrier).
                        if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id)
                        {
                            job.state = JobState::Ready;
                            job.last_error = Some("transport_not_wired".to_string());
                            job.next_attempt_at = None;
                            job.updated_at = now;
                        }
                        "ready_not_wired"
                    }
                    Err(TransportError::Failed(msg)) => {
                        let mut failed_terminally = false;
                        if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id)
                        {
                            job.attempts += 1;
                            job.last_error = Some(msg.clone());
                            job.updated_at = now;
                            if job.attempts >= MAX_ATTEMPTS {
                                job.state = JobState::Failed;
                                job.next_attempt_at = None;
                                failed_terminally = true;
                            } else {
                                job.state = JobState::Ready;
                                job.next_attempt_at =
                                    Some(now + backoff_secs(job.attempts));
                            }
                        }
                        if failed_terminally {
                            // Core machine: Queued -> Failed (the
                            // message stays in Outbox, retryable).
                            let _ = account.mailbox.mark_failed(&mid, now);
                            "failed"
                        } else {
                            "retry_scheduled"
                        }
                    }
                };
                results.push(json!({
                    "job_id": job_id,
                    "action": "dispatch",
                    "outcome": outcome,
                }));
            }
            JobAction::ReturnSnoozed { job_id, message_id, return_folder_id } => {
                let mid = MessageId(message_id.clone());
                let outcome = match account
                    .mailbox
                    .move_message(&mid, &FolderId(return_folder_id.clone()))
                {
                    Ok(()) => {
                        if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id)
                        {
                            job.state = JobState::Dispatched;
                            job.receipt =
                                Some(format!("snooze_returned:{return_folder_id}"));
                            job.dispatched_at = Some(now);
                            job.last_error = None;
                            job.updated_at = now;
                        }
                        "returned"
                    }
                    Err(e) => {
                        if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id)
                        {
                            job.state = JobState::Failed;
                            job.last_error = Some(e.to_string());
                            job.updated_at = now;
                        }
                        "failed"
                    }
                };
                results.push(json!({
                    "job_id": job_id,
                    "action": "return_snoozed",
                    "outcome": outcome,
                }));
            }
            JobAction::FailJob { job_id, reason } => {
                if let Some(job) = account.jobs.iter_mut().find(|j| &j.id == job_id) {
                    job.state = JobState::Failed;
                    job.last_error = Some(reason.clone());
                    job.updated_at = now;
                }
                results.push(json!({
                    "job_id": job_id,
                    "action": "fail",
                    "outcome": "failed",
                    "reason": reason,
                }));
            }
        }
    }
    if !actions.is_empty() {
        shared.persist(&data);
    }
    Response::json(200, json!({ "now": now, "results": results }))
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Mail Jobs</title></head>
<body>
<h1>Interstitium Mail Jobs</h1>
<p>Scheduled send, undo-send and snooze jobs for Interstitium Mail.
An Interstitium Labs product.</p>
<p>This worker performs no SMTP delivery itself: dispatch stops at
the transport seam, and a message is marked sent only when a real
transport confirms it.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &JobsConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-mail-jobs",
                "Interstitium Mail Jobs",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("POST", ["api", "v1", "jobs"]) => create_job(shared, config, request),
        ("GET", ["api", "v1", "jobs"]) => list_jobs(shared, config, request),
        ("GET", ["api", "v1", "jobs", id]) => get_job(shared, config, request, id),
        ("DELETE", ["api", "v1", "jobs", id]) => cancel_job(shared, config, request, id),
        ("POST", ["api", "v1", "jobs", id, "undo"]) => undo_job(shared, config, request, id),
        ("POST", ["api", "v1", "tick"]) => run_tick(shared, config, request),
        // Substrate seed seams (mirror il-mail-portal; see crate docs).
        ("POST", ["api", "v1", "messages"]) => create_message(shared, config, request),
        ("GET", ["api", "v1", "messages", id]) => get_message(shared, config, request, id),
        ("POST", ["api", "v1", "drafts"]) => create_draft(shared, config, request),
        ("POST", ["api", "v1", "drafts", id, "queue"]) => {
            queue_draft(shared, config, request, id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener` with an explicit transport (tests
/// inject doubles through here; production uses [`serve`]).
pub fn serve_with_transport(
    listener: TcpListener,
    store_path: &Path,
    config: JobsConfig,
    transport: Arc<dyn Transport>,
) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared {
        data: Mutex::new(loaded),
        store,
        transport,
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// Serve forever on `listener`, storing state at `store_path`,
/// with the production transport: [`NotWiredTransport`] — no SMTP
/// exists in this build, so due jobs become Ready and stay Ready.
pub fn serve(listener: TcpListener, store_path: &Path, config: JobsConfig) {
    serve_with_transport(listener, store_path, config, Arc::new(NotWiredTransport))
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Mail Jobs", "il-mail-jobs", addr)
}

// ---------------------------------------------------------------------------
// Unit tests: the pure scheduler + backoff schedule
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn queued_mailbox() -> (Mailbox, MessageId) {
        let mut mb = Mailbox::new("owner-1".to_string());
        let drafts = mb.system_folder(SystemFolder::Drafts);
        let msg = Message {
            id: MessageId("m-1".to_string()),
            folder_id: drafts,
            label_ids: Vec::new(),
            from: "owner@example.com".to_string(),
            to: vec!["bob@example.com".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "hi".to_string(),
            date: 100,
            message_id_header: "<m1@x>".to_string(),
            in_reply_to: None,
            references: Vec::new(),
            flags: MessageFlags::default(),
            body_text: "body".to_string(),
            body_html: None,
            attachments: Vec::new(),
            size_bytes: 0,
            send_status: SendStatus::Regular,
            created_at: 100,
            updated_at: 100,
        };
        let id = mb.create_draft(msg).unwrap();
        mb.queue_send(&id, 100).unwrap();
        (mb, id)
    }

    fn send_job(run_at: i64, state: JobState) -> Job {
        Job {
            id: "j-1".to_string(),
            account: "owner-1".to_string(),
            message_id: "m-1".to_string(),
            kind: JobKind::ScheduledSend,
            run_at,
            state,
            attempts: 0,
            last_error: None,
            receipt: None,
            return_folder_id: None,
            snoozed_folder_id: None,
            next_attempt_at: None,
            created_at: 0,
            updated_at: 0,
            dispatched_at: None,
        }
    }

    #[test]
    fn tick_fires_only_when_due_and_still_queued() {
        let (mb, _id) = queued_mailbox();
        let jobs = vec![send_job(500, JobState::Pending)];
        assert!(tick(&jobs, &mb, 499).is_empty());
        assert_eq!(
            tick(&jobs, &mb, 500),
            vec![JobAction::Dispatch {
                job_id: "j-1".to_string(),
                message_id: "m-1".to_string(),
            }]
        );
    }

    #[test]
    fn tick_fails_job_when_message_no_longer_queued() {
        let (mut mb, id) = queued_mailbox();
        // Owner recalled it through some other path first.
        assert!(recall_to_drafts(&mut mb, &id, 200));
        let jobs = vec![send_job(500, JobState::Pending)];
        assert_eq!(
            tick(&jobs, &mb, 500),
            vec![JobAction::FailJob {
                job_id: "j-1".to_string(),
                reason: "message_not_queued".to_string(),
            }]
        );
    }

    #[test]
    fn tick_respects_backoff_for_ready_jobs() {
        let (mb, _id) = queued_mailbox();
        let mut job = send_job(100, JobState::Ready);
        job.next_attempt_at = Some(1_000);
        assert!(tick(&[job.clone()], &mb, 999).is_empty());
        assert_eq!(tick(&[job], &mb, 1_000).len(), 1);
    }

    #[test]
    fn backoff_schedule_is_documented_values() {
        assert_eq!(backoff_secs(1), 60);
        assert_eq!(backoff_secs(2), 120);
        assert_eq!(backoff_secs(3), 240);
        assert_eq!(backoff_secs(4), 480);
        assert_eq!(backoff_secs(5), 900);
        assert_eq!(backoff_secs(20), 900);
    }

    #[test]
    fn not_wired_transport_is_typed() {
        let (mb, id) = queued_mailbox();
        let msg = mb.message(&id).unwrap();
        assert_eq!(
            NotWiredTransport.dispatch(msg),
            Err(TransportError::NotWired)
        );
        assert_eq!(TransportError::NotWired.code(), "transport_not_wired");
    }
}
