//! `il-writer-service` — Interstitium Writer (the Scribe surface,
//! spec §2.10, register G-A2): a transcription job lifecycle service.
//!
//! Implemented in this slice (Lane L-27, 2026-11-17):
//!
//! - **Transcription jobs** — `POST /api/v1/jobs` creates a job from an
//!   opaque source reference (`UploadRef` | `MeetRecordingRef` |
//!   `VoiceMemoRef`, each just a `blob_ref` string plus optional
//!   `duration_secs` / `mime` — no upload, fetch, or media handling
//!   happens in this service), with a language preference (`auto` or a
//!   language code) and a diarization flag. Jobs move through a typed
//!   state machine (`Queued` -> `Processing` -> `Completed` /
//!   `Failed` / `BlockedOnEngine`) with legal-transition enforcement:
//!   an illegal jump is a typed error, never a silent state write.
//! - **The engine seam, honestly** — transcription runs through the
//!   [`TranscriptionEngine`] trait. The production implementation is
//!   [`NotWiredEngine`]: NO real transcription engine is wired in this
//!   build. `POST /api/v1/jobs/{id}/run` drives one processing attempt
//!   through the seam; with the production engine the job stops at
//!   `BlockedOnEngine` with the reason recorded on the job — it NEVER
//!   reaches `Completed`. A transcript exists only when an engine
//!   returns one, which in this build happens only in tests, through
//!   a test double. Every [`Transcript`] record carries its `engine`
//!   provenance (the producing engine's name), so a test double's
//!   output can never be mistaken for a real engine's.
//! - **Transcripts** — a completed job's transcript is a segment list
//!   {start_ms, end_ms, speaker?, text} with renderers for plain
//!   text, SRT and WebVTT (exact timestamp formats per each spec) and
//!   a word-count / duration stats function. Exports are served at
//!   `GET /api/v1/jobs/{id}/transcript?format=txt|srt|vtt` (and the
//!   `/transcript/export` alias). The transcript endpoint is 404
//!   until the job is `Completed`.
//! - **Segment editing** — `POST /api/v1/jobs/{id}/segments/{idx}/edit`
//!   corrects a segment's speaker and/or text on a Completed
//!   transcript. Each edit bumps the transcript's `revision` counter
//!   and sets its `edited` flag; the `engine` provenance is never
//!   rewritten by an edit.
//! - **Delete semantics** — `DELETE /api/v1/jobs/{id}` on a
//!   non-terminal job cancels it: the record is removed and the job
//!   can never run. On a `Completed` job the same call is a plain
//!   record delete (the job and its transcript are removed). There is
//!   no persisted `Cancelled` state in this build; the delete
//!   response states which of the two happened.
//!
//! Implemented in this slice (Lane L-30, 2026-11-17, alongside the
//! L-27 transcription surface — see the `scribe` module):
//!
//! - **Scribe writing-assistant requests** — `POST
//!   /api/v1/scribe/requests` creates a request: generate a new draft
//!   from a prompt with optional composer context (SC-1), or rewrite
//!   a text with `Shorten` / `Proofread` / `Formalize` (SC-2), in
//!   `Local` or `Server` mode (SC-3) with a shape-validated language
//!   code checked against the mode's language policy (Local =
//!   English only, typed 400 `local_mode_english_only`; Server = the
//!   9-language set in `scribe::SERVER_LANGUAGES`, typed 400
//!   `unsupported_language`). `GET` list / `GET` one read them back,
//!   owner-scoped like jobs. `POST /api/v1/scribe/requests/{id}/run`
//!   drives one attempt through the writing-engine seam.
//! - **The writing-engine seam, honestly** — the production engine
//!   is `scribe::NotWiredWritingEngine`: NO writing model is wired
//!   in either mode, so a production run stops at `BlockedOnEngine`
//!   with the reason recorded (a Local run's reason names the
//!   missing local model) and the output stays null — a request
//!   NEVER completes in production. Completion happens only through
//!   a wired engine, which in this build exists only as a test
//!   double; completed requests carry the engine's name as
//!   provenance. Server-mode engine calls carry the SC-3
//!   no-retention instruction (`EngineCall::no_retention`); what
//!   this service itself retains is documented precisely in the
//!   `scribe` module docs.
//!
//! Per-row accounting against spec §2.10 Scribe rows SC-1..SC-4 (the
//! spec rows are a Mail-composer writing assistant; this lane's build
//! is the transcription job lifecycle ordered for the Writer service,
//! and the engine reality dominates every row):
//!
//! - SC-1 (generate a draft from a prompt in the Mail composer):
//!   the service-level request is REAL (L-30) — a GenerateDraft
//!   request carrying the prompt and composer context, run through
//!   the writing-engine seam. The Mail composer surface itself
//!   (G-C1) does NOT exist yet, and no generation engine is wired:
//!   production requests stop at `BlockedOnEngine`.
//! - SC-2 (rewrite operations Shorten/Proofread/Formalize): REAL at
//!   service level (L-30) — the three operations are the typed
//!   `scribe::RewriteOp` set on a Rewrite request, executed only
//!   through the seam; production is NotWired, as SC-1.
//! - SC-3 (dual-mode on-device/server model): the mode + language
//!   POLICY is real and enforced as data (Local = English only;
//!   Server = the 9-language set; the no-retention instruction rides
//!   every server-mode engine call). NEITHER model exists: no local
//!   model and no server model is wired in this build.
//! - SC-4 (Mail web + macOS desktop platforms; per-user business
//!   add-on toggle): NOT exposed — no composer surface (G-C1) exists
//!   on any platform, and the E-15 per-user add-on toggle is not
//!   implemented in this service.
//!
//! The L-27 transcription surface's own accounting stands as built:
//! its jobs are a Writer-service lifecycle over referenced audio,
//! unrelated to the SC rows above except that both live in this
//! crate; the transcription engine seam is likewise NotWired in
//! production.
//!
//! Auth: Bearer tokens, the suite pattern — tokens are validated
//! against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service
//! tokens injected via configuration (`IL_WRITER_SERVICE_TOKENS`,
//! comma-separated; tests inject theirs directly). Missing/invalid
//! token -> 401 on every API route. Jobs are owner-scoped: the owner
//! is named at creation and on `?owner=` for reads; another owner's
//! job is 404, not 403, so its existence is not leaked.
//!
//! Persistence rides `il-platform`'s JSON document store: one JSON
//! document, atomically rewritten per mutation; jobs and transcripts
//! survive restarts.

pub mod scribe;

use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use scribe::{
    NotWiredWritingEngine, RewriteOp, ScribeMode, ScribeOp, ScribeRequest, ScribeState,
    WritingEngine, WritingEngineError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Owner used when a request does not name one.
pub const DEFAULT_OWNER: &str = "user-enmanuel";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, same as il-messaging-service)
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
        let tokens: Vec<String> = std::env::var("IL_WRITER_SERVICE_TOKENS")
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
// Job model + state machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    UploadRef,
    MeetRecordingRef,
    VoiceMemoRef,
}

impl SourceKind {
    pub fn parse(s: &str) -> Option<SourceKind> {
        match s {
            "UploadRef" | "upload" | "Upload" => Some(SourceKind::UploadRef),
            "MeetRecordingRef" | "meet_recording" | "MeetRecording" => {
                Some(SourceKind::MeetRecordingRef)
            }
            "VoiceMemoRef" | "voice_memo" | "VoiceMemo" => Some(SourceKind::VoiceMemoRef),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SourceKind::UploadRef => "UploadRef",
            SourceKind::MeetRecordingRef => "MeetRecordingRef",
            SourceKind::VoiceMemoRef => "VoiceMemoRef",
        }
    }
}

/// An opaque reference to audio held elsewhere. This service never
/// fetches, uploads, or decodes the referenced blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRef {
    pub kind: SourceKind,
    pub blob_ref: String,
    #[serde(default)]
    pub duration_secs: Option<u64>,
    #[serde(default)]
    pub mime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanguagePref {
    Auto,
    Code(String),
}

impl LanguagePref {
    pub fn parse(s: &str) -> LanguagePref {
        if s.eq_ignore_ascii_case("auto") || s.trim().is_empty() {
            LanguagePref::Auto
        } else {
            LanguagePref::Code(s.trim().to_string())
        }
    }

    /// The wire form: `"auto"` or the language code.
    pub fn as_wire(&self) -> String {
        match self {
            LanguagePref::Auto => "auto".to_string(),
            LanguagePref::Code(c) => c.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobState {
    Queued,
    Processing,
    BlockedOnEngine,
    Completed,
    Failed,
}

impl JobState {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobState::Queued => "Queued",
            JobState::Processing => "Processing",
            JobState::BlockedOnEngine => "BlockedOnEngine",
            JobState::Completed => "Completed",
            JobState::Failed => "Failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, JobState::Completed | JobState::Failed)
    }

    /// The legal-transition table. `Completed` and `Failed` are
    /// terminal; a blocked job may be retried (`BlockedOnEngine` ->
    /// `Processing`); nothing may jump straight from `Queued` to
    /// `Completed` — completion is reachable only out of a real
    /// `Processing` attempt through the engine seam.
    pub fn can_transition(from: JobState, to: JobState) -> bool {
        use JobState::*;
        matches!(
            (from, to),
            (Queued, Processing)
                | (Queued, Failed)
                | (Processing, Completed)
                | (Processing, Failed)
                | (Processing, BlockedOnEngine)
                | (BlockedOnEngine, Processing)
                | (BlockedOnEngine, Queued)
        )
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed error for an illegal job-state jump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IllegalTransition {
    pub from: JobState,
    pub to: JobState,
}

impl fmt::Display for IllegalTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "illegal transcription job transition: {} -> {}", self.from, self.to)
    }
}

impl std::error::Error for IllegalTransition {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptionJob {
    pub id: String,
    pub owner: String,
    pub source: SourceRef,
    pub language: LanguagePref,
    pub diarization: bool,
    pub state: JobState,
    /// Provenance: the name of the engine that produced this job's
    /// transcript. `None` until (and unless) the job completes.
    #[serde(default)]
    pub engine: Option<String>,
    /// Why the job is blocked, recorded when it enters
    /// `BlockedOnEngine`.
    #[serde(default)]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TranscriptionJob {
    pub fn new(owner: String, source: SourceRef, language: LanguagePref, diarization: bool) -> TranscriptionJob {
        let now = now_unix();
        TranscriptionJob {
            id: Uuid::new_v4().to_string(),
            owner,
            source,
            language,
            diarization,
            state: JobState::Queued,
            engine: None,
            blocked_reason: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Move the job to `to`, enforcing the legal-transition table.
    pub fn transition(&mut self, to: JobState) -> Result<(), IllegalTransition> {
        if !JobState::can_transition(self.state, to) {
            return Err(IllegalTransition { from: self.state, to });
        }
        self.state = to;
        self.updated_at = now_unix();
        Ok(())
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "owner": self.owner,
            "source": {
                "kind": self.source.kind.as_str(),
                "blob_ref": self.source.blob_ref,
                "duration_secs": self.source.duration_secs,
                "mime": self.source.mime,
            },
            "language": self.language.as_wire(),
            "diarization": self.diarization,
            "state": self.state.as_str(),
            "engine": self.engine,
            "blocked_reason": self.blocked_reason,
            "last_error": self.last_error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Transcript model + renderers + stats
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub start_ms: u64,
    pub end_ms: u64,
    #[serde(default)]
    pub speaker: Option<u32>,
    pub text: String,
}

impl Segment {
    /// The segment's display text: speaker-labelled when diarization
    /// assigned a speaker, bare text otherwise.
    pub fn display_text(&self) -> String {
        match self.speaker {
            Some(s) => format!("Speaker {s}: {}", self.text),
            None => self.text.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptStats {
    pub word_count: usize,
    pub segment_count: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transcript {
    pub job_id: String,
    pub segments: Vec<Segment>,
    #[serde(default)]
    pub language_detected: Option<String>,
    /// Provenance: the name of the engine that produced this
    /// transcript. Set once at creation; segment edits never rewrite
    /// it, so a test double's output is always identifiable as such.
    pub engine: String,
    pub created_at: i64,
    /// Bumped by every segment edit.
    #[serde(default)]
    pub revision: u32,
    /// True once any segment has been edited after transcription.
    #[serde(default)]
    pub edited: bool,
}

impl Transcript {
    /// Plain-text rendering: one segment per line, speaker-labelled
    /// where a speaker is assigned, with a trailing newline.
    pub fn to_plain_text(&self) -> String {
        render_plain_text(&self.segments)
    }

    /// SRT rendering (SubRip): numbered cues, `HH:MM:SS,mmm`
    /// timestamps, blank line between cues, trailing newline.
    pub fn to_srt(&self) -> String {
        render_srt(&self.segments)
    }

    /// WebVTT rendering: `WEBVTT` header, `HH:MM:SS.mmm` timestamps,
    /// blank line between cues, trailing newline.
    pub fn to_vtt(&self) -> String {
        render_vtt(&self.segments)
    }

    /// Word count (whitespace-split across all segment texts),
    /// segment count, and duration (last end - first start; 0 for an
    /// empty transcript).
    pub fn stats(&self) -> TranscriptStats {
        transcript_stats(&self.segments)
    }

    fn json(&self) -> Value {
        let stats = self.stats();
        json!({
            "job_id": self.job_id,
            "segments": self.segments.iter().map(|s| json!({
                "start_ms": s.start_ms,
                "end_ms": s.end_ms,
                "speaker": s.speaker,
                "text": s.text,
            })).collect::<Vec<_>>(),
            "language_detected": self.language_detected,
            "engine": self.engine,
            "created_at": self.created_at,
            "revision": self.revision,
            "edited": self.edited,
            "stats": {
                "word_count": stats.word_count,
                "segment_count": stats.segment_count,
                "duration_ms": stats.duration_ms,
            },
        })
    }
}

pub fn render_plain_text(segments: &[Segment]) -> String {
    if segments.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = segments.iter().map(|s| s.display_text()).collect();
    format!("{}\n", lines.join("\n"))
}

pub fn render_srt(segments: &[Segment]) -> String {
    if segments.is_empty() {
        return String::new();
    }
    let cues: Vec<String> = segments
        .iter()
        .enumerate()
        .map(|(i, s)| {
            format!(
                "{}\n{} --> {}\n{}",
                i + 1,
                format_srt_timestamp(s.start_ms),
                format_srt_timestamp(s.end_ms),
                s.display_text()
            )
        })
        .collect();
    format!("{}\n", cues.join("\n\n"))
}

pub fn render_vtt(segments: &[Segment]) -> String {
    if segments.is_empty() {
        return "WEBVTT\n".to_string();
    }
    let cues: Vec<String> = segments
        .iter()
        .map(|s| {
            format!(
                "{} --> {}\n{}",
                format_vtt_timestamp(s.start_ms),
                format_vtt_timestamp(s.end_ms),
                s.display_text()
            )
        })
        .collect();
    format!("WEBVTT\n\n{}\n", cues.join("\n\n"))
}

pub fn transcript_stats(segments: &[Segment]) -> TranscriptStats {
    let word_count = segments.iter().map(|s| s.text.split_whitespace().count()).sum();
    let duration_ms = match (segments.first(), segments.iter().map(|s| s.end_ms).max()) {
        (Some(first), Some(max_end)) => max_end.saturating_sub(first.start_ms),
        _ => 0,
    };
    TranscriptStats { word_count, segment_count: segments.len(), duration_ms }
}

fn split_ms(ms: u64) -> (u64, u64, u64, u64) {
    (ms / 3_600_000, (ms / 60_000) % 60, (ms / 1_000) % 60, ms % 1_000)
}

/// SRT timestamp: `HH:MM:SS,mmm` (comma decimal separator).
pub fn format_srt_timestamp(ms: u64) -> String {
    let (h, m, s, milli) = split_ms(ms);
    format!("{h:02}:{m:02}:{s:02},{milli:03}")
}

/// WebVTT timestamp: `HH:MM:SS.mmm` (dot decimal separator).
pub fn format_vtt_timestamp(ms: u64) -> String {
    let (h, m, s, milli) = split_ms(ms);
    format!("{h:02}:{m:02}:{s:02}.{milli:03}")
}

// ---------------------------------------------------------------------------
// Engine seam
// ---------------------------------------------------------------------------

/// What an engine returns on success: the transcript content, before
/// the service stamps it with the job id, the engine's own name as
/// provenance, and a timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptDraft {
    pub segments: Vec<Segment>,
    pub language_detected: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// No engine is wired behind the seam (the production state of
    /// this build). Jobs stop at `BlockedOnEngine`.
    NotWired(String),
    /// A wired engine attempted the job and failed.
    Failed(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::NotWired(r) => write!(f, "transcription engine not wired: {r}"),
            EngineError::Failed(r) => write!(f, "transcription engine failed: {r}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// The transcription provider seam. Implementations must report
/// their own stable `name()` — it is recorded as provenance on every
/// job and transcript they produce.
pub trait TranscriptionEngine: Send + Sync {
    fn name(&self) -> &str;
    fn transcribe(&self, job: &TranscriptionJob) -> Result<TranscriptDraft, EngineError>;
}

/// The production engine: honestly not wired. There is no real
/// transcription engine in this build, so every attempt stops at
/// `BlockedOnEngine`; this implementation can never produce a
/// transcript and never completes a job.
pub struct NotWiredEngine;

pub const NOT_WIRED_ENGINE_NAME: &str = "not-wired";
pub const NOT_WIRED_REASON: &str =
    "no transcription engine is wired in this build; the production seam is NotWired";

impl TranscriptionEngine for NotWiredEngine {
    fn name(&self) -> &str {
        NOT_WIRED_ENGINE_NAME
    }

    fn transcribe(&self, _job: &TranscriptionJob) -> Result<TranscriptDraft, EngineError> {
        Err(EngineError::NotWired(NOT_WIRED_REASON.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct WriterConfig {
    pub auth: ServiceAuth,
    pub engine: Arc<dyn TranscriptionEngine>,
    /// The Scribe writing engine (Lane L-30). Production:
    /// [`scribe::NotWiredWritingEngine`] — Scribe requests can only
    /// ever reach `BlockedOnEngine`.
    pub writing_engine: Arc<dyn WritingEngine>,
}

impl WriterConfig {
    /// Production configuration: the NotWired engine. Jobs created
    /// under this configuration can only ever reach `BlockedOnEngine`.
    pub fn from_env() -> WriterConfig {
        WriterConfig {
            auth: ServiceAuth::from_env(),
            engine: Arc::new(NotWiredEngine),
            writing_engine: Arc::new(NotWiredWritingEngine),
        }
    }

    pub fn with_engine(auth: ServiceAuth, engine: Arc<dyn TranscriptionEngine>) -> WriterConfig {
        WriterConfig { auth, engine, writing_engine: Arc::new(NotWiredWritingEngine) }
    }

    /// Configuration with both engine seams set explicitly (tests
    /// inject their doubles here).
    pub fn with_both_engines(
        auth: ServiceAuth,
        engine: Arc<dyn TranscriptionEngine>,
        writing_engine: Arc<dyn WritingEngine>,
    ) -> WriterConfig {
        WriterConfig { auth, engine, writing_engine }
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct Store {
    jobs: Vec<TranscriptionJob>,
    transcripts: Vec<Transcript>,
    /// Scribe requests (Lane L-30). Defaulted so store documents
    /// written before L-30 still load.
    #[serde(default)]
    scribe_requests: Vec<ScribeRequest>,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn job_not_found() -> Response {
    typed_response(404, "job_not_found", "transcription job not found")
}

fn transcript_not_found() -> Response {
    typed_response(404, "transcript_not_found", "transcript not found")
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

fn owner_param(request: &Request) -> String {
    query_param(&request.query, "owner").unwrap_or_else(|| DEFAULT_OWNER.to_string())
}

fn find_job(store: &Store, id: &str, owner: &str) -> Option<TranscriptionJob> {
    store.jobs.iter().find(|j| j.id == id && j.owner == owner).cloned()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Writer</title></head>
<body>
<h1>Interstitium Writer</h1>
<p>Transcription jobs over referenced audio, with timed, diarized
transcripts exportable as text, SRT and WebVTT. An Interstitium Labs
product. No transcription engine is wired in this build: jobs stop at
BlockedOnEngine rather than completing, and a transcript exists only
when a real engine produces one.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct SourceInput {
    kind: String,
    blob_ref: String,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    mime: Option<String>,
}

#[derive(Deserialize)]
struct CreateJobRequest {
    #[serde(default)]
    owner: Option<String>,
    source: SourceInput,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    diarization: Option<bool>,
}

fn create_job(store: &Shared, config: &WriterConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateJobRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.source.blob_ref.trim().is_empty() {
        return typed_response(400, "bad_request", "a source blob_ref is required");
    }
    let kind = match SourceKind::parse(&req.source.kind) {
        Some(k) => k,
        None => {
            return typed_response(
                400,
                "bad_source_kind",
                "source kind must be UploadRef, MeetRecordingRef, or VoiceMemoRef",
            )
        }
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_OWNER.to_string());
    let language = req.language.as_deref().map(LanguagePref::parse).unwrap_or(LanguagePref::Auto);
    let job = TranscriptionJob::new(
        owner,
        SourceRef {
            kind,
            blob_ref: req.source.blob_ref.clone(),
            duration_secs: req.source.duration_secs,
            mime: req.source.mime.clone(),
        },
        language,
        req.diarization.unwrap_or(false),
    );
    let body = job.json();
    let stored = job.clone();
    let result = store.mutate(|s| {
        s.jobs.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_jobs(store: &Shared, config: &WriterConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        let jobs: Vec<Value> =
            s.jobs.iter().filter(|j| j.owner == owner).map(|j| j.json()).collect();
        Response::json(200, json!(jobs))
    })
}

fn get_job(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| match find_job(s, id, &owner) {
        Some(job) => Response::json(200, job.json()),
        None => job_not_found(),
    })
}

/// One processing attempt through the engine seam. `Queued` and
/// `BlockedOnEngine` jobs may be (re)run; running a terminal job is
/// an illegal transition (409). With the production NotWired engine
/// the job lands in `BlockedOnEngine` with the reason recorded; a
/// job reaches `Completed` only on an engine `Ok`, and the resulting
/// transcript is stamped with that engine's name as provenance.
fn run_job(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let mut job = match store.read(|s| find_job(s, id, &owner)) {
        Some(j) => j,
        None => return job_not_found(),
    };
    if let Err(err) = job.transition(JobState::Processing) {
        return typed_response(409, "illegal_transition", &err.to_string());
    }
    let mut transcript: Option<Transcript> = None;
    match config.engine.transcribe(&job) {
        Ok(draft) => {
            if let Err(err) = job.transition(JobState::Completed) {
                return typed_response(409, "illegal_transition", &err.to_string());
            }
            job.engine = Some(config.engine.name().to_string());
            job.blocked_reason = None;
            job.last_error = None;
            transcript = Some(Transcript {
                job_id: job.id.clone(),
                segments: draft.segments,
                language_detected: draft.language_detected,
                engine: config.engine.name().to_string(),
                created_at: now_unix(),
                revision: 0,
                edited: false,
            });
        }
        Err(EngineError::NotWired(reason)) => {
            if let Err(err) = job.transition(JobState::BlockedOnEngine) {
                return typed_response(409, "illegal_transition", &err.to_string());
            }
            job.blocked_reason = Some(format!("{}: {}", config.engine.name(), reason));
            job.last_error = None;
        }
        Err(EngineError::Failed(reason)) => {
            if let Err(err) = job.transition(JobState::Failed) {
                return typed_response(409, "illegal_transition", &err.to_string());
            }
            job.last_error = Some(format!("{}: {}", config.engine.name(), reason));
        }
    }
    let body = job.json();
    let stored = job.clone();
    let result = store.mutate(|s| {
        if let Some(existing) = s.jobs.iter_mut().find(|j| j.id == stored.id) {
            *existing = stored.clone();
        }
        if let Some(t) = &transcript {
            s.transcripts.retain(|x| x.job_id != t.job_id);
            s.transcripts.push(t.clone());
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// The transcript for a job, as JSON or as a `?format=txt|srt|vtt`
/// export. 404 until the job is `Completed` (and 404 for another
/// owner's job, like every owner-scoped read).
fn get_transcript(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let found = store.read(|s| {
        let job = find_job(s, id, &owner)?;
        if job.state != JobState::Completed {
            return None;
        }
        s.transcripts.iter().find(|t| t.job_id == id).cloned().map(|t| (job, t))
    });
    let (_job, transcript) = match found {
        Some(pair) => pair,
        None => {
            // Distinguish "no such job for this owner" from "job
            // exists but has no transcript yet": both are 404, with
            // different codes.
            let exists = store.read(|s| find_job(s, id, &owner).is_some());
            return if exists { transcript_not_found() } else { job_not_found() };
        }
    };
    if let Some(format) = query_param(&request.query, "format") {
        return export_response(&transcript, &format);
    }
    Response::json(200, transcript.json())
}

fn export_response(transcript: &Transcript, format: &str) -> Response {
    match format {
        "txt" => Response {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            body: transcript.to_plain_text(),
        },
        "srt" => Response {
            status: 200,
            content_type: "application/x-subrip; charset=utf-8",
            body: transcript.to_srt(),
        },
        "vtt" => Response {
            status: 200,
            content_type: "text/vtt; charset=utf-8",
            body: transcript.to_vtt(),
        },
        _ => typed_response(400, "bad_format", "format must be txt, srt, or vtt"),
    }
}

/// Delete a job. A non-terminal job is cancelled (removed; it can
/// never run). A `Completed` job's delete is a plain record delete —
/// the job and its transcript are removed. The response states
/// which happened; there is no persisted `Cancelled` state.
fn delete_job(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let job = match store.read(|s| find_job(s, id, &owner)) {
        Some(j) => j,
        None => return job_not_found(),
    };
    let was_terminal = job.state.is_terminal();
    let was_completed = job.state == JobState::Completed;
    let state_before = job.state.as_str().to_string();
    let job_id = job.id.clone();
    let result = store.mutate(|s| {
        s.jobs.retain(|j| j.id != job_id);
        s.transcripts.retain(|t| t.job_id != job_id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "id": job_id,
                "deleted": true,
                "cancelled": !was_terminal,
                "record_delete": was_completed,
                "state_before": state_before,
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct EditSegmentRequest {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    speaker: Option<u32>,
    #[serde(default)]
    clear_speaker: Option<bool>,
}

/// Correct one segment of a Completed transcript (speaker and/or
/// text). Bumps the transcript revision and sets its edited flag;
/// engine provenance is never rewritten.
fn edit_segment(
    store: &Shared,
    config: &WriterConfig,
    request: &Request,
    id: &str,
    idx: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EditSegmentRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let idx: usize = match idx.parse() {
        Ok(i) => i,
        Err(_) => return typed_response(404, "segment_not_found", "segment not found"),
    };
    let owner = owner_param(request);
    let job = match store.read(|s| find_job(s, id, &owner)) {
        Some(j) => j,
        None => return job_not_found(),
    };
    if job.state != JobState::Completed {
        return typed_response(
            409,
            "transcript_not_ready",
            "segments can be edited only on a Completed transcript",
        );
    }
    let updated = store.mutate(|s| {
        let t = match s.transcripts.iter_mut().find(|t| t.job_id == id) {
            Some(t) => t,
            None => return Ok(None),
        };
        let seg = match t.segments.get_mut(idx) {
            Some(seg) => seg,
            None => return Ok(None),
        };
        if let Some(text) = &req.text {
            seg.text = text.clone();
        }
        if req.clear_speaker == Some(true) {
            seg.speaker = None;
        } else if let Some(speaker) = req.speaker {
            seg.speaker = Some(speaker);
        }
        t.revision += 1;
        t.edited = true;
        Ok(Some(t.clone()))
    });
    match updated {
        Ok(Some(t)) => Response::json(200, t.json()),
        Ok(None) => typed_response(404, "segment_not_found", "segment not found"),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// Scribe handlers (Lane L-30 — see the `scribe` module)
// ---------------------------------------------------------------------------

fn scribe_not_found() -> Response {
    typed_response(404, "scribe_request_not_found", "scribe request not found")
}

fn find_scribe_request(store: &Store, id: &str, owner: &str) -> Option<ScribeRequest> {
    store.scribe_requests.iter().find(|r| r.id == id && r.owner == owner).cloned()
}

#[derive(Deserialize)]
struct DraftContextInput {
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    thread_excerpt: Option<String>,
}

#[derive(Deserialize)]
struct ScribeOpInput {
    kind: String,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    context: Option<DraftContextInput>,
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct CreateScribeRequest {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    language: Option<String>,
    op: ScribeOpInput,
}

fn create_scribe_request(store: &Shared, config: &WriterConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateScribeRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let mode = match req.mode.as_deref() {
        None => ScribeMode::Server,
        Some(m) => match ScribeMode::parse(m) {
            Some(m) => m,
            None => return typed_response(400, "bad_mode", "mode must be Local or Server"),
        },
    };
    let language = req.language.as_deref().map(|l| l.trim().to_string()).filter(|l| !l.is_empty())
        .unwrap_or_else(|| "en".to_string());
    if !scribe::validate_language_shape(&language) {
        return typed_response(
            400,
            "bad_language",
            "language must be a BCP-47-style code (e.g. en, en-US, pt-BR)",
        );
    }
    let op = match req.op.kind.as_str() {
        "GenerateDraft" | "generate" | "Generate" => {
            let prompt = req.op.prompt.as_deref().unwrap_or("").trim().to_string();
            if prompt.is_empty() {
                return typed_response(400, "bad_request", "a GenerateDraft prompt is required");
            }
            ScribeOp::GenerateDraft {
                prompt,
                context: req.op.context.map(|c| scribe::DraftContext {
                    subject: c.subject,
                    thread_excerpt: c.thread_excerpt,
                }),
            }
        }
        "Rewrite" | "rewrite" => {
            let rewrite_op = match req.op.op.as_deref().and_then(RewriteOp::parse) {
                Some(o) => o,
                None => {
                    return typed_response(
                        400,
                        "bad_rewrite_op",
                        "rewrite op must be Shorten, Proofread, or Formalize",
                    )
                }
            };
            let text = req.op.text.as_deref().unwrap_or("").to_string();
            if text.trim().is_empty() {
                return typed_response(400, "bad_request", "a Rewrite text is required");
            }
            ScribeOp::Rewrite { op: rewrite_op, text }
        }
        _ => {
            return typed_response(400, "bad_op_kind", "op kind must be GenerateDraft or Rewrite");
        }
    };
    // SC-3 mode/language policy, enforced at creation.
    if let Err(err) = scribe::check_mode_language(mode, &language) {
        return typed_response(400, err.code, &err.message);
    }
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_OWNER.to_string());
    let scribe_req = ScribeRequest::new(owner, op, mode, language);
    let body = scribe_req.json();
    let stored = scribe_req.clone();
    let result = store.mutate(|s| {
        s.scribe_requests.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_scribe_requests(store: &Shared, config: &WriterConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        let reqs: Vec<Value> =
            s.scribe_requests.iter().filter(|r| r.owner == owner).map(|r| r.json()).collect();
        Response::json(200, json!(reqs))
    })
}

fn get_scribe_request(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| match find_scribe_request(s, id, &owner) {
        Some(r) => Response::json(200, r.json()),
        None => scribe_not_found(),
    })
}

/// One run attempt through the writing-engine seam. `Queued` and
/// `BlockedOnEngine` requests may be (re)run; running a terminal
/// request is an illegal transition (409). With the production
/// NotWiredWritingEngine the request lands in `BlockedOnEngine` with
/// the reason recorded and its output stays null; a request reaches
/// `Completed` only on an engine `Ok`, stamped with that engine's
/// name as provenance.
fn run_scribe_request(store: &Shared, config: &WriterConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let mut scribe_req = match store.read(|s| find_scribe_request(s, id, &owner)) {
        Some(r) => r,
        None => return scribe_not_found(),
    };
    if scribe_req.state.is_terminal() {
        return typed_response(
            409,
            "illegal_transition",
            &format!("scribe request is {} and cannot be run again", scribe_req.state),
        );
    }
    let call = scribe_req.engine_call();
    let outcome = match &scribe_req.op {
        ScribeOp::GenerateDraft { .. } => config.writing_engine.generate(&scribe_req, &call),
        ScribeOp::Rewrite { op, text } => {
            config.writing_engine.rewrite(*op, text, &scribe_req.language, &call)
        }
    };
    match outcome {
        Ok(output) => {
            if !scribe_req.transition(ScribeState::Completed) {
                return typed_response(409, "illegal_transition", "scribe request cannot complete from its current state");
            }
            scribe_req.engine = Some(config.writing_engine.name().to_string());
            scribe_req.output = Some(output);
            scribe_req.blocked_reason = None;
            scribe_req.last_error = None;
        }
        Err(WritingEngineError::NotWired(reason)) => {
            if !scribe_req.transition(ScribeState::BlockedOnEngine) {
                return typed_response(409, "illegal_transition", "scribe request cannot block from its current state");
            }
            scribe_req.blocked_reason =
                Some(format!("{}: {}", config.writing_engine.name(), reason));
            scribe_req.last_error = None;
        }
        Err(WritingEngineError::Failed(reason)) => {
            if !scribe_req.transition(ScribeState::Failed) {
                return typed_response(409, "illegal_transition", "scribe request cannot fail from its current state");
            }
            scribe_req.last_error =
                Some(format!("{}: {}", config.writing_engine.name(), reason));
        }
    }
    let body = scribe_req.json();
    let stored = scribe_req.clone();
    let result = store.mutate(|s| {
        if let Some(existing) = s.scribe_requests.iter_mut().find(|r| r.id == stored.id) {
            *existing = stored.clone();
        }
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

fn route(store: &Shared, config: &WriterConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-writer-service", "Interstitium Writer", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "jobs"]) => create_job(store, config, request),
        ("GET", ["api", "v1", "jobs"]) => list_jobs(store, config, request),
        ("GET", ["api", "v1", "jobs", id]) => get_job(store, config, request, id),
        ("DELETE", ["api", "v1", "jobs", id]) => delete_job(store, config, request, id),
        ("POST", ["api", "v1", "jobs", id, "run"]) => run_job(store, config, request, id),
        ("GET", ["api", "v1", "jobs", id, "transcript"]) => {
            get_transcript(store, config, request, id)
        }
        ("GET", ["api", "v1", "jobs", id, "transcript", "export"]) => {
            get_transcript(store, config, request, id)
        }
        ("POST", ["api", "v1", "jobs", id, "segments", idx, "edit"]) => {
            edit_segment(store, config, request, id, idx)
        }
        ("POST", ["api", "v1", "scribe", "requests"]) => {
            create_scribe_request(store, config, request)
        }
        ("GET", ["api", "v1", "scribe", "requests"]) => {
            list_scribe_requests(store, config, request)
        }
        ("GET", ["api", "v1", "scribe", "requests", id]) => {
            get_scribe_request(store, config, request, id)
        }
        ("POST", ["api", "v1", "scribe", "requests", id, "run"]) => {
            run_scribe_request(store, config, request, id)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: WriterConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Writer", "il-writer-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_job() -> TranscriptionJob {
        TranscriptionJob::new(
            "user-enmanuel".to_string(),
            SourceRef {
                kind: SourceKind::UploadRef,
                blob_ref: "garage://audio/a.wav".to_string(),
                duration_secs: Some(4),
                mime: Some("audio/wav".to_string()),
            },
            LanguagePref::Auto,
            true,
        )
    }

    fn sample_segments() -> Vec<Segment> {
        vec![
            Segment { start_ms: 0, end_ms: 1_500, speaker: Some(0), text: "Hello world.".to_string() },
            Segment { start_ms: 1_500, end_ms: 3_250, speaker: Some(1), text: "Hi there friend.".to_string() },
            Segment { start_ms: 3_250, end_ms: 61_005, speaker: None, text: "No speaker here".to_string() },
        ]
    }

    #[test]
    fn legal_and_illegal_transitions() {
        let mut job = sample_job();
        assert_eq!(job.state, JobState::Queued);
        // Queued -> Completed directly is illegal: completion requires
        // a Processing attempt through the seam.
        let err = job.transition(JobState::Completed).unwrap_err();
        assert_eq!(err.from, JobState::Queued);
        assert_eq!(err.to, JobState::Completed);
        assert_eq!(job.state, JobState::Queued, "failed transition must not move the job");
        assert!(job.transition(JobState::Processing).is_ok());
        assert!(job.transition(JobState::BlockedOnEngine).is_ok());
        // A blocked job may be retried.
        assert!(job.transition(JobState::Processing).is_ok());
        assert!(job.transition(JobState::Completed).is_ok());
        // Completed is terminal.
        assert!(job.transition(JobState::Processing).is_err());
        assert!(job.transition(JobState::Failed).is_err());

        let mut job2 = sample_job();
        assert!(job2.transition(JobState::Processing).is_ok());
        assert!(job2.transition(JobState::Failed).is_ok());
        assert!(job2.transition(JobState::Processing).is_err(), "Failed is terminal");
    }

    #[test]
    fn timestamp_formats_are_exact_per_spec() {
        assert_eq!(format_srt_timestamp(0), "00:00:00,000");
        assert_eq!(format_srt_timestamp(3_250), "00:00:03,250");
        assert_eq!(format_srt_timestamp(61_005), "00:01:01,005");
        assert_eq!(format_srt_timestamp(3_723_456), "01:02:03,456");
        assert_eq!(format_vtt_timestamp(0), "00:00:00.000");
        assert_eq!(format_vtt_timestamp(3_250), "00:00:03.250");
        assert_eq!(format_vtt_timestamp(61_005), "00:01:01.005");
        assert_eq!(format_vtt_timestamp(3_723_456), "01:02:03.456");
    }

    #[test]
    fn renderers_are_exact() {
        let segs = sample_segments();
        assert_eq!(
            render_plain_text(&segs),
            "Speaker 0: Hello world.\nSpeaker 1: Hi there friend.\nNo speaker here\n"
        );
        assert_eq!(
            render_srt(&segs),
            "1\n00:00:00,000 --> 00:00:01,500\nSpeaker 0: Hello world.\n\n\
             2\n00:00:01,500 --> 00:00:03,250\nSpeaker 1: Hi there friend.\n\n\
             3\n00:00:03,250 --> 00:01:01,005\nNo speaker here\n"
        );
        assert_eq!(
            render_vtt(&segs),
            "WEBVTT\n\n\
             00:00:00.000 --> 00:00:01.500\nSpeaker 0: Hello world.\n\n\
             00:00:01.500 --> 00:00:03.250\nSpeaker 1: Hi there friend.\n\n\
             00:00:03.250 --> 00:01:01.005\nNo speaker here\n"
        );
        assert_eq!(render_plain_text(&[]), "");
        assert_eq!(render_srt(&[]), "");
        assert_eq!(render_vtt(&[]), "WEBVTT\n");
    }

    #[test]
    fn stats_count_words_segments_and_duration() {
        let stats = transcript_stats(&sample_segments());
        assert_eq!(stats.word_count, 8);
        assert_eq!(stats.segment_count, 3);
        assert_eq!(stats.duration_ms, 61_005);
        let empty = transcript_stats(&[]);
        assert_eq!(empty.word_count, 0);
        assert_eq!(empty.segment_count, 0);
        assert_eq!(empty.duration_ms, 0);
    }

    #[test]
    fn not_wired_engine_never_produces_a_transcript() {
        let engine = NotWiredEngine;
        assert_eq!(engine.name(), "not-wired");
        let job = sample_job();
        match engine.transcribe(&job) {
            Err(EngineError::NotWired(reason)) => {
                assert!(reason.contains("no transcription engine is wired"));
            }
            other => panic!("NotWiredEngine must return NotWired, got {other:?}"),
        }
    }

    #[test]
    fn source_kind_and_language_parse() {
        assert_eq!(SourceKind::parse("UploadRef"), Some(SourceKind::UploadRef));
        assert_eq!(SourceKind::parse("meet_recording"), Some(SourceKind::MeetRecordingRef));
        assert_eq!(SourceKind::parse("voice_memo"), Some(SourceKind::VoiceMemoRef));
        assert_eq!(SourceKind::parse("CarrierPigeon"), None);
        assert_eq!(LanguagePref::parse("auto"), LanguagePref::Auto);
        assert_eq!(LanguagePref::parse("AUTO"), LanguagePref::Auto);
        assert_eq!(LanguagePref::parse("es"), LanguagePref::Code("es".to_string()));
        assert_eq!(LanguagePref::Code("es".to_string()).as_wire(), "es");
        assert_eq!(LanguagePref::Auto.as_wire(), "auto");
    }
}
