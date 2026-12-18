//! Scribe writing-assistant surface (spec §2.10, rows SC-1..SC-4) —
//! Lane L-30, 2026-11-17. This module sits ALONGSIDE the transcription
//! surface in `il-writer-service` (Lane L-27); it does not replace it.
//!
//! What is real here, at service level:
//!
//! - **Requests** — [`ScribeRequest`]: a generate-draft request
//!   (SC-1: a prompt, plus optional composer context — a subject and a
//!   thread excerpt) or a rewrite request (SC-2: `Shorten` |
//!   `Proofread` | `Formalize` over a text), in `Local` or `Server`
//!   mode (SC-3), with a BCP-47-ish language code that is
//!   shape-validated and then checked against the mode's language
//!   policy. Requests are owner-scoped and persisted in the same
//!   JSON document store as transcription jobs.
//! - **The engine seam, honestly** — writing runs through the
//!   [`WritingEngine`] trait, mirroring the transcription seam and
//!   `il-assistant-core`'s provider discipline. The production
//!   implementation is [`NotWiredWritingEngine`]: NO writing model
//!   is wired in this build, in either mode. `POST
//!   /api/v1/scribe/requests/{id}/run` drives one attempt through
//!   the seam; with the production engine the request stops at
//!   `BlockedOnEngine` with the reason recorded — it NEVER reaches
//!   `Completed` and its `output` stays null. Output exists only
//!   when an engine returns it, which in this build happens only in
//!   tests, through a test double. Every completed request carries
//!   its `engine` provenance (the producing engine's name), so a
//!   test double's output can never be mistaken for a real model's.
//!
//! SC-3 mode / language policy, enforced as data in this module:
//!
//! - `Local` (on-device) accepts English only: a request whose
//!   language's primary subtag is not `en` is rejected at creation
//!   with a typed 400 `local_mode_english_only`. Having no local
//!   model wired, a local request ALSO stops at the engine seam:
//!   `BlockedOnEngine`, with a reason that names the missing local
//!   model.
//! - `Server` accepts exactly the 9-language set in
//!   [`SERVER_LANGUAGES`] (matched on the primary subtag, so `pt-BR`
//!   is Portuguese). Any other language is a typed 400
//!   `unsupported_language`. NOTE: spec §2.10 SC-3 states "9
//!   languages" but does not enumerate them; the set in
//!   [`SERVER_LANGUAGES`] is defined here from the Scribe product's
//!   published language support and is a named constant precisely so
//!   it can be corrected in one place when the spec enumerates it.
//!
//! Retention, stated precisely (SC-3's "prompt sent, nothing
//! retained/logged" is a property of the server-model call, not of
//! this service's product surface):
//!
//! - Retained BY THIS SERVICE (that retention IS the product
//!   surface): the request record itself — prompt / rewrite text,
//!   context, mode, language, state — and, once an engine produces
//!   it, the output and its engine provenance. Records are
//!   owner-scoped in the service's JSON store.
//! - NOT retained by the engine side: every engine call carries an
//!   [`EngineCall`] with `no_retention` set for `Server` mode,
//!   instructing the engine/provider not to retain or log the
//!   prompt/text beyond the call. The seam asserts this: an engine
//!   receiving a server-mode call without the flag may refuse it
//!   (the test double does). In this build no engine is wired at
//!   all, so in production nothing is sent anywhere.

use il_platform::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Operations (SC-1 generate, SC-2 rewrite)
// ---------------------------------------------------------------------------

/// Composer context for a generate request (SC-1): what the Mail
/// composer would hand the assistant runtime — an optional subject
/// line and an optional excerpt of the thread being replied to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftContext {
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub thread_excerpt: Option<String>,
}

/// The SC-2 rewrite operations, exactly as the spec names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RewriteOp {
    Shorten,
    Proofread,
    Formalize,
}

impl RewriteOp {
    pub fn parse(s: &str) -> Option<RewriteOp> {
        match s {
            "Shorten" | "shorten" => Some(RewriteOp::Shorten),
            "Proofread" | "proofread" => Some(RewriteOp::Proofread),
            "Formalize" | "formalize" => Some(RewriteOp::Formalize),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RewriteOp::Shorten => "Shorten",
            RewriteOp::Proofread => "Proofread",
            RewriteOp::Formalize => "Formalize",
        }
    }
}

/// What a Scribe request asks for: SC-1 generation or an SC-2
/// rewrite. One operation per request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScribeOp {
    GenerateDraft {
        prompt: String,
        #[serde(default)]
        context: Option<DraftContext>,
    },
    Rewrite {
        op: RewriteOp,
        text: String,
    },
}

impl ScribeOp {
    fn json(&self) -> Value {
        match self {
            ScribeOp::GenerateDraft { prompt, context } => json!({
                "kind": "GenerateDraft",
                "prompt": prompt,
                "context": context.as_ref().map(|c| json!({
                    "subject": c.subject,
                    "thread_excerpt": c.thread_excerpt,
                })),
            }),
            ScribeOp::Rewrite { op, text } => json!({
                "kind": "Rewrite",
                "op": op.as_str(),
                "text": text,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Mode (SC-3) + language policy
// ---------------------------------------------------------------------------

/// SC-3 dual mode: an on-device local model, or a server model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScribeMode {
    Local,
    Server,
}

impl ScribeMode {
    pub fn parse(s: &str) -> Option<ScribeMode> {
        match s {
            "Local" | "local" => Some(ScribeMode::Local),
            "Server" | "server" => Some(ScribeMode::Server),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ScribeMode::Local => "Local",
            ScribeMode::Server => "Server",
        }
    }
}

/// The SC-3 server-mode language set: exactly 9 languages, matched
/// on the BCP-47 primary subtag. Spec §2.10 states the count (9)
/// without enumerating the set; this constant is the enumeration,
/// taken from the Scribe product's published language support
/// (German, English, Spanish, French, Italian, Japanese, Dutch,
/// Portuguese, Chinese).
pub const SERVER_LANGUAGES: [&str; 9] = ["de", "en", "es", "fr", "it", "ja", "nl", "pt", "zh"];

/// The primary subtag of a BCP-47-ish code, lowercased (`pt-BR` ->
/// `pt`). Callers validate the shape first with
/// [`validate_language_shape`].
pub fn primary_subtag(language: &str) -> String {
    language.split('-').next().unwrap_or("").to_ascii_lowercase()
}

/// Shape validation for a BCP-47-ish language code: a 2–3 letter
/// primary subtag, followed by any number of `-`-separated 2–8
/// character alphanumeric subtags (`en`, `en-US`, `pt-BR`,
/// `zh-Hans`). This validates shape only — whether a well-shaped
/// code is *accepted* is the mode policy in
/// [`check_mode_language`].
pub fn validate_language_shape(language: &str) -> bool {
    if language.is_empty() || language.len() > 35 {
        return false;
    }
    let mut parts = language.split('-');
    let primary = parts.next().unwrap_or("");
    if !(2..=3).contains(&primary.len()) || !primary.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    parts.all(|p| (2..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// A mode/language policy rejection: a typed 400 with a stable code,
/// in the service's `{error, code}` house style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScribePolicyError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for ScribePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ScribePolicyError {}

/// Enforce the SC-3 language policy for a (shape-valid) language:
///
/// - `Local`: English only — the primary subtag must be `en`
///   (`en`, `en-US`, `en-GB` are English); anything else is
///   `local_mode_english_only`.
/// - `Server`: the primary subtag must be in [`SERVER_LANGUAGES`];
///   anything else is `unsupported_language`.
pub fn check_mode_language(mode: ScribeMode, language: &str) -> Result<(), ScribePolicyError> {
    let primary = primary_subtag(language);
    match mode {
        ScribeMode::Local => {
            if primary == "en" {
                Ok(())
            } else {
                Err(ScribePolicyError {
                    code: "local_mode_english_only",
                    message: format!(
                        "Local (on-device) mode accepts English only; language '{language}' is not English"
                    ),
                })
            }
        }
        ScribeMode::Server => {
            if SERVER_LANGUAGES.contains(&primary.as_str()) {
                Ok(())
            } else {
                Err(ScribePolicyError {
                    code: "unsupported_language",
                    message: format!(
                        "Server mode accepts the 9 languages {}; language '{language}' is not supported",
                        SERVER_LANGUAGES.join(", ")
                    ),
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Request model + state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScribeState {
    Queued,
    BlockedOnEngine,
    Completed,
    Failed,
}

impl ScribeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScribeState::Queued => "Queued",
            ScribeState::BlockedOnEngine => "BlockedOnEngine",
            ScribeState::Completed => "Completed",
            ScribeState::Failed => "Failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, ScribeState::Completed | ScribeState::Failed)
    }

    /// Legal transitions. `Completed` and `Failed` are terminal; a
    /// blocked request may be retried (and may block again, complete,
    /// or fail on the retry). A queued request reaches `Completed`
    /// only inside a run attempt through the engine seam — the run
    /// handler is the sole caller that performs that transition, and
    /// only on an engine `Ok`.
    pub fn can_transition(from: ScribeState, to: ScribeState) -> bool {
        use ScribeState::*;
        matches!(
            (from, to),
            (Queued, BlockedOnEngine)
                | (Queued, Completed)
                | (Queued, Failed)
                | (BlockedOnEngine, BlockedOnEngine)
                | (BlockedOnEngine, Completed)
                | (BlockedOnEngine, Failed)
        )
    }
}

impl fmt::Display for ScribeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One Scribe request: the service-level record of an SC-1 generate
/// or SC-2 rewrite ask, its mode/language policy data, and — only
/// after a successful engine run — its output and provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScribeRequest {
    pub id: String,
    pub owner: String,
    pub op: ScribeOp,
    pub mode: ScribeMode,
    /// BCP-47-ish language code, shape-validated at creation and
    /// checked against the mode policy (see [`check_mode_language`]).
    pub language: String,
    pub state: ScribeState,
    /// Provenance: the name of the engine that produced `output`.
    /// `None` until (and unless) the request completes.
    #[serde(default)]
    pub engine: Option<String>,
    /// The generated draft / rewritten text. `None` until the
    /// request completes — in production it stays `None` forever,
    /// because the production engine is NotWired.
    #[serde(default)]
    pub output: Option<String>,
    /// Why the request is blocked, recorded when it enters
    /// `BlockedOnEngine`.
    #[serde(default)]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// The SC-3 no-retention instruction carried on this request's
    /// server-mode engine calls: `true` iff the mode is `Server`
    /// (a server model receives the prompt/text and must retain and
    /// log nothing). Local calls send nothing anywhere, so the flag
    /// is `false` there — not because retention is permitted, but
    /// because there is no recipient to instruct.
    pub no_retention: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ScribeRequest {
    pub fn new(owner: String, op: ScribeOp, mode: ScribeMode, language: String) -> ScribeRequest {
        let now = now_unix();
        ScribeRequest {
            id: Uuid::new_v4().to_string(),
            no_retention: mode == ScribeMode::Server,
            owner,
            op,
            mode,
            language,
            state: ScribeState::Queued,
            engine: None,
            output: None,
            blocked_reason: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Move the request to `to`, enforcing the legal-transition
    /// table. Returns `false` (and does not move) on an illegal jump.
    pub fn transition(&mut self, to: ScribeState) -> bool {
        if !ScribeState::can_transition(self.state, to) {
            return false;
        }
        self.state = to;
        self.updated_at = now_unix();
        true
    }

    /// The engine-call context for one run attempt through the seam.
    pub fn engine_call(&self) -> EngineCall {
        EngineCall { mode: self.mode, no_retention: self.no_retention }
    }

    pub fn json(&self) -> Value {
        json!({
            "id": self.id,
            "owner": self.owner,
            "op": self.op.json(),
            "mode": self.mode.as_str(),
            "language": self.language,
            "state": self.state.as_str(),
            "engine": self.engine,
            "output": self.output,
            "blocked_reason": self.blocked_reason,
            "last_error": self.last_error,
            "no_retention": self.no_retention,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Engine seam
// ---------------------------------------------------------------------------

/// The context one engine call carries. `no_retention` is the SC-3
/// server-mode instruction: the engine/provider must not retain or
/// log the prompt/text beyond the call. Engine implementations may
/// assert it — a server-mode call arriving without the flag is a
/// seam violation, and the test double refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineCall {
    pub mode: ScribeMode,
    pub no_retention: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WritingEngineError {
    /// No writing engine is wired behind the seam (the production
    /// state of this build, in both modes). Requests stop at
    /// `BlockedOnEngine`.
    NotWired(String),
    /// A wired engine attempted the request and failed.
    Failed(String),
}

impl fmt::Display for WritingEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WritingEngineError::NotWired(r) => write!(f, "writing engine not wired: {r}"),
            WritingEngineError::Failed(r) => write!(f, "writing engine failed: {r}"),
        }
    }
}

impl std::error::Error for WritingEngineError {}

/// The writing-engine provider seam. Implementations must report
/// their own stable `name()` — it is recorded as provenance on every
/// request they complete.
pub trait WritingEngine: Send + Sync {
    fn name(&self) -> &str;
    /// SC-1: generate a new draft from the request's prompt (and
    /// optional composer context).
    fn generate(&self, req: &ScribeRequest, call: &EngineCall) -> Result<String, WritingEngineError>;
    /// SC-2: apply one rewrite operation to `text` in `language`.
    fn rewrite(
        &self,
        op: RewriteOp,
        text: &str,
        language: &str,
        call: &EngineCall,
    ) -> Result<String, WritingEngineError>;
}

/// The production writing engine: honestly not wired. There is no
/// real writing model in this build — no local (on-device) model and
/// no server model — so every attempt stops at `BlockedOnEngine`;
/// this implementation can never produce output and never completes
/// a request.
pub struct NotWiredWritingEngine;

pub const NOT_WIRED_WRITING_ENGINE_NAME: &str = "not-wired-writing";
pub const LOCAL_NOT_WIRED_REASON: &str =
    "no local model is wired in this build; Local (on-device) mode has no on-device writing model behind the seam (NotWiredWritingEngine)";
pub const SERVER_NOT_WIRED_REASON: &str =
    "no server writing engine is wired in this build; the production seam is NotWiredWritingEngine";

impl WritingEngine for NotWiredWritingEngine {
    fn name(&self) -> &str {
        NOT_WIRED_WRITING_ENGINE_NAME
    }

    fn generate(&self, req: &ScribeRequest, _call: &EngineCall) -> Result<String, WritingEngineError> {
        Err(WritingEngineError::NotWired(match req.mode {
            ScribeMode::Local => LOCAL_NOT_WIRED_REASON.to_string(),
            ScribeMode::Server => SERVER_NOT_WIRED_REASON.to_string(),
        }))
    }

    fn rewrite(
        &self,
        _op: RewriteOp,
        _text: &str,
        _language: &str,
        call: &EngineCall,
    ) -> Result<String, WritingEngineError> {
        Err(WritingEngineError::NotWired(match call.mode {
            ScribeMode::Local => LOCAL_NOT_WIRED_REASON.to_string(),
            ScribeMode::Server => SERVER_NOT_WIRED_REASON.to_string(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_shape_validation() {
        for ok in ["en", "es", "en-US", "pt-BR", "zh-Hans", "eng"] {
            assert!(validate_language_shape(ok), "{ok} must be well-shaped");
        }
        for bad in ["", "e", "english", "en_US", "en-", "-en", "en--US", "e1", "en US"] {
            assert!(!validate_language_shape(bad), "{bad:?} must be rejected as misshapen");
        }
        assert_eq!(primary_subtag("pt-BR"), "pt");
        assert_eq!(primary_subtag("EN-us"), "en");
    }

    #[test]
    fn server_language_set_is_explicit_and_enforced() {
        assert_eq!(SERVER_LANGUAGES.len(), 9, "SC-3 states a 9-language server set");
        for lang in SERVER_LANGUAGES {
            assert!(
                check_mode_language(ScribeMode::Server, lang).is_ok(),
                "{lang} is in the server set and must be accepted"
            );
        }
        // Regional variants match on the primary subtag.
        assert!(check_mode_language(ScribeMode::Server, "pt-BR").is_ok());
        assert!(check_mode_language(ScribeMode::Server, "zh-Hans").is_ok());
        // Outside the set: typed rejection with the stable code.
        for lang in ["ko", "ru", "ar", "sv"] {
            let err = check_mode_language(ScribeMode::Server, lang).unwrap_err();
            assert_eq!(err.code, "unsupported_language", "{lang} must be outside the server set");
        }
    }

    #[test]
    fn not_wired_writing_engine_never_produces_output() {
        let engine = NotWiredWritingEngine;
        assert_eq!(engine.name(), "not-wired-writing");
        let req = ScribeRequest::new(
            "user-enmanuel".to_string(),
            ScribeOp::GenerateDraft { prompt: "write to Ana".to_string(), context: None },
            ScribeMode::Local,
            "en".to_string(),
        );
        match engine.generate(&req, &req.engine_call()) {
            Err(WritingEngineError::NotWired(reason)) => {
                assert!(reason.contains("no local model is wired"), "reason: {reason}");
            }
            other => panic!("NotWiredWritingEngine must return NotWired, got {other:?}"),
        }
        let call = EngineCall { mode: ScribeMode::Server, no_retention: true };
        match engine.rewrite(RewriteOp::Shorten, "some text", "en", &call) {
            Err(WritingEngineError::NotWired(reason)) => {
                assert!(reason.contains("no server writing engine is wired"), "reason: {reason}");
            }
            other => panic!("NotWiredWritingEngine must return NotWired, got {other:?}"),
        }
    }
}
