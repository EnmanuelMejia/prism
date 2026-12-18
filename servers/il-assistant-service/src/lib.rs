//! `il-assistant-service` — Interstitium Assistant: the account-scoped
//! conversation service over `il-assistant-core` (spec §2.10, G-A1;
//! rows A-1..A-7). House pattern (as `il-docs-service`): lib + thin
//! main, Bearer auth, typed `{error, code}` JSON, `il-platform`
//! `JsonStore`, per-account isolation by 404.
//!
//! # What is implemented in this slice (Prism acceleration lane L-36)
//!
//! - **Conversations** — `{ id, owner, title, created_at, updated_at }`
//!   CRUD (create / get / list / update-title / delete) with strict
//!   per-account isolation: another account's conversation is a 404
//!   on every route, exactly as if it did not exist. Messages are
//!   stored as `{ id, role, content, provenance }` where `role` is
//!   the core's [`Role`] (`User | Assistant | System` on this
//!   service's surface) and `content` is the core's
//!   [`ContentPart`] list.
//! - **Provenance rule (hard)** — an Assistant message exists ONLY as
//!   the stored reply of the configured provider, and it always
//!   carries that provider's name in its `provenance` field. A
//!   message with no provider NEVER appears: the direct-append route
//!   accepts only `User` and `System` messages and refuses
//!   `Assistant` (and `Tool`) with a typed 400, and the completion
//!   route stamps the provider name onto the reply it stores.
//! - **Completion flow** — `POST /conversations/{id}/complete` takes
//!   the new user message, appends and PERSISTS it first, then asks
//!   the core's provider seam ([`ModelProvider`]) for a completion
//!   over the context assembled by the core's own rules (see below).
//!   In production the provider is the core's `NotWiredProvider`:
//!   the endpoint returns a typed `409 provider_not_wired`, the user
//!   message REMAINS stored (the conversation honestly has a user
//!   turn and no assistant turn), and no assistant message is
//!   fabricated. Tests inject a double provider (named
//!   `test-double-*`) through [`AssistantConfig::with_provider`]; its
//!   replies are stored with its name as provenance.
//! - **Context assembly** — the [`CompletionRequest`] sent to the
//!   seam carries `messages = il_assistant_core::assemble(conversation,
//!   context_budget_tokens)`: the core's own rules (system messages
//!   first and never evicted, most-recent suffix under the estimated
//!   token budget, tool-call/tool-result pairs evicted atomically).
//!   Truncation/summarization beyond the core's `assemble` does not
//!   exist — there is no summarizer in the core or here.
//! - **Policy surface** — `GET /policy` exposes the core's provider
//!   policy as data: which provider is configured (in production:
//!   none — `provider = "not-wired"`, `wired = false`, stated
//!   plainly), the core's web-search default (OFF, A-3), the core's
//!   retention figure (guest/free = 7 days, A-2, as data), the modes
//!   the core models (Fast/Thinking, A-5), and the generation
//!   parameters this service supplies per request. Per-request
//!   overrides on the completion route exist ONLY for the fields the
//!   core's [`CompletionRequest`] models (`model_id`, `temperature`,
//!   `max_tokens`, `mode`, `web_search`); no other knob is invented,
//!   and there are no per-conversation model/params fields because
//!   the core's [`Conversation`] models none.
//!
//! # Explicit non-goals (never faked)
//!
//! - **No real model is wired.** No API keys exist for this and
//!   nothing is signed up for; the production provider is the core's
//!   typed `NotWired`. There is no model inference anywhere in this
//!   service.
//! - **No streaming transport.** Completion is request/response
//!   only; the core's seam ([`ModelProvider::complete`]) is a single
//!   request/response call and models no streaming, so none is
//!   claimed or simulated here.
//! - **No tool execution.** The core models a tool protocol
//!   ([`ToolDef`], `run_turn`), but this service wires no
//!   `ToolExecutor`, advertises an empty tool list on every
//!   completion request, and exposes no tool endpoints. A provider
//!   reply is stored as the provider returned it; the service never
//!   executes a tool call.
//! - **No zero-access encryption claim (A-1).** Exactly as the core
//!   documents: conversations rest as plain model data in this
//!   service's JSON store behind Bearer auth. Encryption at rest is
//!   a deployment-layer property and is NOT provided or pretended
//!   here.
//! - **No guest/Tor session service and no retention enforcement
//!   (A-2)** — session mode and the 7-day figure exist as core data
//!   (a conversation may be created with `session_mode: "guest"` and
//!   the policy endpoint reports the figure); no job deletes aged
//!   history. **No web search (A-3)** — the flag travels as data on
//!   the request; nothing is searched. **No file upload/analysis or
//!   Drive linking (A-4)** — attachment references exist only as the
//!   core's opaque `ContentPart::AttachmentRef` data if a provider
//!   or client supplies one; this service handles no file bytes.
//!   **No image generation/recognition (A-5)** — the mode is data
//!   only. **No Projects / Custom Lumos / Memory endpoints (A-6)**
//!   and **no team-access admin (A-7)** — those core data models
//!   exist, but this slice exposes no HTTP surface for them.
//!
//! Auth: Bearer tokens, the suite pattern — validated against the
//! auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against configured
//! token→identity pairs (`IL_ASSISTANT_SERVICE_TOKENS`,
//! comma-separated `token=identity` entries; a bare token maps to
//! `service-token`). The Bearer identity IS the account. Missing or
//! invalid token → 401 on every API route.
//!
//! Persistence: `il-platform`'s JSON document store — one snapshot
//! of every conversation record, atomically rewritten per mutation,
//! so a restart restores the exact state within that store's honesty
//! limits — the same limits as its sibling services.

use il_assistant_core::{
    assemble, production_provider, AssistantMode, CompletionRequest, ContentPart, Conversation,
    ModelProvider, ProviderError, RetentionPolicy, Role, SessionMode, WebSearchPolicy,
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
// Service-supplied generation parameters
// ---------------------------------------------------------------------------
//
// The core defines NO defaults for `model_id`, `temperature` or
// `max_tokens` — they are caller-supplied data on every
// `CompletionRequest`. This service is that caller: the values below
// are the service's own deployment data (overridable per request
// where the core models the field), not core defaults. In
// production the `model_id` is the honest placeholder `"not-wired"`:
// the production provider ignores it and returns `NotWired`.

/// Model id this service sends when a request does not override it.
/// In production this is a placeholder — no model is configured.
pub const DEFAULT_MODEL_ID: &str = "not-wired";
/// Temperature this service sends when a request does not override it.
pub const DEFAULT_TEMPERATURE: f32 = 0.0;
/// Max tokens this service sends when a request does not override it.
pub const DEFAULT_MAX_TOKENS: u32 = 1024;
/// Estimated-token budget handed to the core's `assemble`.
pub const DEFAULT_CONTEXT_BUDGET_TOKENS: usize = 8192;
/// The provider name reported in production: the core's NotWired.
pub const NOT_WIRED_PROVIDER_NAME: &str = "not-wired";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the
/// assistant account identity it acts as. Only SHA-256 hashes of
/// tokens are held.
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
        for entry in std::env::var("IL_ASSISTANT_SERVICE_TOKENS")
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
/// (same mechanism as `il-docs-service` / `il-pass-service`).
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
// Config: auth + the provider behind the core's seam
// ---------------------------------------------------------------------------

/// The provider seam instance plus the name completions are stamped
/// with. The name is the provider's identity for provenance: an
/// assistant message stored by this service always carries exactly
/// this name (see the provenance rule in the crate docs).
pub struct AssistantConfig {
    pub auth: ServiceAuth,
    pub provider_name: String,
    pub provider: Arc<dyn ModelProvider + Send + Sync>,
    pub model_id: String,
    pub temperature: f32,
    pub max_tokens: u32,
    pub context_budget_tokens: usize,
}

impl AssistantConfig {
    /// Production configuration: the core's `NotWiredProvider` —
    /// no model is wired, every completion is a typed
    /// `ProviderError::NotWired`.
    pub fn production(auth: ServiceAuth) -> AssistantConfig {
        AssistantConfig {
            auth,
            provider_name: NOT_WIRED_PROVIDER_NAME.to_string(),
            provider: Arc::new(production_provider()),
            model_id: DEFAULT_MODEL_ID.to_string(),
            temperature: DEFAULT_TEMPERATURE,
            max_tokens: DEFAULT_MAX_TOKENS,
            context_budget_tokens: DEFAULT_CONTEXT_BUDGET_TOKENS,
        }
    }

    /// Configuration with a caller-supplied provider behind the
    /// seam, under `provider_name` (the provenance stamp). Tests use
    /// this to drive a double provider named `test-double-*`; a
    /// future real wiring would use it with the real provider's
    /// name.
    pub fn with_provider(
        auth: ServiceAuth,
        provider_name: impl Into<String>,
        provider: Arc<dyn ModelProvider + Send + Sync>,
    ) -> AssistantConfig {
        let name = provider_name.into();
        AssistantConfig {
            auth,
            provider_name: name.clone(),
            provider,
            model_id: name,
            temperature: DEFAULT_TEMPERATURE,
            max_tokens: DEFAULT_MAX_TOKENS,
            context_budget_tokens: DEFAULT_CONTEXT_BUDGET_TOKENS,
        }
    }

    pub fn from_env() -> AssistantConfig {
        AssistantConfig::production(ServiceAuth::from_env())
    }

    /// Whether a real provider is wired (false in production).
    fn wired(&self) -> bool {
        self.provider_name != NOT_WIRED_PROVIDER_NAME
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

/// One stored message: the core message data plus provenance.
/// `provider` is `Some(name)` exactly for Assistant messages (the
/// provider that produced them) and `None` for User/System
/// messages. An Assistant message with `provider: None` is never
/// constructed by this service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StoredMessage {
    id: String,
    role: Role,
    content: Vec<ContentPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
}

impl StoredMessage {
    fn to_core(&self) -> il_assistant_core::Message {
        il_assistant_core::Message {
            id: self.id.clone(),
            role: self.role,
            content: self.content.clone(),
        }
    }
    fn plain_text(&self) -> String {
        let mut out = String::new();
        for part in &self.content {
            if let ContentPart::Text { text } = part {
                out.push_str(text);
            }
        }
        out
    }
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "role": self.role,
            "content": self.content,
            "text": self.plain_text(),
            "provenance": self.provider,
            "provider": self.provider,
        })
    }
}

/// One conversation record: `{ id, owner, title, created_at,
/// updated_at }` plus its session mode (core A-2 data) and its
/// stored messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredConversation {
    id: String,
    owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    created_at: i64,
    updated_at: i64,
    #[serde(default)]
    session_mode: SessionMode,
    #[serde(default)]
    messages: Vec<StoredMessage>,
}

impl StoredConversation {
    /// The core conversation view of this record, for the core's
    /// context assembly.
    fn to_core(&self) -> Conversation {
        Conversation {
            id: self.id.clone(),
            owner: self.owner.clone(),
            title: self.title.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            messages: self.messages.iter().map(|m| m.to_core()).collect(),
            session_mode: self.session_mode,
        }
    }
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "owner": self.owner,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "session_mode": self.session_mode,
            "messages": self.messages.iter().map(|m| m.json()).collect::<Vec<_>>(),
        })
    }
    /// The conversation without its messages (list view).
    fn summary_json(&self) -> Value {
        json!({
            "id": self.id,
            "owner": self.owner,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "session_mode": self.session_mode,
            "message_count": self.messages.len(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// conversation id -> conversation record.
    conversations: BTreeMap<String, StoredConversation>,
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
    config: AssistantConfig,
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
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn auth(config: &AssistantConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

/// Resolve the caller's conversation, or the response to send: a
/// conversation owned by another account is a 404, exactly as if it
/// did not exist (per-account isolation by 404).
fn visible<'a>(
    data: &'a StoreData,
    caller: &str,
    id: &str,
) -> Result<&'a StoredConversation, Response> {
    match data.conversations.get(id) {
        Some(stored) if stored.owner == caller => Ok(stored),
        _ => Err(not_found("conversation")),
    }
}

// ---------------------------------------------------------------------------
// Handlers: conversation CRUD
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CreateConversationRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    session_mode: Option<SessionMode>,
}

fn create_conversation(shared: &Shared, request: &Request) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateConversationRequest = if request.body.is_empty() {
        CreateConversationRequest::default()
    } else {
        match json_body(request) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let now = now_unix();
    let stored = StoredConversation {
        id: id.clone(),
        owner: caller,
        title: req.title.filter(|t| !t.trim().is_empty()),
        created_at: now,
        updated_at: now,
        session_mode: req.session_mode.unwrap_or_default(),
        messages: Vec::new(),
    };
    let mut data = shared.data.lock().unwrap();
    if data.conversations.contains_key(&id) {
        return typed(409, "conversation_exists", "a conversation with this id already exists");
    }
    let view = stored.json();
    data.conversations.insert(id, stored);
    shared.persist(&data);
    Response::json(201, view)
}

fn get_conversation(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, id) {
        Ok(stored) => Response::json(200, stored.json()),
        Err(resp) => resp,
    }
}

fn list_conversations(shared: &Shared, request: &Request) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    // Only the caller's own conversations; anything else is
    // invisible (never listed, never leaked).
    let mut conversations: Vec<Value> = data
        .conversations
        .values()
        .filter(|stored| stored.owner == caller)
        .map(|stored| stored.summary_json())
        .collect();
    conversations.sort_by(|a, b| {
        a["id"].as_str().unwrap_or("").cmp(b["id"].as_str().unwrap_or(""))
    });
    Response::json(200, json!({ "conversations": conversations }))
}

/// Serde helper for a field that distinguishes "absent" from
/// "present and null" (`Option<Option<T>>` does not do this with a
/// plain derive: an explicit `null` collapses to the outer `None`).
fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::deserialize(de)?))
}

#[derive(Deserialize, Default)]
struct UpdateConversationRequest {
    /// New title; an explicit `null` clears it, an omitted field
    /// leaves it unchanged. The core models the title as
    /// `Option<String>`, so both forms are honest.
    #[serde(default, deserialize_with = "double_option")]
    title: Option<Option<String>>,
}

fn update_conversation(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateConversationRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if visible(&data, &caller, id).is_err() {
        return not_found("conversation");
    }
    let stored = data.conversations.get_mut(id).expect("conversation visible above");
    if let Some(title) = req.title {
        stored.title = title.filter(|t| !t.trim().is_empty());
    }
    stored.updated_at = now_unix();
    let view = stored.json();
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_conversation(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if visible(&data, &caller, id).is_err() {
        return not_found("conversation");
    }
    // Removal: the core defines no conversation tombstone, so the
    // record is dropped from the store entirely.
    data.conversations.remove(id);
    shared.persist(&data);
    Response::json(200, json!({ "id": id, "deleted": "removed" }))
}

// ---------------------------------------------------------------------------
// Handlers: direct message append (User / System only)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AppendMessageRequest {
    role: Role,
    content: String,
}

/// Append a User or System message. Assistant messages are refused:
/// they may only ever be created by the completion route, stamped
/// with the producing provider's name — a client-supplied assistant
/// message would have no provider, and a message with no provider
/// NEVER appears. Tool messages are likewise refused: this service
/// wires no tool execution (see crate docs).
fn append_message(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AppendMessageRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match req.role {
        Role::User | Role::System => {}
        Role::Assistant => {
            return typed(
                400,
                "assistant_provenance_required",
                "assistant messages are created only by the completion route and always carry their provider's name as provenance",
            )
        }
        Role::Tool => {
            return typed(
                400,
                "tool_messages_not_supported",
                "tool messages are not accepted: this service wires no tool execution",
            )
        }
    }
    if req.content.trim().is_empty() {
        return typed(400, "invalid_content", "content must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    if visible(&data, &caller, id).is_err() {
        return not_found("conversation");
    }
    let now = now_unix();
    let stored = data.conversations.get_mut(id).expect("conversation visible above");
    let message = StoredMessage {
        id: uuid::Uuid::new_v4().to_string(),
        role: req.role,
        content: vec![ContentPart::text(req.content)],
        provider: None,
    };
    let view = message.json();
    stored.messages.push(message);
    stored.updated_at = now;
    shared.persist(&data);
    Response::json(201, view)
}

fn list_messages(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, id) {
        Ok(stored) => Response::json(
            200,
            json!({
                "conversation_id": stored.id,
                "messages": stored.messages.iter().map(|m| m.json()).collect::<Vec<_>>(),
            }),
        ),
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// Handler: completion over the core's provider seam
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CompleteRequest {
    /// The new user message to append before completing.
    content: String,
    // Per-request overrides — ONLY the fields the core's
    // `CompletionRequest` models. Nothing else is accepted as a
    // generation knob, because the core models nothing else.
    #[serde(default)]
    model_id: Option<String>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    mode: Option<AssistantMode>,
    /// Web-search policy for this request (A-3 data; the core
    /// default is OFF). Enabling it searches nothing — no search
    /// proxy exists in the core or this service.
    #[serde(default)]
    web_search_enabled: Option<bool>,
}

/// Completion flow (see crate docs): append + persist the user
/// message FIRST, assemble the context by the core's own rules, ask
/// the seam, and only then store the provider's reply — stamped
/// with the provider's name as provenance. A provider failure
/// leaves the user turn stored and stores no assistant message.
fn complete(shared: &Shared, request: &Request, id: &str) -> Response {
    let caller = match auth(&shared.config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CompleteRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.content.trim().is_empty() {
        return typed(400, "invalid_content", "content must not be empty");
    }

    // Step 1: append and persist the user turn, and snapshot the
    // conversation for context assembly.
    let core_conversation: Conversation = {
        let mut data = shared.data.lock().unwrap();
        if visible(&data, &caller, id).is_err() {
            return not_found("conversation");
        }
        let now = now_unix();
        let stored = data.conversations.get_mut(id).expect("conversation visible above");
        stored.messages.push(StoredMessage {
            id: uuid::Uuid::new_v4().to_string(),
            role: Role::User,
            content: vec![ContentPart::text(req.content.clone())],
            provider: None,
        });
        stored.updated_at = now;
        let snapshot = stored.to_core();
        shared.persist(&data);
        snapshot
    };

    // Step 2: build the completion request. Context is assembled by
    // the core's own `assemble` under the service's token budget.
    // The tool list is empty: no tools are advertised, because this
    // service wires no tool execution (see crate docs).
    let completion = CompletionRequest {
        model_id: req
            .model_id
            .filter(|m| !m.trim().is_empty())
            .unwrap_or_else(|| shared.config.model_id.clone()),
        messages: assemble(&core_conversation, shared.config.context_budget_tokens),
        tools: Vec::new(),
        temperature: req.temperature.unwrap_or(shared.config.temperature),
        max_tokens: req.max_tokens.unwrap_or(shared.config.max_tokens),
        mode: req.mode.unwrap_or_default(),
        web_search: match req.web_search_enabled {
            Some(true) => WebSearchPolicy::on(),
            _ => WebSearchPolicy::off(),
        },
    };

    // Step 3: ask the seam. In production this is the core's
    // NotWired provider and always fails typed — the user turn
    // stored in step 1 remains, and no assistant message is created.
    let resp = match shared.config.provider.complete(&completion) {
        Ok(r) => r,
        Err(ProviderError::NotWired) => {
            return typed(
                409,
                "provider_not_wired",
                "no model provider is wired in this build; the user message was stored and no assistant message was created",
            )
        }
        Err(ProviderError::Transport(detail)) => {
            return typed(502, "provider_transport", format!("provider transport error: {detail}"))
        }
        Err(ProviderError::Model(detail)) => {
            return typed(502, "provider_model_error", format!("provider model error: {detail}"))
        }
    };

    // Step 4: store the provider's reply as the assistant turn,
    // stamped with the producing provider's name as provenance.
    let mut data = shared.data.lock().unwrap();
    if visible(&data, &caller, id).is_err() {
        return not_found("conversation");
    }
    let now = now_unix();
    let stored = data.conversations.get_mut(id).expect("conversation visible above");
    let assistant = StoredMessage {
        id: if resp.message.id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            resp.message.id.clone()
        },
        role: Role::Assistant,
        content: resp.message.content.clone(),
        provider: Some(shared.config.provider_name.clone()),
    };
    let assistant_view = assistant.json();
    stored.messages.push(assistant);
    stored.updated_at = now;
    let conversation_view = stored.json();
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "conversation_id": id,
            "provider": shared.config.provider_name,
            "model_id": resp.model_id,
            "assistant_message": assistant_view,
            "conversation": conversation_view,
        }),
    )
}

// ---------------------------------------------------------------------------
// Handler: policy surface (the core's policy, as data)
// ---------------------------------------------------------------------------

/// The core's provider policy, as data. In production this states
/// plainly that no provider is configured: `provider` is
/// `"not-wired"` and `wired` is `false`. The remaining fields are
/// the core's own data: web search OFF by default (A-3), the
/// retention figure (A-2), the modes the core models (A-5), and the
/// generation parameters this service supplies (the core defines no
/// defaults; these are the service's caller data, overridable per
/// request only where the core's `CompletionRequest` models them).
fn policy(shared: &Shared, request: &Request) -> Response {
    if let Err(resp) = auth(&shared.config, request) {
        return resp;
    }
    let wired = shared.config.wired();
    Response::json(
        200,
        json!({
            "provider": shared.config.provider_name,
            "providers_configured": if wired { json!([shared.config.provider_name]) } else { json!([]) },
            "wired": wired,
            "production_provider": NOT_WIRED_PROVIDER_NAME,
            "model_id": shared.config.model_id,
            "generation": {
                "temperature": shared.config.temperature,
                "max_tokens": shared.config.max_tokens,
                "context_budget_tokens": shared.config.context_budget_tokens,
                "per_request_overrides": ["model_id", "temperature", "max_tokens", "mode", "web_search_enabled"],
            },
            "modes": ["fast", "thinking"],
            "default_mode": "fast",
            "web_search": { "enabled": false, "default": "off" },
            "retention": { "guest_retention_days": RetentionPolicy::spec_defaults().guest_retention_days },
            "session_modes": ["signed_in", "guest"],
            "streaming": false,
            "tools": { "advertised": [], "execution_wired": false },
        }),
    )
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Assistant</title></head>
<body>
<h1>Interstitium Assistant</h1>
<p>Account-scoped conversations over the Interstitium assistant
core. No model is wired in this build: completions return a typed
provider_not_wired response, user turns are stored, and no
assistant answer is ever fabricated. An Interstitium Labs
product.</p>
</body>
</html>"#;

fn route(shared: &Shared, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    // Both the versioned suite prefix and the bare paths are routed:
    // `/api/v1/conversations/...` and `/conversations/...` name the
    // same resources, likewise `/api/v1/policy` and `/policy`.
    let stripped: Vec<&str> = match segments.as_slice() {
        ["api", "v1", rest @ ..] => rest.to_vec(),
        _ => segments.clone(),
    };
    match (request.method.as_str(), stripped.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-assistant-service",
                "Interstitium Assistant",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("GET", ["policy"]) => policy(shared, request),
        ("GET", ["conversations"]) => list_conversations(shared, request),
        ("POST", ["conversations"]) => create_conversation(shared, request),
        ("GET", ["conversations", id]) => get_conversation(shared, request, id),
        ("PATCH", ["conversations", id]) | ("PUT", ["conversations", id]) => {
            update_conversation(shared, request, id)
        }
        ("DELETE", ["conversations", id]) => delete_conversation(shared, request, id),
        ("GET", ["conversations", id, "messages"]) => list_messages(shared, request, id),
        ("POST", ["conversations", id, "messages"]) => append_message(shared, request, id),
        ("POST", ["conversations", id, "complete"]) => complete(shared, request, id),
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: AssistantConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store, config });
    il_platform::serve(listener, move |request| route(&shared, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Assistant", "il-assistant-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_config_is_not_wired() {
        let config = AssistantConfig::production(ServiceAuth::new(&[], None));
        assert_eq!(config.provider_name, "not-wired");
        assert!(!config.wired());
        // The production provider is the core's NotWired: a
        // completion request fails typed, never fabricated.
        let req = CompletionRequest {
            model_id: config.model_id.clone(),
            messages: Vec::new(),
            tools: Vec::new(),
            temperature: config.temperature,
            max_tokens: config.max_tokens,
            mode: AssistantMode::Fast,
            web_search: WebSearchPolicy::off(),
        };
        assert_eq!(config.provider.complete(&req), Err(ProviderError::NotWired));
    }

    #[test]
    fn stored_assistant_message_requires_provenance_shape() {
        // The JSON view names provenance explicitly: a user message
        // carries null, an assistant message carries its provider.
        let user = StoredMessage {
            id: "m1".into(),
            role: Role::User,
            content: vec![ContentPart::text("hi")],
            provider: None,
        };
        assert_eq!(user.json()["provenance"], Value::Null);
        let assistant = StoredMessage {
            id: "m2".into(),
            role: Role::Assistant,
            content: vec![ContentPart::text("hello")],
            provider: Some("test-double-echo".into()),
        };
        assert_eq!(assistant.json()["provenance"], "test-double-echo");
        assert_eq!(assistant.json()["role"], "assistant");
    }
}
