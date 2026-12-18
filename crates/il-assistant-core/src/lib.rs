//! `il-assistant-core` — assistant conversation / context core for the
//! Assistant service (spec §2.10, G-A1, rows A-1..A-7). Real
//! implementation (Lane L-26, 2026-11-17).
//!
//! # HARD LINE — no live model is wired in this crate
//!
//! There is **no model inference in this crate, at all**. The provider
//! seam ([`ModelProvider`]) is the only route a completion could ever
//! come through, and the production provider shipped here,
//! [`NotWiredProvider`] (see [`production_provider`]), always returns
//! the typed error [`ProviderError::NotWired`]. Nothing in this crate
//! generates an answer, and nothing in this crate may claim a generated
//! answer came from a real model: the only completions exercised
//! anywhere in this build come from scripted test doubles in the test
//! suite, which return canned messages written by the test author.
//! Wiring a real (open-weight, self-hosted) model behind the seam is a
//! future, separately verified step — it is a named remainder, not a
//! silent gap.
//!
//! # What is implemented
//!
//! - **Conversation model** — [`Conversation`] / [`Message`] /
//!   [`ContentPart`]: text, tool calls, tool results and attachment
//!   references. Attachment parts carry an **opaque blob reference and
//!   a MIME type only** — this core does no file handling, no upload,
//!   no analysis, and never sees file bytes.
//! - **Context assembly** — [`assemble`]: given a conversation and a
//!   token budget, produce the message list a provider request would
//!   carry. System messages are always first and are never evicted;
//!   the most recent non-system messages that fit are kept, evicting
//!   from the oldest non-system end; and **tool-call / tool-result
//!   pairs are evicted atomically** (see [`assemble`]).
//! - **Token estimation** — [`estimate_tokens`] is a documented
//!   *estimator* (a chars/4 heuristic), **not a tokenizer**. It exists
//!   so context budgeting is deterministic and testable before any
//!   real model's tokenizer is known; real token counts will differ.
//! - **Prompt / system composition** — [`SystemPromptBuilder`] builds
//!   a [`SystemPrompt`] from a persona, instruction blocks and
//!   per-conversation overrides, with a deterministic ordering and a
//!   rendered string form.
//! - **Tool protocol** — [`ToolDef`] / [`ToolRegistry`] (duplicate
//!   names are rejected) and the tool-call loop driver [`run_turn`],
//!   which is pure orchestration over the provider seam: it asks the
//!   provider for an assistant message, executes any tool calls in it
//!   through a caller-supplied [`ToolExecutor`], appends the results,
//!   and loops until a final text answer, a typed max-steps outcome,
//!   or the documented tool-error policy stops the turn.
//! - **Provider seam** — [`ModelProvider`], [`CompletionRequest`],
//!   [`CompletionResponse`], [`ProviderError`]. Generation parameters
//!   (model id, temperature, max tokens) travel as **data supplied by
//!   the caller**; this crate invents no defaults for them.
//!
//! # Privacy posture (spec A-1, stated honestly)
//!
//! Lumo's public posture is zero-access encrypted chat history. This
//! core makes **no zero-access claim of its own**: conversations are
//! stored here as plain model data (ordinary Rust structs). Encryption
//! at rest / in transit and access control live in the service and
//! shell layers above this core — the estate's established posture for
//! every core in this tree — and are **not** implemented here. A
//! deployment that needs the A-1 zero-access property must provide it
//! in those layers; this crate neither provides nor pretends it.
//! Likewise, "chats are never used for training" is a property of a
//! wired deployment's data handling, not something this data model can
//! assert; what this crate does guarantee is that it contains no
//! logging, no telemetry and no network code of any kind.
//!
//! # Per-row accounting (spec §2.10, A-1..A-7) — what this lane adds
//!
//! - A-1 (AI chat; zero-access encrypted history, signed-in only):
//!   the conversation / message / context model and the turn
//!   orchestration are real. **Model inference is NOT wired**
//!   ([`ProviderError::NotWired`] in production) and **zero-access
//!   encryption is NOT in this crate** (service/shell layer, above).
//!   No live chat exists.
//! - A-2 (guest mode; Free history retained 7 days only): the session
//!   mode and retention figures exist as data ([`SessionMode`],
//!   [`RetentionPolicy::spec_defaults`]: guest/free = 7 days). No
//!   session service, no Tor route, and no retention enforcement job
//!   are built here.
//! - A-3 (web search OFF by default): the policy default is real data
//!   — [`WebSearchPolicy`] defaults to disabled, and a turn carries
//!   that policy as data. **No search proxy and no search engine are
//!   built or called**; enabling the flag in this crate searches
//!   nothing.
//! - A-4 (file-upload analysis; Drive files linkable into chats):
//!   attachments exist only as opaque references
//!   ([`ContentPart::AttachmentRef`]). No upload, no analysis, and no
//!   Drive decrypt-then-attach flow are built here.
//! - A-5 (image generation + recognition; Fast/Thinking modes): the
//!   mode exists as data ([`AssistantMode`]) and travels on the
//!   completion request. **No image model, no image generation and no
//!   image recognition are built or wired.**
//! - A-6 (Projects; Custom Lumos; Memory): the data model is real —
//!   [`Project`], [`CustomAssistant`], [`MemoryNote`] as plain model
//!   data with owner scoping. No web-client UI, no plan-cap
//!   enforcement (Free: 1 project) and no learned-preference
//!   extraction are built here; memory notes are stored only when a
//!   caller explicitly creates them — nothing is "learned"
//!   automatically.
//! - A-7 (Lumo for Business: team-access admin): an access grant
//!   exists as data ([`AssistantAccessGrant`]). No admin console, no
//!   provisioning and no G-O1 toggle wiring are built here.

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Conversation model
// ---------------------------------------------------------------------------

/// Who a message belongs to in a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

/// One part of a message's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentPart {
    Text {
        text: String,
    },
    /// A request by the assistant to call a tool. `args_json` is the
    /// raw JSON argument document as a string — this core transports
    /// it opaquely and never interprets it; interpretation is the
    /// executor's job.
    ToolCall {
        id: String,
        name: String,
        args_json: String,
    },
    /// The result of a tool call, linked by `call_id`.
    ToolResult {
        call_id: String,
        content: String,
        is_error: bool,
    },
    /// A reference to an attachment by opaque blob reference. No file
    /// bytes, no paths, no handling of any kind in this core.
    AttachmentRef {
        blob_ref: String,
        mime: String,
    },
}

impl ContentPart {
    pub fn text(text: impl Into<String>) -> ContentPart {
        ContentPart::Text { text: text.into() }
    }
    /// The tool-call id this part carries or answers, if any.
    fn call_link(&self) -> Option<&str> {
        match self {
            ContentPart::ToolCall { id, .. } => Some(id.as_str()),
            ContentPart::ToolResult { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        }
    }
    fn is_tool_call(&self) -> bool {
        matches!(self, ContentPart::ToolCall { .. })
    }
    fn is_tool_result(&self) -> bool {
        matches!(self, ContentPart::ToolResult { .. })
    }
}

/// One message in a conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub role: Role,
    pub content: Vec<ContentPart>,
}

impl Message {
    pub fn new(id: impl Into<String>, role: Role, content: Vec<ContentPart>) -> Message {
        Message { id: id.into(), role, content }
    }
    pub fn text(id: impl Into<String>, role: Role, text: impl Into<String>) -> Message {
        Message::new(id, role, vec![ContentPart::text(text)])
    }
    /// Concatenated text of all `Text` parts (empty when there are none).
    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for part in &self.content {
            if let ContentPart::Text { text } = part {
                out.push_str(text);
            }
        }
        out
    }
    /// All tool calls carried by this message.
    pub fn tool_calls(&self) -> Vec<&ContentPart> {
        self.content.iter().filter(|p| p.is_tool_call()).collect()
    }
    fn has_tool_results(&self) -> bool {
        self.content.iter().any(|p| p.is_tool_result())
    }
}

/// A conversation: plain model data (see the crate docs on privacy —
/// encryption and access control are service/shell concerns).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversation {
    pub id: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    pub messages: Vec<Message>,
    /// Session mode this conversation runs under (A-2 data).
    #[serde(default)]
    pub session_mode: SessionMode,
}

impl Conversation {
    pub fn new(id: impl Into<String>, owner: impl Into<String>, now: i64) -> Conversation {
        Conversation {
            id: id.into(),
            owner: owner.into(),
            title: None,
            created_at: now,
            updated_at: now,
            messages: Vec::new(),
            session_mode: SessionMode::SignedIn,
        }
    }
    pub fn push(&mut self, message: Message, now: i64) {
        self.messages.push(message);
        self.updated_at = now;
    }
}

// ---------------------------------------------------------------------------
// Spec-row data: session / retention / search / mode / projects / access
// ---------------------------------------------------------------------------

/// A-2: whether the conversation belongs to a signed-in account or a
/// guest session. Data only — no session service lives here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    #[default]
    SignedIn,
    Guest,
}

/// A-2 retention figures, as data. Enforcement (a job that actually
/// deletes aged history) is a service-layer remainder, not built here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Days guest / free history is retained. Spec A-2: 7.
    pub guest_retention_days: u32,
}

impl RetentionPolicy {
    pub fn spec_defaults() -> RetentionPolicy {
        RetentionPolicy { guest_retention_days: 7 }
    }
}

/// A-3: web-search policy. **OFF by default** (spec Q-23 posture).
/// Data only — this crate contains no search proxy and calls nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WebSearchPolicy {
    pub enabled: bool,
}

impl WebSearchPolicy {
    pub fn off() -> WebSearchPolicy {
        WebSearchPolicy { enabled: false }
    }
    pub fn on() -> WebSearchPolicy {
        WebSearchPolicy { enabled: true }
    }
}

/// A-5: Fast / Thinking mode selection, as data on a request. No
/// model of either kind is wired in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssistantMode {
    #[default]
    Fast,
    Thinking,
}

/// A-6: a Project — a named grouping a conversation can belong to.
/// Data model only; plan caps (Free: 1) are not enforced here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub created_at: i64,
}

/// A-6: a Custom assistant ("Custom Lumo") — a purpose-built assistant
/// definition: a name plus the system-prompt parts it runs under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomAssistant {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub persona: String,
    pub instructions: Vec<String>,
}

/// A-6: one explicit memory note (a learned-preference record). Notes
/// exist only when a caller creates them; nothing in this crate
/// extracts or "learns" preferences automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryNote {
    pub id: String,
    pub owner: String,
    pub text: String,
    pub created_at: i64,
}

/// A-7: a team-access grant over the assistant, as data. Provisioning
/// and admin UI are G-O1 / service-layer remainders, not built here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantAccessGrant {
    pub account: String,
    pub enabled: bool,
    pub granted_by: String,
}

// ---------------------------------------------------------------------------
// Token estimation + context assembly
// ---------------------------------------------------------------------------

/// Estimate the token cost of a string with the chars/4 heuristic:
/// `ceil(chars / 4)` over Unicode scalar values, with the empty string
/// costing 0.
///
/// This is an **estimator, not a tokenizer** (see crate docs). It is
/// deterministic — the same input always yields the same number — and
/// it is deliberately simple so context budgeting can be tested
/// exactly. A real model's tokenizer will produce different counts.
pub fn estimate_text_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        (chars + 3) / 4
    }
}

/// Estimate the token cost of one message: the sum over its parts.
/// Text costs its heuristic; a tool call costs its name + raw args; a
/// tool result costs its content; an attachment reference costs its
/// reference + MIME strings (the attachment's bytes are not here and
/// are never counted — a caller budgeting real attachments must add
/// their own allowance).
pub fn estimate_tokens(message: &Message) -> usize {
    let mut total = 0usize;
    for part in &message.content {
        total += match part {
            ContentPart::Text { text } => estimate_text_tokens(text),
            ContentPart::ToolCall { name, args_json, .. } => {
                estimate_text_tokens(name) + estimate_text_tokens(args_json)
            }
            ContentPart::ToolResult { content, .. } => estimate_text_tokens(content),
            ContentPart::AttachmentRef { blob_ref, mime } => {
                estimate_text_tokens(blob_ref) + estimate_text_tokens(mime)
            }
        };
    }
    total
}

/// Group non-system messages into eviction units. A message carrying
/// tool calls starts a group; immediately following Tool-role messages
/// whose results answer those calls are absorbed into the same group.
/// Any other message is a group of one. A Tool-role message that does
/// not answer a call in the group immediately before it is an orphan
/// and is **dropped** — assembly never emits an orphan tool result.
fn group_messages(messages: &[Message]) -> Vec<Vec<Message>> {
    let mut groups: Vec<Vec<Message>> = Vec::new();
    let mut idx = 0usize;
    while idx < messages.len() {
        let msg = &messages[idx];
        if msg.has_tool_results() && msg.role == Role::Tool {
            // Orphan result (its call is not the preceding group):
            // never emitted.
            idx += 1;
            continue;
        }
        if msg.tool_calls().is_empty() {
            groups.push(vec![msg.clone()]);
            idx += 1;
            continue;
        }
        // Tool-call group: absorb following Tool messages answering it.
        let call_ids: Vec<String> = msg
            .tool_calls()
            .iter()
            .filter_map(|p| p.call_link().map(|s| s.to_string()))
            .collect();
        let mut group = vec![msg.clone()];
        idx += 1;
        while idx < messages.len() {
            let next = &messages[idx];
            if next.role != Role::Tool || !next.has_tool_results() {
                break;
            }
            let answers_group = next.content.iter().all(|p| match p {
                ContentPart::ToolResult { call_id, .. } => call_ids.iter().any(|c| c == call_id),
                _ => true,
            });
            if !answers_group {
                break;
            }
            group.push(next.clone());
            idx += 1;
        }
        groups.push(group);
    }
    groups
}

/// Assemble the context for one provider request from a conversation
/// under a token budget (estimated with [`estimate_tokens`]).
///
/// Rules, in order:
/// 1. **System messages are always first and are never evicted.**
///    Every `System`-role message is emitted, in its original relative
///    order, ahead of everything else — even if the system messages
///    alone exceed the budget. Their cost is charged against the
///    budget first.
/// 2. **Most-recent suffix.** Non-system messages are considered from
///    newest to oldest and kept while they fit in the remaining
///    budget; the first group that does not fit, and everything older
///    than it, is evicted. (Eviction is from the oldest non-system
///    end: the kept non-system context is always a suffix.)
/// 3. **Tool pairs are evicted atomically.** A message carrying tool
///    calls and the Tool message(s) answering those calls form one
///    eviction group (see [`group_messages`]): the group is kept whole
///    or evicted whole. Assembly therefore never emits an orphan
///    `ToolResult` whose call was evicted, and never emits a tool call
///    whose already-present result was evicted separately. Orphan
///    tool results present in the stored conversation (a result with
///    no preceding call message) are dropped, never emitted.
pub fn assemble(conversation: &Conversation, budget_tokens: usize) -> Vec<Message> {
    let mut system: Vec<Message> = Vec::new();
    let mut rest: Vec<Message> = Vec::new();
    for msg in &conversation.messages {
        if msg.role == Role::System {
            system.push(msg.clone());
        } else {
            rest.push(msg.clone());
        }
    }
    let system_cost: usize = system.iter().map(estimate_tokens).sum();
    let mut remaining = budget_tokens.saturating_sub(system_cost);

    let groups = group_messages(&rest);
    let mut kept_reversed: Vec<Vec<Message>> = Vec::new();
    for group in groups.iter().rev() {
        let cost: usize = group.iter().map(estimate_tokens).sum();
        if cost > remaining {
            break;
        }
        remaining -= cost;
        kept_reversed.push(group.clone());
    }
    kept_reversed.reverse();

    let mut out = system;
    for group in kept_reversed {
        out.extend(group);
    }
    out
}

// ---------------------------------------------------------------------------
// System prompt composition
// ---------------------------------------------------------------------------

/// A composed system prompt: persona, instruction blocks and
/// per-conversation overrides, in that deterministic section order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemPrompt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    pub instructions: Vec<String>,
    pub overrides: Vec<String>,
}

impl SystemPrompt {
    /// Render to the string form a provider request would carry.
    /// Deterministic: persona section first (when present), then each
    /// instruction block in insertion order, then each override in
    /// insertion order. The same parts always render identically.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if let Some(persona) = &self.persona {
            out.push_str("[persona]\n");
            out.push_str(persona);
            out.push('\n');
        }
        if !self.instructions.is_empty() {
            out.push_str("[instructions]\n");
            for block in &self.instructions {
                out.push_str("- ");
                out.push_str(block);
                out.push('\n');
            }
        }
        if !self.overrides.is_empty() {
            out.push_str("[overrides]\n");
            for block in &self.overrides {
                out.push_str("- ");
                out.push_str(block);
                out.push('\n');
            }
        }
        out
    }
    /// The rendered prompt as a System-role message with the given id.
    pub fn to_message(&self, id: impl Into<String>) -> Message {
        Message::text(id, Role::System, self.render())
    }
}

/// Builder for [`SystemPrompt`]. Ordering is by section, not by call
/// order: no matter how the `persona` / `instruction` / `override`
/// calls are interleaved, the built prompt always orders persona,
/// then instructions (insertion order), then overrides (insertion
/// order) — so two builders fed the same parts in different call
/// interleavings build equal prompts.
#[derive(Debug, Clone, Default)]
pub struct SystemPromptBuilder {
    persona: Option<String>,
    instructions: Vec<String>,
    overrides: Vec<String>,
}

impl SystemPromptBuilder {
    pub fn new() -> SystemPromptBuilder {
        SystemPromptBuilder::default()
    }
    pub fn persona(mut self, persona: impl Into<String>) -> SystemPromptBuilder {
        self.persona = Some(persona.into());
        self
    }
    pub fn instruction(mut self, block: impl Into<String>) -> SystemPromptBuilder {
        self.instructions.push(block.into());
        self
    }
    /// A per-conversation override block. Overrides render last, after
    /// the shared instructions — the conversation's own direction sits
    /// closest to the conversation itself.
    pub fn conversation_override(mut self, block: impl Into<String>) -> SystemPromptBuilder {
        self.overrides.push(block.into());
        self
    }
    pub fn build(self) -> SystemPrompt {
        SystemPrompt {
            persona: self.persona,
            instructions: self.instructions,
            overrides: self.overrides,
        }
    }
}

// ---------------------------------------------------------------------------
// Tool protocol
// ---------------------------------------------------------------------------

/// One tool definition. `params_schema_json` is the raw JSON Schema
/// document for the tool's arguments, transported as a string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub params_schema_json: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AssistantError {
    #[error("tool name {0} is already registered")]
    DuplicateTool(String),
    #[error("tool {0} is not registered")]
    UnknownTool(String),
}

pub type Result<T> = std::result::Result<T, AssistantError>;

/// A registry of tool definitions. Names are unique: registering a
/// second definition under an existing name is a typed error and
/// leaves the original definition in place.
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: Vec<ToolDef>,
}

impl ToolRegistry {
    pub fn new() -> ToolRegistry {
        ToolRegistry::default()
    }
    pub fn register(&mut self, def: ToolDef) -> Result<()> {
        if self.tools.iter().any(|t| t.name == def.name) {
            return Err(AssistantError::DuplicateTool(def.name));
        }
        self.tools.push(def);
        Ok(())
    }
    pub fn get(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }
    pub fn defs(&self) -> Vec<ToolDef> {
        self.tools.clone()
    }
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

/// Executes a tool call. Implemented by the service layer (real tools)
/// or by tests (toy tools). Returns the result content on success, or
/// an error string the driver feeds back per its error policy.
pub trait ToolExecutor {
    fn execute(&self, name: &str, args_json: &str) -> std::result::Result<String, String>;
}

// ---------------------------------------------------------------------------
// Provider seam — NOT WIRED in production
// ---------------------------------------------------------------------------

/// One completion request: pure data. `model_id`, `temperature` and
/// `max_tokens` are **supplied by the caller** — this crate defines no
/// defaults for them, because a default invented here would silently
/// become a real generation setting the day a model is wired.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionRequest {
    pub model_id: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
    pub temperature: f32,
    pub max_tokens: u32,
    pub mode: AssistantMode,
    pub web_search: WebSearchPolicy,
}

/// One completion response: the assistant message the provider
/// returned (which may carry tool calls), and the model id that
/// produced it, as reported by the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionResponse {
    pub message: Message,
    pub model_id: String,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ProviderError {
    /// The production state of this build: no model is wired behind
    /// the seam, so no completion can be produced. Typed, never a
    /// panic and never a fabricated answer.
    #[error("no model provider is wired in this build (NotWired)")]
    NotWired,
    #[error("provider transport error: {0}")]
    Transport(String),
    #[error("provider model error: {0}")]
    Model(String),
}

/// The provider seam. A real implementation would run (or call) a
/// model; this crate ships none.
pub trait ModelProvider {
    fn complete(&self, req: &CompletionRequest) -> std::result::Result<CompletionResponse, ProviderError>;
}

/// The production provider for this build: honestly not wired. Every
/// completion request returns [`ProviderError::NotWired`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NotWiredProvider;

impl ModelProvider for NotWiredProvider {
    fn complete(&self, _req: &CompletionRequest) -> std::result::Result<CompletionResponse, ProviderError> {
        Err(ProviderError::NotWired)
    }
}

/// The provider a production deployment of this build gets. It is the
/// [`NotWiredProvider`] — there is no other provider in this crate.
pub fn production_provider() -> NotWiredProvider {
    NotWiredProvider
}

// ---------------------------------------------------------------------------
// Turn driver
// ---------------------------------------------------------------------------

/// How a turn ended. Every ending is typed — the driver never loops
/// forever and never panics on a provider or tool failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnOutcome {
    /// The provider returned a message with no tool calls; `answer`
    /// is that message's text.
    Completed { answer: String, steps: usize },
    /// `max_steps` provider completions were used and the provider
    /// was still requesting tool calls.
    MaxStepsExhausted { steps: usize },
    /// The tool-error policy stopped the turn (see [`run_turn`]).
    ToolErrorStopped { tool_name: String, error: String, steps: usize },
    /// The provider itself failed (in production: `NotWired`).
    ProviderFailed { error: ProviderError, steps: usize },
}

/// Drive one turn: pure orchestration over the provider seam.
///
/// Each step assembles the conversation context under
/// `context_budget_tokens`, sends a [`CompletionRequest`] (model id,
/// temperature and max tokens are the caller's data, passed through
/// untouched), and appends the provider's assistant message to the
/// conversation. If that message carries tool calls, each call is
/// executed through `executor`, and one Tool-role message per call —
/// carrying its [`ContentPart::ToolResult`] — is appended; the loop
/// then asks the provider again. A provider message with no tool
/// calls ends the turn as [`TurnOutcome::Completed`].
///
/// **Tool-error policy (documented, deterministic):** a tool failure
/// is not immediately fatal. Its error result (`is_error: true`) is
/// appended and fed back to the provider once, so the provider can
/// retry or change approach. If the *identical* failure then occurs
/// again — same tool name, same raw args, same error string — the
/// driver appends that second error result and stops the turn with
/// [`TurnOutcome::ToolErrorStopped`] instead of feeding the same
/// failure back forever. A *different* failure resets the comparison:
/// only consecutive identical failures stop the turn.
///
/// `max_steps` bounds provider completions; reaching it while tool
/// calls are still being requested yields
/// [`TurnOutcome::MaxStepsExhausted`]. A provider error yields
/// [`TurnOutcome::ProviderFailed`] with the steps used so far.
/// `now` is the caller-supplied timestamp stamped on the conversation
/// as messages are appended (this core reads no clock).
#[allow(clippy::too_many_arguments)]
pub fn run_turn<P: ModelProvider, E: ToolExecutor>(
    provider: &P,
    conversation: &mut Conversation,
    tools: &ToolRegistry,
    executor: &E,
    model_id: &str,
    temperature: f32,
    max_tokens: u32,
    mode: AssistantMode,
    web_search: WebSearchPolicy,
    context_budget_tokens: usize,
    max_steps: usize,
    now: i64,
) -> TurnOutcome {
    let mut last_failure: Option<(String, String, String)> = None;
    let mut step = 0usize;
    while step < max_steps {
        step += 1;
        let req = CompletionRequest {
            model_id: model_id.to_string(),
            messages: assemble(conversation, context_budget_tokens),
            tools: tools.defs(),
            temperature,
            max_tokens,
            mode,
            web_search,
        };
        let resp = match provider.complete(&req) {
            Ok(r) => r,
            Err(e) => return TurnOutcome::ProviderFailed { error: e, steps: step },
        };
        let msg = resp.message;
        let calls: Vec<(String, String, String)> = msg
            .tool_calls()
            .iter()
            .filter_map(|p| match p {
                ContentPart::ToolCall { id, name, args_json } => {
                    Some((id.clone(), name.clone(), args_json.clone()))
                }
                _ => None,
            })
            .collect();
        let answer = msg.plain_text();
        conversation.push(msg, now);
        if calls.is_empty() {
            return TurnOutcome::Completed { answer, steps: step };
        }
        for (call_id, name, args_json) in calls {
            match executor.execute(&name, &args_json) {
                Ok(content) => {
                    last_failure = None;
                    conversation.push(
                        Message::new(
                            format!("result-{call_id}"),
                            Role::Tool,
                            vec![ContentPart::ToolResult { call_id, content, is_error: false }],
                        ),
                        now,
                    );
                }
                Err(error) => {
                    let fingerprint = (name.clone(), args_json.clone(), error.clone());
                    let repeated = last_failure.as_ref() == Some(&fingerprint);
                    conversation.push(
                        Message::new(
                            format!("result-{call_id}"),
                            Role::Tool,
                            vec![ContentPart::ToolResult {
                                call_id,
                                content: error.clone(),
                                is_error: true,
                            }],
                        ),
                        now,
                    );
                    if repeated {
                        return TurnOutcome::ToolErrorStopped { tool_name: name, error, steps: step };
                    }
                    last_failure = Some(fingerprint);
                }
            }
        }
    }
    TurnOutcome::MaxStepsExhausted { steps: max_steps }
}
