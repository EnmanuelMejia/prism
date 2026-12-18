//! `il-docs-service` — Interstitium Docs: the account-scoped document
//! service over `il-docs-core` (spec §2.7, G-X1; rows X-1..X-9 —
//! X-6 is Sheets and belongs to `il-sheets-service`, not here).
//!
//! Implemented in this slice (Prism acceleration lane L-31, 2026-11-17):
//!
//! - **Document lifecycle** — create (title plus initial content
//!   supplied as core [`Block`]s, as core [`Op`]s, or as plain initial
//!   text; every form of initial content is applied *through the
//!   core* as `InsertBlock` ops, so the op log is complete from
//!   revision 0), get (current state + `revision`), list (the
//!   caller's own documents plus documents shared with the caller,
//!   each annotated with the caller's effective access), delete.
//!   Delete is **removal**: the record is dropped from the store.
//!   `il-docs-core` has no document tombstone concept, so none is
//!   invented here.
//! - **Editing** — `POST /api/v1/documents/{id}/ops` submits one core
//!   [`Op`] (or an atomic `ops` batch) with a mandatory
//!   `base_revision`. The op is applied strictly through
//!   `il_docs_core::apply` — this service contains no merge logic of
//!   its own. If `base_revision` differs from the document's current
//!   revision the request is refused with a typed `409`
//!   (`revision_conflict`, carrying `current_revision`): the client
//!   rebases by fetching the op log since its base and transforming
//!   its op with the core's OT (`transform_against_stream`) — the
//!   core's transform is the convergence mechanism, exactly as the
//!   core documents it. Ops that would not advance the revision
//!   (the core's defined no-ops: `NoOp`, empty-range formats,
//!   zero-length deletes) are refused `400`, so the invariant
//!   `revision == op log length` always holds. The submitting
//!   identity is stamped as the op's `actor` server-side; a client
//!   cannot post ops under another account's name.
//! - **Sync feed** — `GET /api/v1/documents/{id}/ops?since=N` returns
//!   the logged ops after revision `N`, in order: the feed a second
//!   client consumes to catch up (applying them through the core).
//! - **Version snapshot** — `GET /api/v1/documents/{id}/versions/{n}`
//!   reconstructs the document at revision `n` by replaying the log
//!   through the core's `DocHistory::snapshot_at`.
//! - **Export** — `GET /api/v1/documents/{id}/export/{format}` (or
//!   `?format=` on `/export`) with `text`, `markdown`, `html`,
//!   `docx` and `pdf`. Markdown and HTML are the core's own
//!   renderers (`to_markdown` / `to_html`), byte-for-byte. DOCX
//!   (row X-7, Lane L-132) is the core's own emitter (`to_docx`),
//!   served — because the shared platform response body is text —
//!   as the Drive blob-download envelope: JSON `{id, format,
//!   content_type, size_bytes, data_base64}` whose `data_base64`
//!   decodes to exactly the core's package bytes. PDF (row X-7,
//!   Lane L-154) is the core's own print-pipeline emitter
//!   (`to_pdf`: hand-rolled PDF 1.4, standard Type1 fonts,
//!   UNCOMPRESSED content streams, WinAnsi text with the core's
//!   documented `?`-substitution policy for out-of-WinAnsi
//!   characters, images as bordered placeholder boxes), served in
//!   the same envelope with content type `application/pdf`. Plain text is
//!   rendered here from the core's document model only: run text
//!   concatenated (formatting dropped; a link renders as
//!   `text (url)` so its target is not lost), list items bulleted /
//!   numbered, code verbatim, table cells joined per row, and an
//!   image as `[Image: alt (reference)]`. The core models
//!   paragraphs, headings, lists, code blocks and quotes with
//!   bold/italic/underline/link runs, plus tables and reference-only
//!   images (row X-1, Lane L-131: cell and row/column ops flow
//!   through this service's op path unchanged — the service stamps
//!   the actor and otherwise defers entirely to the core). Other
//!   constructs the core does not model are **not fabricated**; they
//!   are a named remainder (see the core's own crate docs).
//! - **Import (row X-7, Lane L-152)** — `POST /api/v1/documents/import`
//!   with the export envelope's mirror image, `{format: "docx",
//!   data_base64}` (plus optional `id` / `title`: the package
//!   carries neither, the title defaults to `Imported document`,
//!   the id to a fresh UUID). The core's importer (`from_docx`)
//!   parses the package and the imported blocks are applied
//!   *through the core* as `InsertBlock` ops, exactly like a
//!   create, so the op log is complete from revision 0. The `201`
//!   response is the created document's view plus `format` and the
//!   import `warnings` verbatim (`{code, message}` entries — the
//!   calendar service's import-report shape). STORED and DEFLATE
//!   packages import (DEFLATE is Word's default; the core decodes
//!   it via `il-zip`'s hand-rolled inflater, Lane L-155).
//!   Refusals are typed and store **nothing**: a meaning-changing
//!   construct the model cannot carry → `422`
//!   `unsupported_construct`; a package compressed with a method
//!   other than STORED/DEFLATE (e.g. bzip2) → `422`
//!   `unsupported_compression`; a corrupt DEFLATE stream → `400`
//!   `corrupt_deflate`; malformed packages/XML → `400`.
//!   Auth is the create gate: any authenticated account imports
//!   into its own ownership; no token is `401`.
//! - **Sharing** — record-level share grants
//!   `{ doc_id, grantee_account_id, role: Viewer | Editor }`, managed
//!   by the owner (`POST/GET /api/v1/documents/{id}/shares`,
//!   `DELETE .../shares/{grantee}`) and enforced on every read and
//!   op path: a Viewer may read/export/consume the feed but posting
//!   ops is `403`; a non-grantee cannot distinguish the document
//!   from a nonexistent one (`404` isolation, the suite pattern).
//!   This is a **service-level ACL over the core — it is NOT the
//!   Pass/E2EE share cryptography** (no wrapped keys, no end-to-end
//!   encryption of content or updates). Spec row X-9's phase note
//!   applies unchanged: at this phase content rests as plaintext in
//!   the service store behind Bearer auth; client-encrypted CRDT
//!   updates are a later phase, recorded, not hidden.
//! - **Comments + suggestions (row X-3)** — the core's comment model
//!   exposed faithfully (`GET/POST /api/v1/documents/{id}/comments`,
//!   `GET .../comments/{cid}`, `POST .../comments/{cid}/replies`,
//!   `POST .../comments/{cid}/resolve`), including its documented
//!   anchor limitation: ranges are best-effort and are NOT
//!   re-anchored under edits. Suggestions
//!   (`POST/GET .../suggestions`, `GET .../suggestions/{sid}`,
//!   `POST .../suggestions/{sid}/accept|reject`,
//!   `GET .../suggested-view`): proposing never mutates the
//!   document; accepting transforms the proposal against the ops
//!   logged since its base revision with the core's OT and applies
//!   it through the core history, so the accept is an ordinary
//!   logged op sequence whose actor is the accepter, with the
//!   proposer preserved in the suggestion record. A proposal whose
//!   target was consumed by a later edit conflicts (`409`
//!   `suggestion_conflict`, state `conflicted`) and applies nothing.
//!   ACL follows the document roles: any access holder may read
//!   comments/suggestions and comment/reply; proposing, accepting
//!   and rejecting require a writer role (Owner / Editor) — an
//!   author holding a writer role may resolve their own suggestion,
//!   as the role model has no separation-of-duties rule; resolving a
//!   comment is restricted to its author or a writer. Comments and
//!   suggestions are stored per document record and persist across
//!   restarts like documents do. One boundary from the core (Lane
//!   L-131): suggestions over table cell or row/column content are
//!   rejected by the core at propose time as a typed
//!   `invalid_operation` (400 here) — whole-block suggestions over
//!   tables/images, and the suggested view rendering those blocks
//!   as their content, work as before.
//!
//! Named remainders (not in this slice, never faked): real-time
//! transport with live cursors/presence (X-2 — this service's sync
//! story is the HTTP op-log feed above), guest capability-link
//! editing without an account (X-5 — sharing here is between suite
//! accounts only),
//! a PDF import converter (PDF export landed in Lane L-154; X-7
//! beyond the text/markdown/html renderers, the docx emitter, the
//! docx importer and the pdf emitter), and
//! Drive-backed storage (X-8 — documents
//! carry the core's opaque `drive_node_id` string, but this store
//! is the service's own JsonStore, not Garage/Drive objects).
//!
//! Auth: Bearer tokens, the suite pattern (as `il-mail-portal` /
//! `il-drive-service`) — validated against the auth service's
//! introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured, and/or against configured token→identity pairs
//! (`IL_DOCS_SERVICE_TOKENS`, comma-separated `token=identity`
//! entries; a bare token maps to `service-token`). The Bearer
//! identity IS the account. Missing/invalid token → 401 on every
//! API route.
//!
//! Errors: typed JSON `{error, code}` everywhere. Core
//! `DocsError`s map as: out-of-range class → 400, unsupported for
//! block kind → 422, invalid operation → 400.
//!
//! Persistence: `il-platform`'s JSON document store (the
//! pass/mail/drive-service approach) — one snapshot of every
//! document record (initial state, current state, full op log,
//! share grants, comments, suggestions), atomically rewritten per
//! mutation, so a restart restores the exact state within that
//! store's honesty limits — the same limits as its sibling services.

use il_docs_core::{
    accept_suggestion, apply, from_docx, propose_suggestion, reject_suggestion,
    view_with_suggestions, Block, Comment, CommentStore, DocHistory, DocsError, Document,
    DocxImportError, DocxImportWarning, Op, Reply, Run, Suggestion, SuggestionStore, ZipError,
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
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the docs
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
        for entry in std::env::var("IL_DOCS_SERVICE_TOKENS")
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

pub struct DocsConfig {
    pub auth: ServiceAuth,
}

impl DocsConfig {
    pub fn from_env() -> DocsConfig {
        DocsConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Sharing model (service-level ACL — see crate docs: NOT Pass/E2EE crypto)
// ---------------------------------------------------------------------------

/// The role a share grant confers on its grantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareRole {
    #[serde(alias = "Viewer")]
    Viewer,
    #[serde(alias = "Editor")]
    Editor,
}

/// One record-level share grant on one document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGrant {
    pub doc_id: String,
    pub grantee_account_id: String,
    pub role: ShareRole,
}

/// The caller's effective access to a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Owner,
    Editor,
    Viewer,
}

impl Access {
    fn as_str(&self) -> &'static str {
        match self {
            Access::Owner => "owner",
            Access::Editor => "editor",
            Access::Viewer => "viewer",
        }
    }
    fn can_write(&self) -> bool {
        matches!(self, Access::Owner | Access::Editor)
    }
}

fn effective_access(stored: &StoredDoc, caller: &str) -> Option<Access> {
    if stored.document.owner == caller {
        return Some(Access::Owner);
    }
    stored
        .shares
        .iter()
        .find(|g| g.grantee_account_id == caller)
        .map(|g| match g.role {
            ShareRole::Editor => Access::Editor,
            ShareRole::Viewer => Access::Viewer,
        })
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

/// One document record: the initial (empty) document, the current
/// document, the full op log that produced it, and its share grants.
/// Invariant: `document.version == ops.len()` — every logged op
/// advanced the revision by exactly one (enforced at apply time).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDoc {
    initial: Document,
    document: Document,
    ops: Vec<Op>,
    shares: Vec<ShareGrant>,
    /// Core comment model for this document (spec row X-3). Stored
    /// per document record, so comments persist and are isolated
    /// exactly like the document itself. `#[serde(default)]` keeps
    /// store files written before this field existed loadable.
    #[serde(default)]
    comments: CommentStore,
    /// Core suggestion model for this document (spec row X-3).
    #[serde(default)]
    suggestions: SuggestionStore,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// document id -> document record.
    docs: BTreeMap<String, StoredDoc>,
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
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn docs_error_response(err: &DocsError) -> Response {
    let (status, code) = match err {
        DocsError::BlockOutOfRange { .. } => (400, "block_out_of_range"),
        DocsError::CellOutOfRange { .. } => (400, "cell_out_of_range"),
        DocsError::RowOutOfRange { .. } => (400, "row_out_of_range"),
        DocsError::ColumnOutOfRange { .. } => (400, "column_out_of_range"),
        DocsError::OffsetOutOfRange { .. } => (400, "offset_out_of_range"),
        DocsError::RangeOutOfRange { .. } => (400, "range_out_of_range"),
        DocsError::VersionOutOfRange { .. } => (400, "version_out_of_range"),
        DocsError::InvalidOperation(_) => (400, "invalid_operation"),
        DocsError::UnsupportedForBlock => (422, "unsupported_for_block"),
        DocsError::UnsupportedUndo => (409, "unsupported_undo"),
        DocsError::CommentNotFound(_) => (404, "comment_not_found"),
        DocsError::SuggestionNotFound(_) => (404, "suggestion_not_found"),
        DocsError::SuggestionAlreadyResolved(_) => (409, "suggestion_already_resolved"),
        DocsError::SuggestionConflict(_) => (409, "suggestion_conflict"),
    };
    typed(status, code, err.to_string())
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn forbidden(message: &str) -> Response {
    typed(403, "forbidden", message)
}

/// Resolve the caller's access to `id`, or the response to send:
/// a document the caller holds no access to is a 404, exactly as
/// if it did not exist (per-account isolation by 404).
fn visible<'a>(
    data: &'a StoreData,
    caller: &str,
    id: &str,
) -> Result<(&'a StoredDoc, Access), Response> {
    let Some(stored) = data.docs.get(id) else {
        return Err(not_found("document"));
    };
    match effective_access(stored, caller) {
        Some(access) => Ok((stored, access)),
        None => Err(not_found("document")),
    }
}

// ---------------------------------------------------------------------------
// JSON views + request helpers
// ---------------------------------------------------------------------------

fn document_json(stored: &StoredDoc, access: Access) -> Value {
    let mut value = serde_json::to_value(&stored.document).unwrap();
    value["revision"] = json!(stored.document.version);
    value["access"] = json!(access.as_str());
    value
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(request: &Request, key: &str) -> Option<String> {
    request
        .query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
}

fn auth(config: &DocsConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

/// Stamp the submitting identity as an op's actor (lamport and payload
/// preserved). The core's `NoOp` carries no actor and passes through.
fn stamp_actor(op: Op, actor: &str) -> Op {
    match op {
        Op::InsertText { block, offset, text, lamport, .. } => {
            Op::InsertText { block, offset, text, actor: actor.to_string(), lamport }
        }
        Op::DeleteText { block, offset, len, lamport, .. } => {
            Op::DeleteText { block, offset, len, actor: actor.to_string(), lamport }
        }
        Op::InsertBlock { index, block, lamport, .. } => {
            Op::InsertBlock { index, block, actor: actor.to_string(), lamport }
        }
        Op::DeleteBlock { index, lamport, .. } => {
            Op::DeleteBlock { index, actor: actor.to_string(), lamport }
        }
        Op::FormatRange { block, start, end, attrs, lamport, .. } => {
            Op::FormatRange { block, start, end, attrs, actor: actor.to_string(), lamport }
        }
        Op::InsertCellText { block, row, col, offset, text, lamport, .. } => {
            Op::InsertCellText { block, row, col, offset, text, actor: actor.to_string(), lamport }
        }
        Op::DeleteCellText { block, row, col, offset, len, lamport, .. } => {
            Op::DeleteCellText { block, row, col, offset, len, actor: actor.to_string(), lamport }
        }
        Op::FormatCellRange { block, row, col, start, end, attrs, lamport, .. } => {
            Op::FormatCellRange { block, row, col, start, end, attrs, actor: actor.to_string(), lamport }
        }
        Op::InsertTableRow { block, row, cells, lamport, .. } => {
            Op::InsertTableRow { block, row, cells, actor: actor.to_string(), lamport }
        }
        Op::DeleteTableRow { block, row, lamport, .. } => {
            Op::DeleteTableRow { block, row, actor: actor.to_string(), lamport }
        }
        Op::InsertTableColumn { block, col, cells, lamport, .. } => {
            Op::InsertTableColumn { block, col, cells, actor: actor.to_string(), lamport }
        }
        Op::DeleteTableColumn { block, col, lamport, .. } => {
            Op::DeleteTableColumn { block, col, actor: actor.to_string(), lamport }
        }
        Op::NoOp => Op::NoOp,
    }
}

/// Apply ops to a trial document through the core, enforcing the
/// service invariant that every accepted op advances the revision
/// by exactly one. On error the trial is discarded by the caller.
fn apply_checked(doc: &mut Document, ops: &[Op]) -> Result<(), Response> {
    for op in ops {
        if matches!(op, Op::NoOp) {
            return Err(typed(
                400,
                "invalid_operation",
                "no_op is a transform artifact and cannot be submitted",
            ));
        }
        let before = doc.version;
        apply(doc, op).map_err(|e| docs_error_response(&e))?;
        if doc.version != before + 1 {
            return Err(typed(
                400,
                "invalid_operation",
                "operation does not change the document (empty edit)",
            ));
        }
    }
    Ok(())
}

/// Rebuild a core [`DocHistory`] from a stored record (initial
/// state + full op log) — the same replay the snapshot handler uses.
fn rebuild_history(stored: &StoredDoc) -> Result<DocHistory, Response> {
    let mut history = DocHistory::new(stored.initial.clone());
    for op in &stored.ops {
        if history.apply_op(op.clone()).is_err() {
            return Err(typed(500, "log_replay_failed", "stored op log does not replay"));
        }
    }
    Ok(history)
}

// ---------------------------------------------------------------------------
// Plain-text export (rendered from the core document model only)
// ---------------------------------------------------------------------------

fn runs_plain_text(runs: &[Run]) -> String {
    let mut out = String::new();
    for r in runs {
        out.push_str(&r.text);
        if let Some(url) = &r.link {
            out.push_str(&format!(" ({url})"));
        }
    }
    out
}

/// Render the document as plain text: blocks joined by a blank line,
/// output ending with exactly one newline. Formatting is dropped;
/// link targets are kept as `text (url)`.
fn to_plain_text(doc: &Document) -> String {
    let mut parts: Vec<String> = Vec::new();
    for b in &doc.blocks {
        parts.push(match b {
            Block::Paragraph { runs }
            | Block::Heading { runs, .. }
            | Block::Quote { runs } => runs_plain_text(runs),
            Block::Code { text } => text.clone(),
            Block::List { ordered, items } => {
                let mut lines = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    if *ordered {
                        lines.push(format!("{}. {}", i + 1, runs_plain_text(item)));
                    } else {
                        lines.push(format!("- {}", runs_plain_text(item)));
                    }
                }
                lines.join("\n")
            }
            Block::Table { rows } => {
                let mut lines = Vec::new();
                for row in rows {
                    let cells: Vec<String> =
                        row.iter().map(|cell| runs_plain_text(cell)).collect();
                    lines.push(cells.join(" | "));
                }
                lines.join("\n")
            }
            Block::Image { reference, alt, .. } => {
                if alt.is_empty() {
                    format!("[Image: {reference}]")
                } else {
                    format!("[Image: {alt} ({reference})]")
                }
            }
        });
    }
    let mut out = parts.join("\n\n");
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// Handlers: document lifecycle
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CreateDocumentRequest {
    #[serde(default)]
    id: Option<String>,
    title: String,
    /// Initial content as core blocks (applied as InsertBlock ops).
    #[serde(default)]
    blocks: Option<Vec<Block>>,
    /// Initial content as core ops (applied in order).
    #[serde(default)]
    ops: Option<Vec<Op>>,
    /// Initial content as one plain paragraph.
    #[serde(default)]
    initial_text: Option<String>,
}

fn create_document(shared: &Shared, config: &DocsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateDocumentRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.title.trim().is_empty() {
        return typed(400, "invalid_title", "title must not be empty");
    }
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let now = now_unix();
    let initial = Document::new(id.clone(), caller.clone(), req.title.clone(), now);
    let mut document = initial.clone();
    let mut log: Vec<Op> = Vec::new();

    // Initial content goes through the core as ops, in request order:
    // explicit ops first, then blocks appended at the (live) end,
    // then the plain-text paragraph. Each stage is applied to the
    // working document immediately so later indexes see it.
    if let Some(ops) = req.ops {
        let stamped: Vec<Op> = ops.iter().map(|op| stamp_actor(op.clone(), &caller)).collect();
        if let Err(resp) = apply_checked(&mut document, &stamped) {
            return resp;
        }
        log.extend(stamped);
    }
    if let Some(blocks) = req.blocks {
        for block in blocks {
            let op = Op::InsertBlock {
                index: document.blocks.len(),
                block,
                actor: caller.clone(),
                lamport: (log.len() + 1) as u64,
            };
            if let Err(resp) = apply_checked(&mut document, std::slice::from_ref(&op)) {
                return resp;
            }
            log.push(op);
        }
    }
    if let Some(text) = req.initial_text {
        if !text.is_empty() {
            let op = Op::InsertBlock {
                index: document.blocks.len(),
                block: Block::Paragraph { runs: vec![Run::plain(text)] },
                actor: caller.clone(),
                lamport: (log.len() + 1) as u64,
            };
            if let Err(resp) = apply_checked(&mut document, std::slice::from_ref(&op)) {
                return resp;
            }
            log.push(op);
        }
    }
    document.updated_at = now;

    let mut data = shared.data.lock().unwrap();
    if data.docs.contains_key(&id) {
        return typed(409, "document_exists", "a document with this id already exists");
    }
    let stored = StoredDoc {
        initial,
        document,
        ops: log,
        shares: Vec::new(),
        comments: CommentStore::new(),
        suggestions: SuggestionStore::new(),
    };
    let view = document_json(&stored, Access::Owner);
    data.docs.insert(id, stored);
    shared.persist(&data);
    Response::json(201, view)
}

fn get_document(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, id) {
        Ok((stored, access)) => Response::json(200, document_json(stored, access)),
        Err(resp) => resp,
    }
}

fn list_documents(shared: &Shared, config: &DocsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    // The caller's own documents plus documents shared with them;
    // anything else is invisible (never listed, never leaked).
    let mut documents: Vec<Value> = data
        .docs
        .values()
        .filter_map(|stored| {
            effective_access(stored, &caller).map(|access| document_json(stored, access))
        })
        .collect();
    documents.sort_by(|a, b| {
        a["id"].as_str().unwrap_or("").cmp(b["id"].as_str().unwrap_or(""))
    });
    Response::json(200, json!({ "documents": documents }))
}

fn delete_document(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if access != Access::Owner {
        return forbidden("only the document owner can delete it");
    }
    // Removal, not tombstone: il-docs-core defines no document
    // tombstone, so the record is dropped from the store entirely.
    data.docs.remove(id);
    shared.persist(&data);
    Response::json(200, json!({ "id": id, "deleted": "removed" }))
}

// ---------------------------------------------------------------------------
// Handlers: editing (op post) + sync feed + snapshots
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PostOpsRequest {
    base_revision: u64,
    #[serde(default)]
    op: Option<Op>,
    #[serde(default)]
    ops: Option<Vec<Op>>,
}

fn post_ops(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PostOpsRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut submitted: Vec<Op> = Vec::new();
    if let Some(op) = req.op {
        submitted.push(op);
    }
    if let Some(ops) = req.ops {
        submitted.extend(ops);
    }
    if submitted.is_empty() {
        return typed(400, "invalid_operation", "request carries no operation");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot post operations");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    let current = stored.document.version;
    if req.base_revision != current {
        // Stale (or future) base: typed conflict. The client rebases
        // by fetching the op log since its base and transforming its
        // op with the core's OT (transform_against_stream), then
        // retrying at the new base. The service never merges itself.
        return Response::json(
            409,
            json!({
                "error": format!(
                    "base revision {} does not match current revision {current}",
                    req.base_revision
                ),
                "code": "revision_conflict",
                "current_revision": current,
                "base_revision": req.base_revision,
            }),
        );
    }
    let stamped: Vec<Op> =
        submitted.iter().map(|op| stamp_actor(op.clone(), &caller)).collect();
    let mut trial = stored.document.clone();
    if let Err(resp) = apply_checked(&mut trial, &stamped) {
        return resp;
    }
    trial.updated_at = now_unix();
    let new_revision = trial.version;
    stored.document = trial;
    stored.ops.extend(stamped.iter().cloned());
    let applied: Vec<Value> = stamped.iter().map(|op| serde_json::to_value(op).unwrap()).collect();
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "id": id,
            "revision": new_revision,
            "version": new_revision,
            "applied": applied,
        }),
    )
}

fn get_ops(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let since: u64 = match query_param(request, "since")
        .or_else(|| query_param(request, "since_revision"))
    {
        Some(v) => match v.parse() {
            Ok(n) => n,
            Err(_) => return typed(400, "bad_request", "since must be a revision number"),
        },
        None => 0,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let current = stored.document.version;
    if since > current {
        return docs_error_response(&DocsError::VersionOutOfRange {
            version: since,
            log_len: stored.ops.len(),
        });
    }
    // The op at log index i produced revision i+1.
    let entries: Vec<Value> = stored
        .ops
        .iter()
        .enumerate()
        .skip(since as usize)
        .map(|(i, op)| json!({ "revision": (i + 1) as u64, "op": op }))
        .collect();
    let flat: Vec<Value> =
        stored.ops.iter().skip(since as usize).map(|op| serde_json::to_value(op).unwrap()).collect();
    Response::json(
        200,
        json!({
            "id": id,
            "since": since,
            "current_revision": current,
            "entries": entries,
            "ops": flat,
        }),
    )
}

fn get_snapshot(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    version: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let version: u64 = match version.parse() {
        Ok(n) => n,
        Err(_) => return typed(400, "bad_request", "version must be a revision number"),
    };
    let data = shared.data.lock().unwrap();
    let (stored, access) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    // Rebuild a core history from the stored initial state + log and
    // let the core replay to the requested revision.
    let mut history = match rebuild_history(stored) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    match history.snapshot_at(version) {
        Ok(doc) => {
            let mut value = serde_json::to_value(&doc).unwrap();
            value["revision"] = json!(doc.version);
            value["access"] = json!(access.as_str());
            Response::json(200, value)
        }
        Err(e) => docs_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: export
// ---------------------------------------------------------------------------

/// The OOXML word-processing content type a `.docx` body carries.
/// It travels as a field of the export envelope (see
/// [`export_document`]), because the transport body is the base64
/// envelope, not the package bytes themselves.
const DOCX_CONTENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

/// The PDF content type a `.pdf` body carries, in the same export
/// envelope as the docx one (see [`export_document`]).
const PDF_CONTENT_TYPE: &str = "application/pdf";

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (with padding), hand-rolled: this service's
/// dependency set has no base64 crate and none may be added. Used
/// only for the binary (docx / pdf) export envelopes below.
fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Standard base64 decoding, the encoder's strict inverse, for the
/// docx import envelope: the input must be a multiple of 4 in
/// length, carry `=` padding only as the final chunk's tail (at
/// most two), and contain no characters outside the alphabet.
/// Anything else is an error, never a best-effort decode.
fn base64_decode(text: &str) -> Result<Vec<u8>, ()> {
    fn value_of(c: u8) -> Result<u32, ()> {
        match c {
            b'A'..=b'Z' => Ok(u32::from(c - b'A')),
            b'a'..=b'z' => Ok(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(c - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(());
    }
    let chunk_count = bytes.len() / 4;
    let mut out = Vec::with_capacity(chunk_count * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 0 && (i + 1 != chunk_count || pad > 2 || chunk[..4 - pad].contains(&b'=')) {
            return Err(());
        }
        let mut n: u32 = 0;
        for (j, &c) in chunk.iter().enumerate() {
            n = (n << 6) | if j >= 4 - pad { 0 } else { value_of(c)? };
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

fn export_document(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    format_segment: Option<&str>,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let format = format_segment
        .map(|s| s.to_string())
        .or_else(|| query_param(request, "format"))
        .unwrap_or_else(|| "markdown".to_string());
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let doc = &stored.document;
    if format == "docx" {
        // Binary body over a text-only transport. `il-platform`'s
        // `Response` carries bodies as text (`String`), so the raw
        // package bytes cannot ride the response — the estate's
        // binary precedent is `il-drive-service`'s blob download,
        // which returns a JSON envelope `{..., size_bytes,
        // data_base64}` for exactly this reason. This route follows
        // it: the envelope's `data_base64` decodes to exactly the
        // core exporter's bytes (`il_docs_core::to_docx`), which is
        // byte-safe because base64 is ASCII and round-trips
        // byte-identically. The package's own content type is named
        // in the envelope's `content_type` field. ACL is the shared
        // export gate above (`visible`): a caller who can export
        // Markdown can export docx, Viewers included. Like the other
        // formats, this exports the CURRENT document — no
        // revision-pinned export exists for any format in this
        // service (snapshots are the separate `/versions/{n}` JSON
        // route), so docx has no pinned form either.
        let bytes = il_docs_core::to_docx(doc);
        return Response::json(
            200,
            json!({
                "id": id,
                "format": "docx",
                "content_type": DOCX_CONTENT_TYPE,
                "size_bytes": bytes.len(),
                "data_base64": base64_encode(&bytes),
            }),
        );
    }
    if format == "pdf" {
        // The same binary envelope as docx, for the same reason:
        // the transport body is text, so the core emitter's bytes
        // (`il_docs_core::to_pdf`) ride as base64 and decode
        // byte-identically. Same ACL (the shared `visible` export
        // gate above) and the same current-document rule as every
        // other format.
        let bytes = il_docs_core::to_pdf(doc);
        return Response::json(
            200,
            json!({
                "id": id,
                "format": "pdf",
                "content_type": PDF_CONTENT_TYPE,
                "size_bytes": bytes.len(),
                "data_base64": base64_encode(&bytes),
            }),
        );
    }
    let (content_type, body): (&'static str, String) = match format.as_str() {
        "text" | "txt" => ("text/plain; charset=utf-8", to_plain_text(doc)),
        "markdown" | "md" => ("text/markdown; charset=utf-8", il_docs_core::to_markdown(doc)),
        "html" => ("text/html; charset=utf-8", il_docs_core::to_html(doc)),
        other => {
            return typed(
                400,
                "unsupported_format",
                format!("export format '{other}' is not supported (text, markdown, html, docx, pdf)"),
            )
        }
    };
    Response { status: 200, content_type, body }
}

// ---------------------------------------------------------------------------
// Handlers: import (spec row X-7, Lane L-152)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ImportDocumentRequest {
    format: String,
    data_base64: String,
    /// The package carries no document id; the caller may name one
    /// (a fresh UUID is generated otherwise), exactly as on create.
    #[serde(default)]
    id: Option<String>,
    /// The package carries no title either; defaults to
    /// `Imported document` when absent or blank.
    #[serde(default)]
    title: Option<String>,
}

/// One import warning in the response JSON: the core warning's
/// stable code plus its message, verbatim (the calendar service's
/// import-report shape).
fn import_warning_json(warning: &DocxImportWarning) -> Value {
    json!({ "code": warning.code(), "message": warning.to_string() })
}

/// Map a core import refusal onto this service's typed errors. A
/// refusal always stores nothing (the handler returns before any
/// store mutation).
fn docx_import_error_response(err: &DocxImportError) -> Response {
    let (status, code) = match err {
        DocxImportError::Zip(ZipError::UnsupportedCompression { .. }) => {
            (422, "unsupported_compression")
        }
        // DEFLATE itself is supported (Lane L-155): a stream that
        // fails to inflate is a corrupt package, not an unsupported
        // one — 400-class, distinct from the 422 above.
        DocxImportError::Zip(ZipError::Inflate { .. }) => (400, "corrupt_deflate"),
        DocxImportError::Zip(ZipError::CrcMismatch { .. }) => (400, "zip_crc_mismatch"),
        DocxImportError::Zip(_) => (400, "invalid_zip"),
        DocxImportError::MissingDocumentXml => (400, "missing_document_xml"),
        DocxImportError::InvalidUtf8 { .. } => (400, "invalid_utf8"),
        DocxImportError::MalformedXml { .. } => (400, "malformed_xml"),
        DocxImportError::MalformedDocument(_) => (400, "malformed_document"),
        DocxImportError::UnsupportedConstruct { .. } => (422, "unsupported_construct"),
    };
    typed(status, code, err.to_string())
}

fn import_document(shared: &Shared, config: &DocsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ImportDocumentRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.format != "docx" {
        return typed(
            400,
            "unsupported_format",
            format!("import format '{}' is not supported (docx)", req.format),
        );
    }
    let bytes = match base64_decode(&req.data_base64) {
        Ok(b) => b,
        Err(()) => {
            return typed(400, "invalid_base64", "data_base64 is not valid standard base64")
        }
    };
    // The core importer is all-or-nothing: on a refusal nothing
    // below runs and nothing is stored.
    let imported = match from_docx(&bytes) {
        Ok(imported) => imported,
        Err(e) => return docx_import_error_response(&e),
    };
    let id = req
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let title = req
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Imported document".to_string());
    let now = now_unix();
    let initial = Document::new(id.clone(), caller.clone(), title, now);
    let mut document = initial.clone();
    // Imported blocks go through the core as InsertBlock ops, in
    // order, exactly as a create's initial blocks do — the op log
    // is complete from revision 0.
    let mut log: Vec<Op> = Vec::new();
    for block in imported.document.blocks {
        let op = Op::InsertBlock {
            index: document.blocks.len(),
            block,
            actor: caller.clone(),
            lamport: (log.len() + 1) as u64,
        };
        if let Err(resp) = apply_checked(&mut document, std::slice::from_ref(&op)) {
            return resp;
        }
        log.push(op);
    }
    document.updated_at = now;

    let mut data = shared.data.lock().unwrap();
    if data.docs.contains_key(&id) {
        return typed(409, "document_exists", "a document with this id already exists");
    }
    let stored = StoredDoc {
        initial,
        document,
        ops: log,
        shares: Vec::new(),
        comments: CommentStore::new(),
        suggestions: SuggestionStore::new(),
    };
    let mut view = document_json(&stored, Access::Owner);
    view["format"] = json!("docx");
    view["warnings"] =
        json!(imported.warnings.iter().map(import_warning_json).collect::<Vec<Value>>());
    data.docs.insert(id, stored);
    shared.persist(&data);
    Response::json(201, view)
}

// ---------------------------------------------------------------------------
// Handlers: comments + suggestions (spec row X-3)
//
// ACL, following the service's existing document roles:
// - Comments: any access holder (Owner, Editor, Viewer) may list,
//   create and reply — discussion is not a document write. Resolving
//   a comment is restricted to its author or a writer (Owner /
//   Editor). The core model is exposed faithfully, including its
//   documented limitation: the optional range is a best-effort
//   block-relative character range that is NOT re-anchored under
//   edits (the block anchor is the stable part); out-of-range ranges
//   are stored as given and consumers must clamp them.
// - Suggestions: proposing requires a writer role (Owner / Editor),
//   the same `can_write` gate as posting ops — a proposal is a
//   write-path action even though it never mutates the document.
//   Accept and reject likewise require Owner / Editor. There is no
//   separation-of-duties rule in this service's role model, so an
//   author who holds a writer role MAY accept or reject their own
//   suggestion (a single-owner document would otherwise be unable to
//   resolve its own proposals at all).
// - No access at all stays 404 isolation, exactly as everywhere else
//   in this service.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateCommentRequest {
    block: usize,
    #[serde(default)]
    range: Option<(usize, usize)>,
    text: String,
}

fn comment_json(comment: &Comment) -> Value {
    serde_json::to_value(comment).unwrap()
}

fn list_comments(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let comments: Vec<Value> =
        stored.comments.for_doc(id).iter().map(|c| comment_json(c)).collect();
    Response::json(200, json!({ "comments": comments }))
}

fn create_comment(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateCommentRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.text.trim().is_empty() {
        return typed(400, "invalid_comment", "comment text must not be empty");
    }
    if let Some((start, end)) = req.range {
        if start > end {
            return typed(400, "invalid_range", "range start must not exceed range end");
        }
    }
    let mut data = shared.data.lock().unwrap();
    let _access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    let stored = data.docs.get_mut(id).expect("document visible above");
    // The block anchor must name a real block; the optional range is
    // best-effort by the core's documented model and is not
    // range-checked against the block's current text (see header).
    if req.block >= stored.document.blocks.len() {
        return docs_error_response(&DocsError::BlockOutOfRange {
            block: req.block,
            blocks: stored.document.blocks.len(),
        });
    }
    let comment = Comment {
        id: uuid::Uuid::new_v4().to_string(),
        doc_id: id.to_string(),
        block: req.block,
        range: req.range,
        author: caller.clone(),
        text: req.text.clone(),
        at: now_unix(),
        resolved: false,
        replies: Vec::new(),
    };
    let body = comment_json(&comment);
    stored.comments.add(comment);
    shared.persist(&data);
    Response::json(201, body)
}

fn get_comment(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    cid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    match stored.comments.get(cid) {
        Some(comment) => Response::json(200, comment_json(comment)),
        None => docs_error_response(&DocsError::CommentNotFound(cid.to_string())),
    }
}

#[derive(Deserialize)]
struct ReplyRequest {
    text: String,
}

fn reply_comment(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    cid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ReplyRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.text.trim().is_empty() {
        return typed(400, "invalid_comment", "reply text must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let _access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    let stored = data.docs.get_mut(id).expect("document visible above");
    let reply = Reply { author: caller.clone(), text: req.text.clone(), at: now_unix() };
    if let Err(e) = stored.comments.reply(cid, reply) {
        return docs_error_response(&e);
    }
    let body = comment_json(stored.comments.get(cid).expect("comment replied above"));
    shared.persist(&data);
    Response::json(200, body)
}

fn resolve_comment(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    cid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    let stored = data.docs.get_mut(id).expect("document visible above");
    let Some(comment) = stored.comments.get(cid) else {
        return docs_error_response(&DocsError::CommentNotFound(cid.to_string()));
    };
    // Only the comment's author or a writer (Owner / Editor) may
    // resolve it; a Viewer who did not write it may not.
    if comment.author != caller && !access.can_write() {
        return forbidden("only the comment author or a document writer can resolve it");
    }
    if let Err(e) = stored.comments.resolve(cid) {
        return docs_error_response(&e);
    }
    let body = comment_json(stored.comments.get(cid).expect("comment resolved above"));
    shared.persist(&data);
    Response::json(200, body)
}

#[derive(Deserialize)]
struct ProposeSuggestionRequest {
    /// Revision the proposed ops were written against; defaults to
    /// the document's current revision.
    #[serde(default)]
    base_revision: Option<u64>,
    #[serde(default)]
    op: Option<Op>,
    #[serde(default)]
    ops: Option<Vec<Op>>,
}

fn suggestion_json(suggestion: &Suggestion) -> Value {
    serde_json::to_value(suggestion).unwrap()
}

fn propose_suggestion_handler(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ProposeSuggestionRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut submitted: Vec<Op> = Vec::new();
    if let Some(op) = req.op {
        submitted.push(op);
    }
    if let Some(ops) = req.ops {
        submitted.extend(ops);
    }
    if submitted.is_empty() {
        return typed(400, "invalid_operation", "request carries no operation");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot propose suggestions");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    let history = match rebuild_history(stored) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    // The proposer is stamped as the ops' actor server-side, exactly
    // as on the direct op-post path; the core validates the proposal
    // against the base revision and stores it WITHOUT mutating the
    // document (the history here is a throwaway rebuild).
    let stamped: Vec<Op> =
        submitted.iter().map(|op| stamp_actor(op.clone(), &caller)).collect();
    let suggestion = Suggestion::new(
        uuid::Uuid::new_v4().to_string(),
        id.to_string(),
        caller.clone(),
        req.base_revision.unwrap_or(stored.document.version),
        stamped,
        now_unix(),
    );
    let sid = match propose_suggestion(&history, &mut stored.suggestions, suggestion) {
        Ok(sid) => sid,
        Err(e) => return docs_error_response(&e),
    };
    let body = suggestion_json(stored.suggestions.get(&sid).expect("suggestion stored above"));
    shared.persist(&data);
    Response::json(201, body)
}

fn list_suggestions(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let suggestions: Vec<Value> =
        stored.suggestions.for_doc(id).iter().map(|s| suggestion_json(s)).collect();
    Response::json(200, json!({ "suggestions": suggestions }))
}

fn get_suggestion(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    sid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    match stored.suggestions.get(sid) {
        Some(suggestion) => Response::json(200, suggestion_json(suggestion)),
        None => docs_error_response(&DocsError::SuggestionNotFound(sid.to_string())),
    }
}

fn accept_suggestion_handler(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    sid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot accept suggestions");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    let mut history = match rebuild_history(stored) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let now = now_unix();
    match accept_suggestion(&mut history, &mut stored.suggestions, sid, &caller, now) {
        Ok(applied) => {
            // The accept went through the core history, so the
            // stored document + op log are exactly the history's:
            // the accepted ops are ordinary logged ops now.
            stored.document = history.document().clone();
            stored.document.updated_at = now;
            stored.ops = history.log();
            let revision = stored.document.version;
            let body = json!({
                "suggestion": stored
                    .suggestions
                    .get(sid)
                    .map(|s| suggestion_json(s))
                    .unwrap_or(Value::Null),
                "applied": applied
                    .iter()
                    .map(|op| serde_json::to_value(op).unwrap())
                    .collect::<Vec<_>>(),
                "revision": revision,
            });
            shared.persist(&data);
            Response::json(200, body)
        }
        Err(e) => {
            // A conflict still changed state (the suggestion is now
            // Conflicted in the core store) — persist before answering
            // so the outcome survives a restart like everything else.
            if matches!(e, DocsError::SuggestionConflict(_)) {
                shared.persist(&data);
            }
            docs_error_response(&e)
        }
    }
}

fn reject_suggestion_handler(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    sid: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot reject suggestions");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    if let Err(e) = reject_suggestion(&mut stored.suggestions, sid, &caller, now_unix()) {
        return docs_error_response(&e);
    }
    let body = suggestion_json(stored.suggestions.get(sid).expect("suggestion rejected above"));
    shared.persist(&data);
    Response::json(200, body)
}

fn suggested_view(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, _) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let history = match rebuild_history(stored) {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let view = view_with_suggestions(&history, &stored.suggestions);
    Response::json(200, serde_json::to_value(&view).unwrap())
}

// ---------------------------------------------------------------------------
// Handlers: sharing (owner-managed record-level ACL)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateShareRequest {
    grantee_account_id: String,
    role: ShareRole,
}

fn create_share(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateShareRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.grantee_account_id.trim().is_empty() {
        return typed(400, "invalid_grant", "grantee_account_id must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if access != Access::Owner {
        return forbidden("only the document owner can manage shares");
    }
    if req.grantee_account_id == caller {
        return typed(400, "invalid_grant", "the owner already has full access");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    let grant = ShareGrant {
        doc_id: id.to_string(),
        grantee_account_id: req.grantee_account_id.clone(),
        role: req.role,
    };
    let (status, body) =
        match stored.shares.iter_mut().find(|g| g.grantee_account_id == req.grantee_account_id) {
            Some(existing) => {
                existing.role = req.role;
                (200, serde_json::to_value(&grant).unwrap())
            }
            None => {
                stored.shares.push(grant.clone());
                (201, serde_json::to_value(&grant).unwrap())
            }
        };
    shared.persist(&data);
    Response::json(status, body)
}

fn list_shares(shared: &Shared, config: &DocsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let (stored, access) = match visible(&data, &caller, id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if access != Access::Owner {
        return forbidden("only the document owner can manage shares");
    }
    Response::json(200, json!({ "shares": serde_json::to_value(&stored.shares).unwrap() }))
}

fn delete_share(
    shared: &Shared,
    config: &DocsConfig,
    request: &Request,
    id: &str,
    grantee: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let grantee = url_decode(grantee);
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if access != Access::Owner {
        return forbidden("only the document owner can manage shares");
    }
    let stored = data.docs.get_mut(id).expect("document visible above");
    let before = stored.shares.len();
    stored.shares.retain(|g| g.grantee_account_id != grantee);
    if stored.shares.len() == before {
        return typed(404, "share_not_found", "no share grant for that account");
    }
    shared.persist(&data);
    Response::json(200, json!({ "doc_id": id, "grantee_account_id": grantee, "revoked": true }))
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Docs</title></head>
<body>
<h1>Interstitium Docs</h1>
<p>Account-scoped collaborative document service over the
Interstitium docs core: OT operation log, version snapshots,
text/markdown/html/docx export, docx import and record-level sharing.
An Interstitium Labs product.</p>
<p>Sharing here is a service-level ACL between suite accounts;
document content is not end-to-end encrypted at this phase
(spec row X-9 phase note).</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &DocsConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-docs-service", "Interstitium Docs", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "documents"]) => list_documents(shared, config, request),
        ("POST", ["api", "v1", "documents"]) => create_document(shared, config, request),
        ("POST", ["api", "v1", "documents", "import"]) => {
            import_document(shared, config, request)
        }
        ("GET", ["api", "v1", "documents", id]) => get_document(shared, config, request, id),
        ("DELETE", ["api", "v1", "documents", id]) => {
            delete_document(shared, config, request, id)
        }
        ("POST", ["api", "v1", "documents", id, "ops"]) => post_ops(shared, config, request, id),
        ("GET", ["api", "v1", "documents", id, "ops"]) => get_ops(shared, config, request, id),
        ("GET", ["api", "v1", "documents", id, "versions", version]) => {
            get_snapshot(shared, config, request, id, version)
        }
        ("GET", ["api", "v1", "documents", id, "export"]) => {
            export_document(shared, config, request, id, None)
        }
        ("GET", ["api", "v1", "documents", id, "export", format]) => {
            export_document(shared, config, request, id, Some(format))
        }
        ("GET", ["api", "v1", "documents", id, "comments"]) => {
            list_comments(shared, config, request, id)
        }
        ("POST", ["api", "v1", "documents", id, "comments"]) => {
            create_comment(shared, config, request, id)
        }
        ("GET", ["api", "v1", "documents", id, "comments", cid]) => {
            get_comment(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "documents", id, "comments", cid, "replies"]) => {
            reply_comment(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "documents", id, "comments", cid, "resolve"]) => {
            resolve_comment(shared, config, request, id, cid)
        }
        ("GET", ["api", "v1", "documents", id, "suggestions"]) => {
            list_suggestions(shared, config, request, id)
        }
        ("POST", ["api", "v1", "documents", id, "suggestions"]) => {
            propose_suggestion_handler(shared, config, request, id)
        }
        ("GET", ["api", "v1", "documents", id, "suggestions", sid]) => {
            get_suggestion(shared, config, request, id, sid)
        }
        ("POST", ["api", "v1", "documents", id, "suggestions", sid, "accept"]) => {
            accept_suggestion_handler(shared, config, request, id, sid)
        }
        ("POST", ["api", "v1", "documents", id, "suggestions", sid, "reject"]) => {
            reject_suggestion_handler(shared, config, request, id, sid)
        }
        ("GET", ["api", "v1", "documents", id, "suggested-view"]) => {
            suggested_view(shared, config, request, id)
        }
        ("GET", ["api", "v1", "documents", id, "shares"]) => {
            list_shares(shared, config, request, id)
        }
        ("POST", ["api", "v1", "documents", id, "shares"]) => {
            create_share(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "documents", id, "shares", grantee]) => {
            delete_share(shared, config, request, id, grantee)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: DocsConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Docs", "il-docs-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_doc() -> Document {
        let mut doc = Document::new("d1", "owner-1", "Sample", 1_700_000_000);
        doc.blocks = vec![
            Block::Heading { level: 2, runs: vec![Run::plain("Head")] },
            Block::Paragraph {
                runs: vec![
                    Run::plain("see "),
                    Run {
                        text: "docs".into(),
                        link: Some("https://example.com".into()),
                        ..Run::plain("")
                    },
                ],
            },
            Block::List {
                ordered: true,
                items: vec![vec![Run::plain("first")], vec![Run::plain("second")]],
            },
            Block::Code { text: "let x = 1;".into() },
            Block::Quote { runs: vec![Run::plain("quoted")] },
        ];
        doc
    }

    #[test]
    fn plain_text_renders_only_core_constructs() {
        let text = to_plain_text(&sample_doc());
        assert_eq!(
            text,
            "Head\n\nsee docs (https://example.com)\n\n1. first\n2. second\n\nlet x = 1;\n\nquoted\n"
        );
    }

    #[test]
    fn plain_text_renders_table_and_image() {
        let mut doc = Document::new("d2", "owner-1", "X1", 1_700_000_000);
        doc.blocks = vec![
            Block::Table {
                rows: vec![
                    vec![vec![Run::plain("Name")], vec![Run::plain("Score")]],
                    vec![vec![Run::plain("Ann")], vec![Run::plain("10")]],
                ],
            },
            Block::Image {
                reference: "blob:9".into(),
                alt: "nine".into(),
                width: None,
                height: None,
            },
            Block::Image {
                reference: "blob:10".into(),
                alt: String::new(),
                width: None,
                height: None,
            },
        ];
        assert_eq!(
            to_plain_text(&doc),
            "Name | Score\nAnn | 10\n\n[Image: nine (blob:9)]\n\n[Image: blob:10]\n"
        );
    }

    #[test]
    fn base64_encode_known_vectors() {
        // RFC 4648 test vectors, plus a binary triple exercising the
        // '+' and '/' alphabet tail.
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(&[0x00, 0xff, 0xfe]), "AP/+");
    }

    #[test]
    fn base64_decode_inverts_encode_and_rejects_garbage() {
        // RFC 4648 vectors, decoded.
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(base64_decode("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("AP/+").unwrap(), vec![0x00, 0xff, 0xfe]);
        // Round-trip over binary data through the service encoder.
        let binary: Vec<u8> = (0u8..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&binary)).unwrap(), binary);
        // Garbage is an error, never a best-effort decode: bad
        // length, bad alphabet, misplaced or excess padding,
        // embedded whitespace.
        for bad in ["Zg=", "Zg===", "Z===", "====", "Zm9v Yg==", "Zm9vYg==\n", "Zm$v", "Zg==Zg=="] {
            assert_eq!(base64_decode(bad), Err(()), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn stamp_actor_rewrites_actor_preserving_payload() {
        let op = Op::InsertText {
            block: 0,
            offset: 3,
            text: "x".into(),
            actor: "mallory".into(),
            lamport: 7,
        };
        match stamp_actor(op, "alice") {
            Op::InsertText { actor, lamport, offset, text, .. } => {
                assert_eq!(actor, "alice");
                assert_eq!(lamport, 7);
                assert_eq!(offset, 3);
                assert_eq!(text, "x");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(stamp_actor(Op::NoOp, "alice"), Op::NoOp);
    }

    #[test]
    fn stamp_actor_rewrites_table_ops_preserving_payload() {
        let op = Op::InsertCellText {
            block: 1,
            row: 2,
            col: 0,
            offset: 3,
            text: "x".into(),
            actor: "mallory".into(),
            lamport: 7,
        };
        match stamp_actor(op, "alice") {
            Op::InsertCellText { actor, lamport, row, offset, .. } => {
                assert_eq!(actor, "alice");
                assert_eq!(lamport, 7);
                assert_eq!(row, 2);
                assert_eq!(offset, 3);
            }
            other => panic!("unexpected {other:?}"),
        }
        let op = Op::InsertTableRow {
            block: 1,
            row: 1,
            cells: vec![vec![Run::plain("c")]],
            actor: "mallory".into(),
            lamport: 3,
        };
        match stamp_actor(op, "alice") {
            Op::InsertTableRow { actor, cells, .. } => {
                assert_eq!(actor, "alice");
                assert_eq!(cells[0][0].text, "c");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
