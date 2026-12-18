//! `il-mail-portal` — Interstitium Mail portal: the account-scoped
//! mailbox service layer over `il-mail-core` (spec §2.1; the portal
//! rows M-21/M-22 map to this service in the program record — see the
//! lane report for the strict per-row accounting of what this API
//! does and does not claim).
//!
//! Implemented in this slice (Prism acceleration lane L-19, 2026-11-17):
//!
//! - **Folders** — `GET /api/v1/folders`: the caller's folders (the
//!   seven core system folders plus any custom folders) each with
//!   `message_count`, `unread_count` (from core flags) and
//!   `size_bytes` (core accounting).
//! - **Messages by folder** — `GET /api/v1/messages?folder_id=…` and
//!   `GET /api/v1/folders/{id}/messages`: paged (`limit`/`offset`,
//!   limit default 50, max 200), deterministic order (date descending,
//!   internal id ascending — the core search ordering).
//! - **Message read** — `GET /api/v1/messages/{id}` returns the full
//!   message plus its core `etag`; a request whose `If-None-Match`
//!   matches that ETag gets `304` with an empty body.
//! - **Threads** — `GET /api/v1/threads` lists core thread summaries;
//!   `GET /api/v1/threads/{message_id}` is the thread view: the thread
//!   containing that message, with its messages in core thread order
//!   (date ascending). (The path segment is a member message id —
//!   core thread ids are RFC 5322 header values / `subject:` strings,
//!   neither of which is a safe URL segment.)
//! - **Search** — `GET /api/v1/search` over the core query model:
//!   `q` terms (AND) plus `folder_id`, `label_id`, `has_attachment`,
//!   `unread_only`, `date_from`, `date_to` filters, paged like above.
//! - **Mutations** — move message (any folder the account owns; system
//!   folder immutability in the core is about folder *definitions* —
//!   messages move freely), set flags (read/starred/answered, partial
//!   updates merge), label create/list + add/remove on a message,
//!   create draft, ETag-guarded draft update (`If-Match` required:
//!   missing → 400 `etag_required`, stale → 412 `etag_mismatch`),
//!   queue draft for send, delete (first delete moves to Trash; a
//!   delete of a message already in Trash is permanent).
//! - **Protected messages (M-21/M-22 slice, 2026-11-28)** — a sender
//!   creates a password-protected message for an external recipient:
//!   the subject+body payload is sealed with AES-256-GCM under a key
//!   derived from the recipient password via Argon2id (`il-crypto`;
//!   per-message random salt, KDF params stored with the record, the
//!   password itself never stored). The unauthenticated portal surface
//!   (`GET /portal/{id}`) exposes metadata only — never subject, body
//!   or ciphertext. `POST /portal/{id}/open` with the correct password
//!   returns the decrypted payload; a wrong password is a typed 401
//!   and decrypts nothing. An optional expiry makes the message
//!   self-destructing (M-22): once `expires_at` passes, open/reply
//!   return a typed 410 and the record is purged on access, and list
//!   views purge expired records too. The recipient can reply through
//!   the portal (the reply is sealed under the same derived key); the
//!   sender reads replies by presenting the password again, because
//!   the service holds no key that can open them. The sender may
//!   revoke a message at any time. NOT built: delivering the portal
//!   link to the recipient (no mail transport exists in this service
//!   — the sender receives the portal path and conveys it out of
//!   band), and internal (account-to-account) expiring mail, which
//!   rides the mail transport remainder.
//! - **Send honesty** — there is NO SMTP/IMAP/JMAP in this service and
//!   no transport actor exists in this lane. Queueing a draft runs
//!   the core state machine only as far as `Queued` (in Outbox). The
//!   API offers no transition to `Sent`: `mark_sent`/`mark_failed`
//!   belong to the future transport (`il-mail-jobs` / substrate),
//!   which is a named remainder, not something faked here.
//!
//! Auth: Bearer tokens, the suite pattern (as `il-drive-service`) —
//! validated against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against configured
//! token→identity pairs (`IL_MAIL_PORTAL_TOKENS`, comma-separated
//! `token=identity` entries; a bare token maps to `service-token`).
//! The Bearer identity IS the account: every lookup happens inside
//! that account's own core `Mailbox`, so another account's folders,
//! labels and messages are indistinguishable from nonexistent —
//! 404, never 403 (tenant/account isolation by 404). Missing/invalid
//! token → 401 on every API route.
//!
//! Errors: typed JSON `{error, code}` everywhere (auth failures
//! included). Core `MailError`s map as: not-found class → 404,
//! invalid name / message-id → 400, name/system/folder-state and
//! illegal send transitions → 409, send validation (no recipient,
//! missing from, Q-3 recipient cap) → 422.
//!
//! Persistence: `il-platform`'s JSON document store (the
//! pass/drive-service approach) — one snapshot of every account's
//! core `Mailbox`, atomically rewritten per mutation. The core
//! `Mailbox` is fully serializable with stable ids (system folders
//! carry well-known ids, messages/labels keep theirs), so a restart
//! restores the exact state — no id re-minting, unlike the drive
//! service's replay rebuild.

use il_mail_core::{
    Attachment, FolderId, LabelId, MailError, Mailbox, Message, MessageFlags, MessageId,
    SearchQuery, SendStatus, SystemFolder,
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
        for entry in std::env::var("IL_MAIL_PORTAL_TOKENS")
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
/// (same mechanism as `il-pass-service` / `il-drive-service`).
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

pub struct MailConfig {
    pub auth: ServiceAuth,
}

impl MailConfig {
    pub fn from_env() -> MailConfig {
        MailConfig {
            auth: ServiceAuth::from_env(),
        }
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// account identity id -> that account's core mailbox.
    accounts: BTreeMap<String, Mailbox>,
    /// protected-message id -> sealed protected message (M-21/M-22).
    #[serde(default)]
    protected: BTreeMap<String, ProtectedRecord>,
}

/// One password-protected message (M-21) with optional expiry (M-22).
/// Only ciphertext is stored: the payload (subject + body) is sealed
/// under an Argon2id key derived from the recipient password.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProtectedRecord {
    id: String,
    sender: String,
    recipient: String,
    created_at: i64,
    expires_at: Option<i64>,
    salt_hex: String,
    kdf: il_crypto::KdfParams,
    ciphertext_hex: String,
    #[serde(default)]
    replies: Vec<ProtectedReply>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProtectedReply {
    id: String,
    created_at: i64,
    ciphertext_hex: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn protected_aad(id: &str) -> Vec<u8> {
    format!("il-mail-portal/protected/v1:{id}").into_bytes()
}

fn protected_meta(record: &ProtectedRecord, now: i64) -> Value {
    json!({
        "id": record.id,
        "sender": record.sender,
        "recipient": record.recipient,
        "created_at": record.created_at,
        "expires_at": record.expires_at,
        "expired": record.expires_at.map(|e| now >= e).unwrap_or(false),
        "reply_count": record.replies.len(),
        "portal_path": format!("/portal/{}", record.id),
        "encryption": "argon2id+aes-256-gcm",
        "delivery_state": "not_delivered_link_returned_to_sender",
    })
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

/// Get the caller's mailbox, creating it (with the core's system
/// folders) on first sight of the account. Caller holds the data lock.
fn mailbox_for<'a>(data: &'a mut StoreData, account: &str) -> &'a mut Mailbox {
    data.accounts
        .entry(account.to_string())
        .or_insert_with(|| Mailbox::new(account.to_string()))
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

// ---------------------------------------------------------------------------
// JSON views + request helpers
// ---------------------------------------------------------------------------

fn message_json(message: &Message) -> Value {
    let mut value = serde_json::to_value(message).unwrap();
    value["etag"] = json!(message.etag());
    value
}

fn folder_json(mailbox: &Mailbox, folder: &il_mail_core::Folder) -> Value {
    let mut value = serde_json::to_value(folder).unwrap();
    let in_folder: Vec<&Message> = mailbox
        .messages
        .iter()
        .filter(|m| m.folder_id == folder.id)
        .collect();
    value["message_count"] = json!(in_folder.len());
    value["unread_count"] = json!(in_folder.iter().filter(|m| !m.flags.read).count());
    value["size_bytes"] = json!(mailbox.folder_size(&folder.id));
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

/// (limit, offset): limit default 50, clamped to 1..=200; offset >= 0.
fn paging(request: &Request) -> (usize, usize) {
    let limit = query_param(request, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let offset = query_param(request, "offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    (limit, offset)
}

fn page<T>(items: &[T], limit: usize, offset: usize) -> &[T] {
    if offset >= items.len() {
        &[]
    } else {
        &items[offset..usize::min(items.len(), offset + limit)]
    }
}

fn auth(config: &MailConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

// ---------------------------------------------------------------------------
// Message input (store-a-message + draft create/update payloads)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct MessageInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    label_ids: Vec<String>,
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
            _ => format!("<{}@il-mail-portal>", uuid::Uuid::new_v4().simple()),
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
            label_ids: self.label_ids.into_iter().map(LabelId).collect(),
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

// ---------------------------------------------------------------------------
// Handlers: folders / labels
// ---------------------------------------------------------------------------

fn list_folders(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let folders: Vec<Value> = mailbox
        .folders
        .clone()
        .iter()
        .map(|f| folder_json(mailbox, f))
        .collect();
    Response::json(200, json!({ "folders": folders }))
}

fn list_folder_messages(
    shared: &Shared,
    config: &MailConfig,
    request: &Request,
    folder_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (limit, offset) = paging(request);
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let fid = FolderId(folder_id.to_string());
    if mailbox.folder(&fid).is_none() {
        return typed(404, "folder_not_found", MailError::FolderNotFound.to_string());
    }
    // Deterministic order: date desc, internal id asc (core search order).
    let mut messages: Vec<Message> = mailbox
        .messages
        .iter()
        .filter(|m| m.folder_id == fid)
        .cloned()
        .collect();
    messages.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.id.as_str().cmp(b.id.as_str())));
    let total = messages.len();
    let items: Vec<Value> = page(&messages, limit, offset)
        .iter()
        .map(message_json)
        .collect();
    Response::json(
        200,
        json!({ "messages": items, "total": total, "limit": limit, "offset": offset }),
    )
}

fn list_labels(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    Response::json(200, json!({ "labels": serde_json::to_value(&mailbox.labels).unwrap() }))
}

#[derive(Deserialize)]
struct CreateLabelRequest {
    name: String,
}

fn create_label(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateLabelRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    match mailbox.create_label(&req.name) {
        Ok(id) => {
            let label = mailbox.label(&id).unwrap().clone();
            shared.persist(&data);
            Response::json(201, serde_json::to_value(label).unwrap())
        }
        Err(e) => mail_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: messages
// ---------------------------------------------------------------------------

fn create_message(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    // Store a message in the caller's mailbox (the ingest seam a
    // transport/substrate actor or a client import drives; in this
    // lane it is also how received mail is seeded in tests).
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let input: MessageInput = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let inbox = mailbox.system_folder(SystemFolder::Inbox);
    let message = input.into_message(inbox, now_unix());
    match mailbox.add_message(message) {
        Ok(id) => {
            let stored = mailbox.message(&id).unwrap().clone();
            shared.persist(&data);
            Response::json(201, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

fn get_message(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let Some(message) = mailbox.message(&MessageId(id.to_string())).cloned() else {
        return not_found("message");
    };
    // Conditional read: If-None-Match against the core ETag -> 304.
    if let Some(candidate) = request.header("if-none-match") {
        let candidate = candidate.trim().trim_start_matches("W/").trim_matches('"');
        if candidate == message.etag() {
            return Response {
                status: 304,
                content_type: "application/json",
                body: String::new(),
            };
        }
    }
    Response::json(200, message_json(&message))
}

fn list_messages(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    // GET /api/v1/messages?folder_id=… (folder filter optional).
    match query_param(request, "folder_id") {
        Some(fid) => list_folder_messages(shared, config, request, &fid),
        None => {
            let caller = match auth(config, request) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let (limit, offset) = paging(request);
            let mut data = shared.data.lock().unwrap();
            let mailbox = mailbox_for(&mut data, &caller);
            let mut messages = mailbox.messages.clone();
            messages
                .sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.id.as_str().cmp(b.id.as_str())));
            let total = messages.len();
            let items: Vec<Value> =
                page(&messages, limit, offset).iter().map(message_json).collect();
            Response::json(
                200,
                json!({ "messages": items, "total": total, "limit": limit, "offset": offset }),
            )
        }
    }
}

#[derive(Deserialize)]
struct MoveRequest {
    folder_id: String,
}

fn move_message(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: MoveRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    if mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    match mailbox.move_message(&mid, &FolderId(req.folder_id)) {
        Ok(()) => {
            let stored = mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

#[derive(Deserialize)]
struct FlagsRequest {
    #[serde(default)]
    read: Option<bool>,
    #[serde(default)]
    starred: Option<bool>,
    #[serde(default)]
    answered: Option<bool>,
}

fn set_flags(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: FlagsRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    let Some(current) = mailbox.message(&mid).map(|m| m.flags) else {
        return not_found("message");
    };
    // Partial update: unspecified flags keep their current values.
    let flags = MessageFlags {
        read: req.read.unwrap_or(current.read),
        starred: req.starred.unwrap_or(current.starred),
        answered: req.answered.unwrap_or(current.answered),
    };
    match mailbox.set_flags(&mid, flags) {
        Ok(()) => {
            let stored = mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

#[derive(Deserialize)]
struct LabelRequest {
    label_id: String,
}

fn add_label(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: LabelRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    if mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    match mailbox.apply_label(&mid, &LabelId(req.label_id)) {
        Ok(()) => {
            let stored = mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

fn remove_label(
    shared: &Shared,
    config: &MailConfig,
    request: &Request,
    id: &str,
    label_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    if mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    if mailbox.label(&LabelId(label_id.to_string())).is_none() {
        return typed(404, "label_not_found", MailError::LabelNotFound.to_string());
    }
    match mailbox.remove_label(&mid, &LabelId(label_id.to_string())) {
        Ok(()) => {
            let stored = mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

fn delete_message(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    let trash = mailbox.system_folder(SystemFolder::Trash);
    let Some(current_folder) = mailbox.message(&mid).map(|m| m.folder_id.clone()) else {
        return not_found("message");
    };
    if current_folder == trash {
        // Permanent delete: the core has no message-delete primitive
        // (its model is folder moves); the service removes the record
        // from the account's mailbox — Trash only, enforced above.
        mailbox.messages.retain(|m| m.id != mid);
        shared.persist(&data);
        Response::json(200, json!({ "id": id, "deleted": "permanent" }))
    } else {
        match mailbox.move_message(&mid, &trash) {
            Ok(()) => {
                let stored = mailbox.message(&mid).unwrap().clone();
                shared.persist(&data);
                Response::json(
                    200,
                    json!({ "id": id, "deleted": "trashed", "message": message_json(&stored) }),
                )
            }
            Err(e) => mail_error_response(&e),
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers: threads + search
// ---------------------------------------------------------------------------

fn list_threads(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let threads: Vec<Value> = mailbox
        .threads()
        .iter()
        .map(|t| {
            json!({
                "id": t.id,
                "message_ids": t.message_ids.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
                "summary": serde_json::to_value(&t.summary).unwrap(),
            })
        })
        .collect();
    Response::json(200, json!({ "threads": threads }))
}

fn thread_view(
    shared: &Shared,
    config: &MailConfig,
    request: &Request,
    message_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(message_id.to_string());
    if mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    let threads = mailbox.threads();
    let Some(thread) = threads.iter().find(|t| t.message_ids.contains(&mid)) else {
        return not_found("thread");
    };
    // Core thread order (date ascending) for the full messages.
    let messages: Vec<Value> = thread
        .message_ids
        .iter()
        .filter_map(|i| mailbox.message(i))
        .map(message_json)
        .collect();
    Response::json(
        200,
        json!({
            "id": thread.id,
            "summary": serde_json::to_value(&thread.summary).unwrap(),
            "messages": messages,
        }),
    )
}

fn search(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (limit, offset) = paging(request);
    let query = SearchQuery {
        text: query_param(request, "q").unwrap_or_default(),
        folder_id: query_param(request, "folder_id").map(FolderId),
        label_id: query_param(request, "label_id").map(LabelId),
        has_attachment: query_param(request, "has_attachment")
            .map(|v| v == "true" || v == "1"),
        unread_only: query_param(request, "unread_only")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false),
        date_from: query_param(request, "date_from").and_then(|v| v.parse().ok()),
        date_to: query_param(request, "date_to").and_then(|v| v.parse().ok()),
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    // Validate referenced folder/label inside this account (404 class).
    if let Some(fid) = &query.folder_id {
        if mailbox.folder(fid).is_none() {
            return typed(404, "folder_not_found", MailError::FolderNotFound.to_string());
        }
    }
    if let Some(lid) = &query.label_id {
        if mailbox.label(lid).is_none() {
            return typed(404, "label_not_found", MailError::LabelNotFound.to_string());
        }
    }
    let hits = mailbox.search(&query);
    let total = hits.len();
    let items: Vec<Value> = page(&hits, limit, offset).iter().map(message_json).collect();
    Response::json(
        200,
        json!({ "messages": items, "total": total, "limit": limit, "offset": offset }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: drafts + queue
// ---------------------------------------------------------------------------

fn create_draft(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let input: MessageInput = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let drafts = mailbox.system_folder(SystemFolder::Drafts);
    let message = input.into_message(drafts, now_unix());
    match mailbox.create_draft(message) {
        Ok(id) => {
            let stored = mailbox.message(&id).unwrap().clone();
            shared.persist(&data);
            Response::json(201, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

#[derive(Deserialize, Default)]
struct DraftUpdate {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    cc: Option<Vec<String>>,
    #[serde(default)]
    bcc: Option<Vec<String>>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    body_html: Option<Option<String>>,
    #[serde(default)]
    date: Option<i64>,
    #[serde(default)]
    attachments: Option<Vec<Attachment>>,
    #[serde(default)]
    label_ids: Option<Vec<String>>,
}

fn update_draft(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // ETag-guarded: If-Match is required and must equal the current
    // core ETag of the draft.
    let Some(if_match) = request.header("if-match") else {
        return typed(
            400,
            "etag_required",
            "draft updates require an If-Match header carrying the current etag",
        );
    };
    let if_match = if_match.trim().trim_start_matches("W/").trim_matches('"').to_string();
    let req: DraftUpdate = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    let drafts = mailbox.system_folder(SystemFolder::Drafts);
    let Some(current) = mailbox.message(&mid).cloned() else {
        return not_found("message");
    };
    if current.send_status != SendStatus::Draft || current.folder_id != drafts {
        return typed(409, "not_a_draft", "only a draft in Drafts can be updated");
    }
    if if_match != current.etag() {
        return typed(
            412,
            "etag_mismatch",
            "the draft changed since it was read; re-read it and retry",
        );
    }
    // Validate any requested labels exist in this account first.
    let new_labels: Option<Vec<LabelId>> = match &req.label_ids {
        Some(v) => {
            let ids: Vec<LabelId> = v.iter().cloned().map(LabelId).collect();
            for lid in &ids {
                if mailbox.label(lid).is_none() {
                    return typed(404, "label_not_found", MailError::LabelNotFound.to_string());
                }
            }
            Some(ids)
        }
        None => None,
    };
    // The core exposes messages as a public vec and has no
    // update-draft primitive; the service edits the draft record in
    // place after the draft-state and ETag checks above.
    let message = mailbox
        .messages
        .iter_mut()
        .find(|m| m.id == mid)
        .expect("draft still present");
    if let Some(v) = req.from { message.from = v; }
    if let Some(v) = req.to { message.to = v; }
    if let Some(v) = req.cc { message.cc = v; }
    if let Some(v) = req.bcc { message.bcc = v; }
    if let Some(v) = req.subject { message.subject = v; }
    if let Some(v) = req.body_text { message.body_text = v; }
    if let Some(v) = req.body_html { message.body_html = v; }
    if let Some(v) = req.date { message.date = v; }
    if let Some(v) = req.attachments { message.attachments = v; }
    if let Some(ids) = new_labels { message.label_ids = ids; }
    message.updated_at = now_unix();
    message.size_bytes = message.computed_size();
    let stored = message.clone();
    shared.persist(&data);
    Response::json(200, message_json(&stored))
}

fn queue_draft(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let mailbox = mailbox_for(&mut data, &caller);
    let mid = MessageId(id.to_string());
    if mailbox.message(&mid).is_none() {
        return not_found("message");
    }
    // Core state machine only: Draft -> Queued (Outbox). No transport
    // exists in this lane, so Queued is the terminal state here —
    // the response reports the state honestly, never "sent".
    match mailbox.queue_send(&mid, now_unix()) {
        Ok(()) => {
            let stored = mailbox.message(&mid).unwrap().clone();
            shared.persist(&data);
            Response::json(200, message_json(&stored))
        }
        Err(e) => mail_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: protected messages (M-21/M-22)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateProtectedRequest {
    recipient: String,
    subject: String,
    body_text: String,
    #[serde(rename = "password")]
    passphrase: String,
    #[serde(default)]
    expires_in_seconds: Option<i64>,
    #[serde(default)]
    expires_at: Option<i64>,
}

fn seal_payload(
    id: &str,
    password: &str,
    salt: &[u8],
    kdf: &il_crypto::KdfParams,
    payload: &Value,
) -> Result<String, Response> {
    let key = il_crypto::derive_key(password.as_bytes(), salt, kdf)
        .map_err(|e| typed(500, "crypto_error", e.to_string()))?;
    let blob = il_crypto::aead_encrypt(&key, payload.to_string().as_bytes(), &protected_aad(id));
    Ok(hex_encode(&blob))
}

fn open_payload(
    record: &ProtectedRecord,
    password: &str,
    aad_id: &str,
) -> Result<Value, Response> {
    let salt = hex_decode(&record.salt_hex)
        .ok_or_else(|| typed(500, "crypto_error", "stored salt is malformed"))?;
    let key = il_crypto::derive_key(password.as_bytes(), &salt, &record.kdf)
        .map_err(|e| typed(500, "crypto_error", e.to_string()))?;
    let blob = hex_decode(&record.ciphertext_hex)
        .ok_or_else(|| typed(500, "crypto_error", "stored ciphertext is malformed"))?;
    let plaintext = il_crypto::aead_decrypt(&key, &blob, &protected_aad(aad_id))
        .map_err(|_| typed(401, "wrong_password", "the password does not open this message"))?;
    serde_json::from_slice(&plaintext)
        .map_err(|_| typed(500, "crypto_error", "decrypted payload is malformed"))
}

/// Fetch a protected record by id, purging it (and persisting the
/// purge) when it has expired. Returns the typed error to send.
fn live_protected(
    shared: &Shared,
    data: &mut StoreData,
    id: &str,
) -> Result<ProtectedRecord, Response> {
    let Some(record) = data.protected.get(id).cloned() else {
        return Err(not_found("protected message"));
    };
    if record.expires_at.map(|e| now_unix() >= e).unwrap_or(false) {
        data.protected.remove(id);
        shared.persist(data);
        return Err(typed(
            410,
            "expired",
            "this protected message has expired and been purged",
        ));
    }
    Ok(record)
}

fn create_protected(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateProtectedRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if !req.recipient.contains('@') || req.recipient.trim().len() < 3 {
        return typed(400, "invalid_recipient", "recipient must be an email address");
    }
    if req.subject.trim().is_empty() || req.body_text.trim().is_empty() {
        return typed(400, "empty_message", "subject and body_text are required");
    }
    if req.passphrase.len() < 8 {
        return typed(400, "weak_password", "password must be at least 8 characters");
    }
    let now = now_unix();
    let expires_at = match (req.expires_at, req.expires_in_seconds) {
        (Some(at), _) => Some(at),
        (None, Some(secs)) => Some(now + secs),
        (None, None) => None,
    };
    if let Some(at) = expires_at {
        if at <= now {
            return typed(400, "expiry_in_past", "expires_at must be in the future");
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
    let kdf = il_crypto::KdfParams::suite_default();
    let payload = json!({ "subject": req.subject, "body_text": req.body_text });
    let ciphertext_hex = match seal_payload(&id, &req.passphrase, &salt, &kdf, &payload) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let record = ProtectedRecord {
        id: id.clone(),
        sender: caller,
        recipient: req.recipient.trim().to_string(),
        created_at: now,
        expires_at,
        salt_hex: hex_encode(&salt),
        kdf,
        ciphertext_hex,
        replies: Vec::new(),
    };
    let meta = protected_meta(&record, now);
    let mut data = shared.data.lock().unwrap();
    data.protected.insert(id, record);
    shared.persist(&data);
    Response::json(201, meta)
}

fn list_protected(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let now = now_unix();
    let mut data = shared.data.lock().unwrap();
    let before = data.protected.len();
    data.protected
        .retain(|_, r| !r.expires_at.map(|e| now >= e).unwrap_or(false));
    if data.protected.len() != before {
        shared.persist(&data);
    }
    let items: Vec<Value> = data
        .protected
        .values()
        .filter(|r| r.sender == caller)
        .map(|r| protected_meta(r, now))
        .collect();
    Response::json(200, json!({ "protected": items }))
}

fn revoke_protected(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    // Another sender's message is indistinguishable from nonexistent.
    if data.protected.get(id).map(|r| r.sender.as_str()) != Some(caller.as_str()) {
        return not_found("protected message");
    }
    data.protected.remove(id);
    shared.persist(&data);
    Response::json(200, json!({ "id": id, "revoked": true }))
}

fn portal_meta(shared: &Shared, request: &Request, id: &str) -> Response {
    let _ = request;
    let mut data = shared.data.lock().unwrap();
    match live_protected(shared, &mut data, id) {
        Ok(record) => {
            let mut meta = protected_meta(&record, now_unix());
            // The public portal surface never carries sender identity
            // beyond a display label, and never any sealed content.
            meta.as_object_mut().unwrap().remove("sender");
            Response::json(200, meta)
        }
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct PasswordRequest {
    #[serde(rename = "password")]
    passphrase: String,
}

fn portal_open(shared: &Shared, request: &Request, id: &str) -> Response {
    let req: PasswordRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let record = match live_protected(shared, &mut data, id) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match open_payload(&record, &req.passphrase, &record.id) {
        Ok(payload) => Response::json(
            200,
            json!({
                "id": record.id,
                "recipient": record.recipient,
                "created_at": record.created_at,
                "expires_at": record.expires_at,
                "subject": payload["subject"],
                "body_text": payload["body_text"],
            }),
        ),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct ReplyRequest {
    #[serde(rename = "password")]
    passphrase: String,
    body_text: String,
}

fn portal_reply(shared: &Shared, request: &Request, id: &str) -> Response {
    let req: ReplyRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.body_text.trim().is_empty() {
        return typed(400, "empty_reply", "body_text is required");
    }
    let mut data = shared.data.lock().unwrap();
    let record = match live_protected(shared, &mut data, id) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Verify the password by opening the message payload first; a
    // wrong password stores nothing.
    if let Err(resp) = open_payload(&record, &req.passphrase, &record.id) {
        return resp;
    }
    let reply_id = uuid::Uuid::new_v4().to_string();
    let payload = json!({ "body_text": req.body_text });
    // Replies are sealed under the same password-derived key, with
    // the reply id as AAD context.
    let salt = match hex_decode(&record.salt_hex) {
        Some(s) => s,
        None => return typed(500, "crypto_error", "stored salt is malformed"),
    };
    let key = match il_crypto::derive_key(req.passphrase.as_bytes(), &salt, &record.kdf) {
        Ok(k) => k,
        Err(e) => return typed(500, "crypto_error", e.to_string()),
    };
    let blob = il_crypto::aead_encrypt(
        &key,
        payload.to_string().as_bytes(),
        &protected_aad(&reply_id),
    );
    let reply = ProtectedReply {
        id: reply_id.clone(),
        created_at: now_unix(),
        ciphertext_hex: hex_encode(&blob),
    };
    let created_at = reply.created_at;
    let stored = data.protected.get_mut(id).unwrap();
    stored.replies.push(reply);
    shared.persist(&data);
    Response::json(201, json!({ "id": reply_id, "created_at": created_at }))
}

fn read_replies(shared: &Shared, config: &MailConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PasswordRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    if data.protected.get(id).map(|r| r.sender.as_str()) != Some(caller.as_str()) {
        return not_found("protected message");
    }
    let record = match live_protected(shared, &mut data, id) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let salt = match hex_decode(&record.salt_hex) {
        Some(s) => s,
        None => return typed(500, "crypto_error", "stored salt is malformed"),
    };
    let key = match il_crypto::derive_key(req.passphrase.as_bytes(), &salt, &record.kdf) {
        Ok(k) => k,
        Err(e) => return typed(500, "crypto_error", e.to_string()),
    };
    let mut replies = Vec::new();
    for reply in &record.replies {
        let blob = match hex_decode(&reply.ciphertext_hex) {
            Some(b) => b,
            None => return typed(500, "crypto_error", "stored reply is malformed"),
        };
        let plaintext = match il_crypto::aead_decrypt(&key, &blob, &protected_aad(&reply.id)) {
            Ok(p) => p,
            Err(_) => {
                return typed(
                    401,
                    "wrong_password",
                    "the password does not open this message",
                )
            }
        };
        let payload: Value = match serde_json::from_slice(&plaintext) {
            Ok(p) => p,
            Err(_) => return typed(500, "crypto_error", "decrypted reply is malformed"),
        };
        replies.push(json!({
            "id": reply.id,
            "created_at": reply.created_at,
            "body_text": payload["body_text"],
        }));
    }
    Response::json(200, json!({ "replies": replies }))
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Mail</title></head>
<body>
<h1>Interstitium Mail</h1>
<p>Account-scoped mailbox service over the Interstitium mail core.
An Interstitium Labs product.</p>
<p>Queued mail waits in the Outbox for the suite's send transport;
this service performs no SMTP delivery itself.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &MailConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-mail-portal",
                "Interstitium Mail",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("GET", ["api", "v1", "folders"]) => list_folders(shared, config, request),
        ("GET", ["api", "v1", "folders", id, "messages"]) => {
            list_folder_messages(shared, config, request, id)
        }
        ("GET", ["api", "v1", "messages"]) => list_messages(shared, config, request),
        ("POST", ["api", "v1", "messages"]) => create_message(shared, config, request),
        ("GET", ["api", "v1", "messages", id]) => get_message(shared, config, request, id),
        ("DELETE", ["api", "v1", "messages", id]) => delete_message(shared, config, request, id),
        ("POST", ["api", "v1", "messages", id, "move"]) => {
            move_message(shared, config, request, id)
        }
        ("POST", ["api", "v1", "messages", id, "flags"]) => {
            set_flags(shared, config, request, id)
        }
        ("POST", ["api", "v1", "messages", id, "labels"]) => {
            add_label(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "messages", id, "labels", label_id]) => {
            remove_label(shared, config, request, id, label_id)
        }
        ("GET", ["api", "v1", "labels"]) => list_labels(shared, config, request),
        ("POST", ["api", "v1", "labels"]) => create_label(shared, config, request),
        ("GET", ["api", "v1", "threads"]) => list_threads(shared, config, request),
        ("GET", ["api", "v1", "threads", message_id]) => {
            thread_view(shared, config, request, message_id)
        }
        ("GET", ["api", "v1", "search"]) => search(shared, config, request),
        ("POST", ["api", "v1", "protected"]) => create_protected(shared, config, request),
        ("GET", ["api", "v1", "protected"]) => list_protected(shared, config, request),
        ("DELETE", ["api", "v1", "protected", id]) => {
            revoke_protected(shared, config, request, id)
        }
        ("POST", ["api", "v1", "protected", id, "replies"]) => {
            read_replies(shared, config, request, id)
        }
        ("GET", ["portal", id]) => portal_meta(shared, request, id),
        ("POST", ["portal", id, "open"]) => portal_open(shared, request, id),
        ("POST", ["portal", id, "reply"]) => portal_reply(shared, request, id),
        ("POST", ["api", "v1", "drafts"]) => create_draft(shared, config, request),
        ("PUT", ["api", "v1", "drafts", id]) => update_draft(shared, config, request, id),
        ("POST", ["api", "v1", "drafts", id, "queue"]) => queue_draft(shared, config, request, id),
        ("POST", ["api", "v1", "messages", id, "queue"]) => {
            queue_draft(shared, config, request, id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: MailConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared {
        data: Mutex::new(loaded),
        store,
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Mail", "il-mail-portal", addr)
}
