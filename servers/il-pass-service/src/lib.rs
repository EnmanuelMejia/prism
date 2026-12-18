//! `il-pass-service` — the Interstitium Pass server.
//!
//! A zero-knowledge vault server built by Interstitium Labs (spec §2.5,
//! register entry G-P1). It stores account records, wrapped keys, and item
//! ciphertexts. It never receives a master password, a master key, an
//! account key, a vault key, or a plaintext item: authentication uses an
//! HKDF-derived token that the server holds only as an Argon2id verifier
//! (see `il-pass-core` for the key hierarchy).
//!
//! Implementation notes (Wave 1): the HTTP layer is a small HTTP/1.1 server
//! on `std::net` (thread per connection, one request per connection), and
//! persistence is a single JSON document rewritten atomically (temp file +
//! rename) on every mutation. Both are deliberate Wave 1 simplifications on
//! the record: the API contract below is the product surface, and the store
//! migrates to an embedded database in a later wave without API change.
//!
//! API (v1, JSON):
//! - `GET  /` — branded landing surface
//! - `GET  /health` — service identity + status
//! - `POST /api/v1/accounts/register` — `{ email, enrollment, identity_id? }`
//! - `POST /api/v1/accounts/login` — `{ email, auth_token }` → session token
//! - Bearer auth accepts Pass-native sessions AND, since Wave 2, suite
//!   sessions from `il-auth-service` for the account linked by
//!   `identity_id` (single sign-in; see `authenticate`)
//! - `POST /api/v1/vaults` / `GET /api/v1/vaults` (Bearer session)
//! - `POST /api/v1/vaults/{id}/items` / `GET /api/v1/vaults/{id}/items`
//! - `PUT  /api/v1/items/{id}` — replace ciphertext / favorite / trash state
//! - `GET  /api/v1/sync` — all of the account's vaults + items
//! - `POST /api/v1/import` — Proton Pass import bundle (P-14, Bearer
//!   session): `{ vaults, items, report }` as produced client-side by
//!   `il_pass_core::import` — new vault records to create, the encrypted
//!   items, and the import's reconciliation report. The raw Proton export
//!   never reaches this server: conversion and encryption happen on the
//!   client under the account's vault keys, exactly like every other item
//!   this service stores. Vault reuse by *name* is therefore a client-side
//!   step (only the client can decrypt names to match them); this endpoint
//!   reuses by vault id — a bundle vault or item whose id is already stored
//!   for the account is skipped, so re-running an import is idempotent.
//!   The bundle is refused unless the report reconciles
//!   (`items_seen == items_imported + items_skipped`) and its item count
//!   matches the items carried. Returns the report as JSON.
//! - `POST /api/v1/shares` — single-item sharing (P-7, Bearer session):
//!   Send-style. The client supplies `{ item_id, wrapped_blob,
//!   expires_at, max_views }`, where `wrapped_blob` is the item's key
//!   material wrapped for the recipient, produced client-side; the
//!   service stores it opaquely and cannot decrypt it (it holds no item
//!   keys at all). Returns a random 32-byte base64url `token` — the
//!   share capability.
//! - `GET /api/v1/shares/{token}` — UNAUTHENTICATED (the token is the
//!   capability): returns the wrapped blob + expiry and consumes one
//!   view. Expired, exhausted, revoked, or unknown shares are all 404.
//! - `DELETE /api/v1/shares/{token}` — revoke (Bearer session, owner
//!   only). Only the token's SHA-256 hash is stored, mirroring sessions.
//! - Emergency access (P-12, Bearer session unless noted):
//!   - `POST /api/v1/emergency/contacts` — the owner designates a
//!     trusted contact: `{ contact_account_id, wait_days, scope,
//!     wrap_blob? }`, scope `view_only` | `takeover`. `wrap_blob` is the
//!     key-wrapping slot: an opaque, owner-client-produced blob that
//!     wraps vault key material *for the contact* (exactly like a
//!     share's `wrapped_blob`). This service stores it verbatim and can
//!     decrypt nothing with it — the grant conveys vault ciphertexts
//!     plus this slot, and unwrapping happens on the contact's client.
//!   - `GET /api/v1/emergency/contacts` — the owner's designations.
//!   - `POST /api/v1/emergency/requests` — a designated contact (Bearer
//!     session as that account) requests access: `{ owner_account_id }`.
//!   - `GET /api/v1/emergency/requests` — requests where the caller is
//!     the owner or the contact.
//!   - `POST /api/v1/emergency/requests/{id}/approve` — owner only:
//!     activates immediately and returns a scoped grant access token.
//!   - `POST /api/v1/emergency/requests/{id}/deny` — owner only: kills
//!     the request permanently (it can never activate afterwards).
//!   - `POST /api/v1/emergency/requests/{id}/revoke` — owner only:
//!     kills a pending or active grant immediately.
//!   - `POST /api/v1/emergency/requests/{id}/access-token` — contact
//!     only, once the grant is active (by approval or by the wait
//!     period elapsing): mints (rotating) the grant access token.
//!   - `GET /api/v1/emergency/grants/{id}/vaults` — the grant read
//!     path. Bearer is the grant access token **or** the contact's own
//!     session. Pending grants are 403 (`status: "pending"`); denied /
//!     revoked / expired grants are 403. `view_only` returns the vault
//!     records + wrap slot and no items; `takeover` also returns the
//!     item ciphertexts. All ciphertext, always: the server holds no
//!     key that could decrypt any of it.
//!   - `GET /api/v1/emergency/audit` — the owner's audit list: every
//!     designation, request, approval, denial, auto-activation, token
//!     issue, and revocation, in order.
//! - Vault sharing (P-6, Bearer session):
//!   - `POST /api/v1/vaults/{id}/members` — OWNER only: add or update
//!     a vault member: `{ member_account_id, permission,
//!     wrapped_blob? }`, permission `read_only` | `read_write`.
//!     `wrapped_blob` is the vault key wrapped for the member by the
//!     owner's client; the service stores it verbatim and can decrypt
//!     nothing with it (zero-knowledge, as with shares/emergency).
//!     New member → 201; re-POST updates permission/wrapped_blob →
//!     200. Adding yourself → 400; unknown member account → 404.
//!   - `GET /api/v1/vaults/{id}/members` — OWNER only: the member list.
//!   - `DELETE /api/v1/vaults/{id}/members/{member_account_id}` —
//!     the owner revokes any member (`{ "revoked": true }`); a member
//!     may remove themselves / leave (`{ "left": true }`). Anyone
//!     else, or a nonexistent membership, is 404.
//!   - `GET /api/v1/vaults/{id}/membership` — the caller's own
//!     standing: owner → `{ "role": "owner" }`; member →
//!     `{ "role": "member", "permission": ..., "wrapped_blob": ... }`;
//!     no access → 404 (a vault the caller cannot reach never leaks
//!     its existence).
//!   - Enforcement: `GET /api/v1/vaults` and `GET /api/v1/sync`
//!     include member vaults alongside owned ones; members may read
//!     items; `read_write` members may create/update items, while
//!     `read_only` members get 403 on create/update. Member access
//!     does NOT confer re-sharing: shares (P-7), item aliases
//!     (P-11), emergency access (P-12), and import stay owner-only.
//! - Hide-my-email aliases inside Pass (P-11, Bearer session):
//!   - `POST /api/v1/items/{id}/aliases` — create a hide-my-email
//!     alias *while working on a login item* and bind it to that
//!     item: `{ target?, label?, local_part? }`. Generation is
//!     DELEGATED to `il-alias-service` (spec G-M2) over its HTTP API
//!     (`POST /api/v1/aliases`, kind `hide_my_email`) — this service
//!     generates no alias address and keeps no alias registry of its
//!     own. `target` defaults to the Pass account's own email; the
//!     alias service enforces its own target-ownership, address
//!     collision and local-part rules, and its typed errors
//!     (`target_not_owned`, `cross_account_target`,
//!     `address_in_use`, …) are propagated unchanged. What Pass
//!     stores is the binding: a row keyed by the item carrying the
//!     alias service's `alias_id` + address + last-known state. The
//!     reference lives on the item's server-side record, not inside
//!     the item payload — the payload is client-side ciphertext this
//!     server cannot (and must not) rewrite. The caller's Bearer
//!     token is forwarded verbatim to the alias service: in suite
//!     deployments that is the suite session both services honor via
//!     auth introspection; a Pass-native session the alias service
//!     does not recognise is refused there (401, propagated) — the
//!     delegation is never faked locally. The alias service base URL
//!     is configured by `IL_PASS_ALIAS_SERVICE_URL`; when it is not
//!     configured the create/revoke endpoints refuse with
//!     `409 alias_service_not_configured` and store nothing.
//!   - `GET /api/v1/items/{id}/aliases` — the login's bindings
//!     (`?include_unbound=true` also returns unbound rows). `GET
//!     /api/v1/sync` likewise carries the account's bound bindings
//!     as `item_aliases`.
//!   - `POST /api/v1/items/{id}/aliases/{alias_id}/unbind` —
//!     Pass-side unbind ONLY: the binding is detached from the item
//!     and the alias record in the alias service is left exactly as
//!     it was (still active there).
//!   - `DELETE /api/v1/items/{id}/aliases/{alias_id}` — revoke:
//!     the alias is deleted in the alias service (its tombstone
//!     semantics apply) and the binding is marked `deleted` +
//!     unbound here.
//!   - Honesty seam, stamped on every binding as
//!     `mail_forwarding: "not_wired_resolver_seam_only"`: neither
//!     service delivers mail — no forwarding, reply-from, SMTP or
//!     MTA hookup is built in this flow; the alias service's
//!     resolver is the seam a delivery layer would call, exactly as
//!     documented in `il-alias-service`. Aliases here are data
//!     records bound to vault items, nothing more.
//! - Drive-backed file attachments on items (P-8, Bearer session):
//!   ZERO-KNOWLEDGE is absolute here too: the client encrypts the
//!   file bytes AND the file name client-side; this service never
//!   sees plaintext file content or a plaintext file name. It
//!   stores only attachment metadata plus an opaque Drive blob
//!   reference, and proxies the encrypted (ciphertext) bytes
//!   to/from the Drive service blob store.
//!   - `POST /api/v1/items/{id}/attachments` — upload:
//!     `{ name_ciphertext, content_base64 }` (JSON, matching this
//!     service's JSON style; both fields are client-side
//!     ciphertext/opaque). The server decodes the base64, enforces
//!     a 10 MiB cap on the ciphertext bytes (over-cap → `400`
//!     with typed code `attachment_too_large`; this service has no
//!     413 today), computes the SHA-256 (hex) of the ciphertext
//!     bytes server-side, generates the attachment id and the
//!     Drive blob reference itself (`pass-attachments-<id>` —
//!     never client-chosen), and stores only the record
//!     `{ attachment_id, item_id, vault_id, name_ciphertext,
//!     size_bytes, sha256, drive_ref, created_at }`. Returns
//!     `201` + that record (no content).
//!   - `GET /api/v1/items/{id}/attachments` — list the item's
//!     attachment metadata records (no content). Metadata is
//!     local, so listing works even when Drive is unconfigured.
//!   - `GET /api/v1/items/{id}/attachments/{attachment_id}` —
//!     the record plus `content_base64`, fetched from Drive and
//!     re-verified against the stored SHA-256 on the way out
//!     (mismatch → `500` typed `attachment_integrity_failed`).
//!   - `DELETE /api/v1/items/{id}/attachments/{attachment_id}` —
//!     removes the Pass-side record, returns `{ "deleted": true }`.
//!     Best-effort blob cleanup only: the Drive blob API has NO
//!     DELETE, so the Drive blob (and its file registration) is
//!     orphaned on delete until Drive grows a blob DELETE — a
//!     named remainder, not a faked deletion.
//!   - `GET /api/v1/sync` also carries each accessible item's
//!     attachment metadata records (no content) as
//!     `item_attachments`.
//!   - Drive delegation: configured by `IL_PASS_DRIVE_URL` +
//!     `IL_PASS_DRIVE_TOKEN` (mirroring the P-11 alias-service
//!     config style). The token is the Drive service credential
//!     (its `ServiceAuth` token), NOT the caller's Pass session.
//!     Because the real Drive blob API requires a registered file
//!     node for a blob reference, upload first registers a file
//!     in Drive (`POST /api/v1/files`, name = the opaque
//!     `drive_ref`, declared size = ciphertext size, `blob_ref` =
//!     `drive_ref`), then `PUT /api/v1/blobs/{drive_ref}` with
//!     the raw ciphertext bytes. Download is
//!     `GET /api/v1/blobs/{drive_ref}`, whose JSON envelope's
//!     `data_base64` this service decodes. If Drive is not
//!     configured, upload and download refuse with `503` typed
//!     `drive_not_configured` and nothing is stored; listing and
//!     delete (local metadata operations) still work.
//!   - Access enforcement mirrors P-6 vault sharing exactly:
//!     the caller must be the item's vault owner or a vault
//!     member; any access (owner, `read_only`, `read_write`) may
//!     list/download; only owner or `read_write` may upload or
//!     delete (`read_only` → 403); an account with no access gets
//!     404 (existence never leaks); unauthenticated → 401;
//!     attachments on a trashed or nonexistent item → 404.
//!   - Named remainders (P-8): no Drive blob DELETE → orphan
//!     blobs/file registrations on delete (above); no chunked or
//!     resumable upload (single JSON body, bounded also by this
//!     server's 16 MiB request cap); web/mobile attachment UI is
//!     W6, not built here.

/// The Pass CLI command layer (P-13): the `il-pass-cli` binary's
/// logic, testable without process spawning. See `cli` for the
/// zero-knowledge guarantees, the auth model the API supports, and
/// the named remainders.
pub mod cli;

use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use il_crypto::{derive_key, KdfParams};
use il_pass_core::import::ImportReport;
use il_pass_core::{now_unix, Enrollment, ItemKind, StoredItem, VaultRecord};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Cost of the server-side verifier derivation. The value being verified is
/// itself a 256-bit HKDF output, so this is defense-in-depth; the vault's
/// primary protection is the client-side master-password KDF.
const VERIFIER_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 19 * 1024,
    t_cost: 2,
    p_cost: 1,
};
const SESSION_TTL_SECS: i64 = 24 * 60 * 60;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct Store {
    accounts: Vec<AccountRow>,
    sessions: Vec<SessionRow>,
    vaults: Vec<VaultRow>,
    items: Vec<StoredItem>,
    /// Single-item shares (P-7). `#[serde(default)]` so store files
    /// written before P-7 still load.
    #[serde(default)]
    shares: Vec<ShareRow>,
    /// Emergency access (P-12): designations, requests/grants, audit.
    #[serde(default)]
    emergency_contacts: Vec<EmergencyContactRow>,
    #[serde(default)]
    emergency_requests: Vec<EmergencyRequestRow>,
    #[serde(default)]
    emergency_audit: Vec<EmergencyAuditRow>,
    /// Hide-my-email alias bindings (P-11). `#[serde(default)]` so
    /// store files written before P-11 still load.
    #[serde(default)]
    item_aliases: Vec<ItemAliasRow>,
    /// Vault sharing (P-6): membership rows. `#[serde(default)]` so
    /// store files written before P-6 still load.
    #[serde(default)]
    vault_members: Vec<VaultMemberRow>,
    /// Drive-backed attachments (P-8): metadata records only — the
    /// ciphertext bytes live in il-drive-service under `drive_ref`.
    /// `#[serde(default)]` so store files written before P-8 load.
    #[serde(default)]
    attachments: Vec<AttachmentRow>,
}

/// One Drive-backed attachment record (P-8). Zero-knowledge:
/// `name_ciphertext` is the client-encrypted file name (opaque to
/// this service) and the file bytes themselves are client-side
/// ciphertext held only in Drive — never in this store.
#[derive(Serialize, Deserialize, Clone)]
struct AttachmentRow {
    attachment_id: String,
    item_id: String,
    vault_id: String,
    name_ciphertext: String,
    size_bytes: u64,
    /// Hex SHA-256 of the ciphertext bytes, computed server-side.
    sha256: String,
    /// Server-generated Drive blob reference.
    drive_ref: String,
    created_at: i64,
}

fn attachment_json(row: &AttachmentRow) -> Value {
    json!({
        "attachment_id": row.attachment_id,
        "item_id": row.item_id,
        "vault_id": row.vault_id,
        "name_ciphertext": row.name_ciphertext,
        "size_bytes": row.size_bytes,
        "sha256": row.sha256,
        "drive_ref": row.drive_ref,
        "created_at": row.created_at,
    })
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Max ciphertext size for one attachment (P-8): 10 MiB.
const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

/// Per-vault permission granted to a vault member (P-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultPermission {
    ReadOnly,
    ReadWrite,
}

/// One vault membership (P-6): an account granted access to a vault
/// it does not own, with a per-vault permission.
#[derive(Serialize, Deserialize, Clone)]
struct VaultMemberRow {
    vault_id: String,
    member_account_id: String,
    permission: VaultPermission,
    /// The vault key wrapped for the member by the owner's client.
    /// Stored verbatim; this service cannot decrypt anything with
    /// it (it holds no vault keys at all — zero-knowledge, as with
    /// `EmergencyContactRow.wrap_blob`).
    #[serde(default)]
    wrapped_blob: Option<String>,
    created_at: i64,
    updated_at: i64,
}

fn vault_member_json(row: &VaultMemberRow) -> Value {
    json!({
        "vault_id": row.vault_id,
        "member_account_id": row.member_account_id,
        "permission": row.permission,
        "wrapped_blob": row.wrapped_blob,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

/// The caller's standing on one vault (P-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultAccess {
    Owner,
    Member(VaultPermission),
}

impl VaultAccess {
    fn can_write(self) -> bool {
        matches!(self, VaultAccess::Owner | VaultAccess::Member(VaultPermission::ReadWrite))
    }
}

/// Resolve the caller's access to a vault: owner, member with a
/// permission, or `None` (no access — callers answer 404 so a vault
/// the caller cannot reach never leaks its existence).
fn vault_access(store: &Store, vault_id: &str, account_id: &str) -> Option<VaultAccess> {
    if vault_owned(store, vault_id, account_id) {
        return Some(VaultAccess::Owner);
    }
    store
        .vault_members
        .iter()
        .find(|m| m.vault_id == vault_id && m.member_account_id == account_id)
        .map(|m| VaultAccess::Member(m.permission))
}

/// One hide-my-email alias binding (P-11): the reference, stored on
/// a login item's server-side record, to an alias that lives in
/// `il-alias-service`. Pass holds NO alias registry of its own —
/// `alias_id` / `alias_address` / `alias_state` are the alias
/// service's values, captured at create time and refreshed on
/// revoke; generation, collision and ownership rules are entirely
/// the alias service's.
#[derive(Serialize, Deserialize, Clone)]
struct ItemAliasRow {
    account_id: String,
    vault_id: String,
    item_id: String,
    /// The alias's id in `il-alias-service`.
    alias_id: String,
    /// The full alias address, as generated by `il-alias-service`.
    alias_address: String,
    /// The real mailbox the alias forwards to (per the alias
    /// service's record; forwarding itself is not wired — see the
    /// module docs' honesty seam).
    target: String,
    #[serde(default)]
    label: Option<String>,
    /// Last state reported by the alias service:
    /// `active` | `disabled` | `deleted`.
    alias_state: String,
    /// Whether the alias is currently bound to the item. Unbind is
    /// Pass-side only; revoke clears this AND deletes the alias in
    /// the alias service.
    bound: bool,
    created_at: i64,
    updated_at: i64,
}

fn item_alias_json(row: &ItemAliasRow) -> Value {
    json!({
        "item_id": row.item_id,
        "vault_id": row.vault_id,
        "alias_id": row.alias_id,
        "alias_address": row.alias_address,
        "kind": "hide_my_email",
        "target": row.target,
        "label": row.label,
        "alias_state": row.alias_state,
        "bound": row.bound,
        // Honest seam stamp: no mail is forwarded, delivered, sent
        // or received by this flow (see module docs).
        "mail_forwarding": "not_wired_resolver_seam_only",
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

/// How much of the owner's vault an emergency grant may read (P-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyScope {
    /// Vault records + the wrap slot only; no item ciphertexts.
    ViewOnly,
    /// Vault records, item ciphertexts, and the wrap slot.
    Takeover,
}

/// Lifecycle of an emergency access request/grant (P-12). `Active` is
/// reached by owner approval or by the wait period elapsing; `Denied`
/// and `Revoked` are terminal; an active grant lapses to `Expired`
/// when its TTL runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyStatus {
    Pending,
    Active,
    Denied,
    Revoked,
    Expired,
}

/// How long an activated emergency grant stays readable, in seconds.
pub const EMERGENCY_GRANT_TTL_SECS: i64 = 72 * 60 * 60;
const EMERGENCY_MAX_WAIT_DAYS: u32 = 365;

/// An owner's designation of one trusted contact (P-12).
#[derive(Serialize, Deserialize)]
struct EmergencyContactRow {
    owner_account_id: String,
    contact_account_id: String,
    wait_days: u32,
    scope: EmergencyScope,
    /// The key-wrapping slot: an opaque blob produced by the owner's
    /// client wrapping vault key material for the contact. Stored
    /// verbatim; this service cannot decrypt anything with it (it
    /// holds no vault keys at all — zero-knowledge, as with shares).
    #[serde(default)]
    wrap_blob: Option<String>,
    created_at: i64,
}

/// One emergency access request and, once activated, the grant it
/// carries. The grant access token itself is never stored — only its
/// SHA-256 hash, mirroring sessions and shares.
#[derive(Serialize, Deserialize)]
struct EmergencyRequestRow {
    id: String,
    owner_account_id: String,
    contact_account_id: String,
    /// Scope snapshotted from the designation at request time.
    scope: EmergencyScope,
    /// Wait snapshotted from the designation at request time.
    wait_days: u32,
    #[serde(default)]
    wrap_blob: Option<String>,
    status: EmergencyStatus,
    requested_at: i64,
    activated_at: Option<i64>,
    grant_expires_at: Option<i64>,
    #[serde(default)]
    grant_token_hash: Option<String>,
}

/// One entry in an owner's emergency-access audit list (P-12).
#[derive(Serialize, Deserialize, Clone)]
struct EmergencyAuditRow {
    owner_account_id: String,
    actor_account_id: String,
    request_id: Option<String>,
    /// e.g. `contact_designated`, `access_requested`, `approved`,
    /// `denied`, `auto_activated`, `grant_token_issued`, `revoked`,
    /// `grant_expired`.
    event: String,
    at: i64,
}

impl EmergencyRequestRow {
    /// The instant the wait period elapses for this request.
    fn activates_at(&self) -> i64 {
        self.requested_at + i64::from(self.wait_days) * 24 * 60 * 60
    }

    /// Whether the grant is readable at `now` (call after
    /// [`refresh_emergency`] so time-based transitions have landed).
    fn is_active_at(&self, now: i64) -> bool {
        self.status == EmergencyStatus::Active
            && self.grant_expires_at.map(|e| now < e).unwrap_or(false)
    }
}

/// Apply the time-based transitions to a request as of `now`:
/// `Pending → Active` when the wait period has elapsed (activation is
/// stamped at the deadline, not at observation time, so the grant TTL
/// is deterministic), and `Active → Expired` when the grant TTL has
/// run out. Terminal states (`Denied`, `Revoked`) never transition —
/// a denied request can never activate, however much time passes.
/// Returns the transition's audit event name, if one happened. All
/// time is caller-supplied so tests drive the clock explicitly.
fn refresh_emergency(req: &mut EmergencyRequestRow, now: i64) -> Option<&'static str> {
    match req.status {
        EmergencyStatus::Pending if now >= req.activates_at() => {
            let deadline = req.activates_at();
            req.status = EmergencyStatus::Active;
            req.activated_at = Some(deadline);
            req.grant_expires_at = Some(deadline + EMERGENCY_GRANT_TTL_SECS);
            Some("auto_activated")
        }
        EmergencyStatus::Active if req.grant_expires_at.map(|e| now >= e).unwrap_or(false) => {
            req.status = EmergencyStatus::Expired;
            req.grant_token_hash = None;
            Some("grant_expired")
        }
        _ => None,
    }
}

/// Owner approves a pending request: the grant activates immediately
/// at `now` (no wait) with the standard TTL. Any other state is an
/// error — in particular a denied or revoked request stays dead.
fn approve_emergency(req: &mut EmergencyRequestRow, now: i64) -> Result<(), &'static str> {
    if req.status != EmergencyStatus::Pending {
        return Err("request is not pending");
    }
    req.status = EmergencyStatus::Active;
    req.activated_at = Some(now);
    req.grant_expires_at = Some(now + EMERGENCY_GRANT_TTL_SECS);
    Ok(())
}

/// Owner denies a pending request. Permanent: [`refresh_emergency`]
/// never transitions a denied request, so it cannot activate later.
fn deny_emergency(req: &mut EmergencyRequestRow) -> Result<(), &'static str> {
    if req.status != EmergencyStatus::Pending {
        return Err("request is not pending");
    }
    req.status = EmergencyStatus::Denied;
    req.grant_token_hash = None;
    Ok(())
}

/// Owner revokes a pending or active grant: it dies immediately and
/// its access token (if any) is destroyed with it.
fn revoke_emergency(req: &mut EmergencyRequestRow) -> Result<(), &'static str> {
    if !matches!(
        req.status,
        EmergencyStatus::Pending | EmergencyStatus::Active
    ) {
        return Err("request is not pending or active");
    }
    req.status = EmergencyStatus::Revoked;
    req.grant_token_hash = None;
    Ok(())
}

fn push_audit(
    store: &mut Store,
    owner_account_id: &str,
    actor_account_id: &str,
    request_id: Option<&str>,
    event: &str,
    at: i64,
) {
    store.emergency_audit.push(EmergencyAuditRow {
        owner_account_id: owner_account_id.to_string(),
        actor_account_id: actor_account_id.to_string(),
        request_id: request_id.map(|s| s.to_string()),
        event: event.to_string(),
        at,
    });
}

/// Refresh one stored request by id and record any time-based
/// transition in the owner's audit list.
fn refresh_emergency_by_id(store: &mut Store, request_id: &str, now: i64) {
    if let Some(req) = store
        .emergency_requests
        .iter_mut()
        .find(|r| r.id == request_id)
    {
        if let Some(event) = refresh_emergency(req, now) {
            let (owner, id) = (req.owner_account_id.clone(), req.id.clone());
            push_audit(store, &owner, &owner, Some(&id), event, now);
        }
    }
}

fn emergency_request_json(req: &EmergencyRequestRow) -> Value {
    json!({
        "id": req.id,
        "owner_account_id": req.owner_account_id,
        "contact_account_id": req.contact_account_id,
        "scope": req.scope,
        "status": req.status,
        "wait_days": req.wait_days,
        "requested_at": req.requested_at,
        "activates_at": req.activates_at(),
        "activated_at": req.activated_at,
        "grant_expires_at": req.grant_expires_at,
    })
}

fn emergency_contact_json(contact: &EmergencyContactRow) -> Value {
    json!({
        "owner_account_id": contact.owner_account_id,
        "contact_account_id": contact.contact_account_id,
        "wait_days": contact.wait_days,
        "scope": contact.scope,
        "wrap_blob": contact.wrap_blob,
        "created_at": contact.created_at,
    })
}

/// One Send-style share (P-7). The token itself is never stored — only
/// its SHA-256 hash, as with sessions. `wrapped_blob` is opaque
/// recipient-wrapped key material supplied by the creating client; this
/// service cannot decrypt it and never sees the item plaintext.
#[derive(Serialize, Deserialize)]
struct ShareRow {
    token_hash: String,
    /// The creating account; only it may revoke.
    account_id: String,
    item_id: String,
    wrapped_blob: String,
    expires_at: i64,
    max_views: u32,
    views_used: u32,
    revoked: bool,
    created_at: i64,
}

impl ShareRow {
    /// A share serves only while unrevoked, unexpired, and with views left.
    fn is_live(&self, at: i64) -> bool {
        !self.revoked && self.expires_at > at && self.views_used < self.max_views
    }
}

#[derive(Serialize, Deserialize)]
struct AccountRow {
    id: String,
    /// The suite identity this Pass account belongs to (Wave 2): set at
    /// registration when the client enrolls through the unified suite, and
    /// the link that lets a suite session from `il-auth-service` unlock
    /// this account's vaults. `None` for standalone Pass accounts.
    #[serde(default)]
    identity_id: Option<String>,
    email: String,
    kdf_salt: String,
    kdf_params: KdfParams,
    auth_salt: String,
    auth_verifier: String,
    protected_account_key: String,
    created_at: i64,
}

#[derive(Serialize, Deserialize)]
struct SessionRow {
    token_hash: String,
    account_id: String,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct VaultRow {
    account_id: String,
    record: VaultRecord,
}

struct Server {
    store: Mutex<Store>,
    path: PathBuf,
    /// Base URL of `il-alias-service` for the P-11 delegation;
    /// `None` = not configured, and the P-11 create/revoke
    /// endpoints refuse honestly.
    alias_service_url: Option<String>,
    /// Base URL of `il-drive-service` for the P-8 delegation;
    /// `None` = not configured, and P-8 upload/download refuse
    /// honestly with 503.
    drive_service_url: Option<String>,
    /// Drive service credential (`ServiceAuth` token) for P-8.
    drive_token: Option<String>,
}

impl Server {
    fn load_with_drive(
        path: &Path,
        alias_service_url: Option<String>,
        drive_service_url: Option<String>,
        drive_token: Option<String>,
    ) -> Server {
        let store = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Server {
            store: Mutex::new(store),
            path: path.to_path_buf(),
            alias_service_url: alias_service_url
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty()),
            drive_service_url: drive_service_url
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty()),
            drive_token: drive_token.filter(|u| !u.trim().is_empty()),
        }
    }

    /// Persist the store: write a temp file, then rename over the live file.
    fn save(&self, store: &Store) {
        let tmp = self.path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec(store) {
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: String,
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
    content_type: &'static str,
    body: String,
}

impl Response {
    fn json(status: u16, value: Value) -> Response {
        Response {
            status,
            content_type: "application/json",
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
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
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
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_response(stream: &mut TcpStream, response: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

/// Serve forever on `listener`, storing state at `store_path`.
/// The P-11 alias delegation target is read from
/// `IL_PASS_ALIAS_SERVICE_URL`; see [`serve_with_alias_service`].
pub fn serve(listener: TcpListener, store_path: &Path) {
    let alias_service_url = std::env::var("IL_PASS_ALIAS_SERVICE_URL").ok();
    let drive_service_url = std::env::var("IL_PASS_DRIVE_URL").ok();
    let drive_token = std::env::var("IL_PASS_DRIVE_TOKEN").ok();
    serve_with_alias_and_drive(
        listener,
        store_path,
        alias_service_url,
        drive_service_url,
        drive_token,
    )
}

/// Serve with an explicit `il-drive-service` base URL + service
/// token for the P-8 flow. `None` URL leaves P-8 upload/download
/// unconfigured (503 typed `drive_not_configured`).
pub fn serve_with_drive(
    listener: TcpListener,
    store_path: &Path,
    drive_service_url: Option<String>,
    drive_token: Option<String>,
) {
    serve_with_alias_and_drive(listener, store_path, None, drive_service_url, drive_token)
}

/// Serve with explicit alias-service and drive-service config.
pub fn serve_with_alias_and_drive(
    listener: TcpListener,
    store_path: &Path,
    alias_service_url: Option<String>,
    drive_service_url: Option<String>,
    drive_token: Option<String>,
) {
    let server = Arc::new(Server::load_with_drive(
        store_path,
        alias_service_url,
        drive_service_url,
        drive_token,
    ));
    serve_loop(server, listener)
}

fn serve_loop(server: Arc<Server>, listener: TcpListener) {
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

/// Serve with an explicit `il-alias-service` base URL for the P-11
/// flow (the seam tests drive, and deployments may use instead of
/// the environment variable). `None` leaves P-11 delegation
/// unconfigured: its create/revoke endpoints refuse with
/// `409 alias_service_not_configured`.
pub fn serve_with_alias_service(
    listener: TcpListener,
    store_path: &Path,
    alias_service_url: Option<String>,
) {
    serve_with_alias_and_drive(listener, store_path, alias_service_url, None, None)
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    format!(
        "Interstitium Pass — il-pass-service (Interstitium Labs)\n\
         zero-knowledge vault server listening on {addr}"
    )
}

// ---------------------------------------------------------------------------
// Routing + handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Pass</title></head>
<body>
<h1>Interstitium Pass</h1>
<p>Zero-knowledge password and secrets vault. An Interstitium Labs product.</p>
<p>Your vault is encrypted on your device. This server stores only ciphertext
and can never read your items.</p>
</body>
</html>"#;

fn route(server: &Server, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: LANDING_HTML.to_string(),
        },
        ("GET", ["health"]) => Response::json(
            200,
            json!({
                "service": "il-pass-service",
                "product": "Interstitium Pass",
                "brand": "Interstitium Labs",
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        ("POST", ["api", "v1", "accounts", "register"]) => register(server, request),
        ("POST", ["api", "v1", "accounts", "login"]) => login(server, request),
        ("POST", ["api", "v1", "vaults"]) => create_vault(server, request),
        ("GET", ["api", "v1", "vaults"]) => list_vaults(server, request),
        ("POST", ["api", "v1", "vaults", vault_id, "items"]) => {
            create_item(server, request, vault_id)
        }
        ("GET", ["api", "v1", "vaults", vault_id, "items"]) => {
            list_items(server, request, vault_id)
        }
        ("POST", ["api", "v1", "vaults", vault_id, "members"]) => {
            add_vault_member(server, request, vault_id)
        }
        ("GET", ["api", "v1", "vaults", vault_id, "members"]) => {
            list_vault_members(server, request, vault_id)
        }
        ("DELETE", ["api", "v1", "vaults", vault_id, "members", member_account_id]) => {
            remove_vault_member(server, request, vault_id, member_account_id)
        }
        ("GET", ["api", "v1", "vaults", vault_id, "membership"]) => {
            vault_membership(server, request, vault_id)
        }
        ("PUT", ["api", "v1", "items", item_id]) => update_item(server, request, item_id),
        ("GET", ["api", "v1", "sync"]) => sync(server, request),
        ("POST", ["api", "v1", "import"]) => import_bundle(server, request),
        ("POST", ["api", "v1", "shares"]) => create_share(server, request),
        ("GET", ["api", "v1", "shares", token]) => fetch_share(server, request, token),
        ("DELETE", ["api", "v1", "shares", token]) => revoke_share(server, request, token),
        ("POST", ["api", "v1", "emergency", "contacts"]) => designate_contact(server, request),
        ("GET", ["api", "v1", "emergency", "contacts"]) => list_contacts(server, request),
        ("POST", ["api", "v1", "emergency", "requests"]) => {
            create_emergency_request(server, request)
        }
        ("GET", ["api", "v1", "emergency", "requests"]) => list_emergency_requests(server, request),
        ("POST", ["api", "v1", "emergency", "requests", id, "approve"]) => {
            approve_emergency_request(server, request, id)
        }
        ("POST", ["api", "v1", "emergency", "requests", id, "deny"]) => {
            deny_emergency_request(server, request, id)
        }
        ("POST", ["api", "v1", "emergency", "requests", id, "revoke"]) => {
            revoke_emergency_request(server, request, id)
        }
        ("POST", ["api", "v1", "emergency", "requests", id, "access-token"]) => {
            emergency_access_token(server, request, id)
        }
        ("GET", ["api", "v1", "emergency", "grants", id, "vaults"]) => {
            read_emergency_grant(server, request, id)
        }
        ("GET", ["api", "v1", "emergency", "audit"]) => emergency_audit(server, request),
        ("POST", ["api", "v1", "items", item_id, "aliases"]) => {
            create_item_alias(server, request, item_id)
        }
        ("GET", ["api", "v1", "items", item_id, "aliases"]) => {
            list_item_aliases(server, request, item_id)
        }
        ("POST", ["api", "v1", "items", item_id, "aliases", alias_id, "unbind"]) => {
            unbind_item_alias(server, request, item_id, alias_id)
        }
        ("DELETE", ["api", "v1", "items", item_id, "aliases", alias_id]) => {
            revoke_item_alias(server, request, item_id, alias_id)
        }
        ("POST", ["api", "v1", "items", item_id, "attachments"]) => {
            upload_attachment(server, request, item_id)
        }
        ("GET", ["api", "v1", "items", item_id, "attachments"]) => {
            list_attachments(server, request, item_id)
        }
        ("GET", ["api", "v1", "items", item_id, "attachments", attachment_id]) => {
            download_attachment(server, request, item_id, attachment_id)
        }
        ("DELETE", ["api", "v1", "items", item_id, "attachments", attachment_id]) => {
            delete_attachment(server, request, item_id, attachment_id)
        }
        _ => Response::error(404, "not found"),
    }
}

fn parse_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|_| Response::error(400, "request body is not valid JSON for this endpoint"))
}

fn compute_verifier(auth_token_b64: &str, auth_salt: &[u8]) -> Result<String, Response> {
    let token = B64
        .decode(auth_token_b64)
        .map_err(|_| Response::error(400, "auth_token is not valid base64"))?;
    let verifier = derive_key(&token, auth_salt, &VERIFIER_PARAMS)
        .map_err(|e| Response::error(500, &e.to_string()))?;
    Ok(B64.encode(&*verifier))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn session_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    B64.encode(hasher.finalize())
}

fn authenticate(server: &Server, request: &Request) -> Result<String, Response> {
    let header = request
        .header("authorization")
        .ok_or_else(|| Response::error(401, "missing session token"))?;
    let token = header
        .strip_prefix("Bearer ")
        .ok_or_else(|| Response::error(401, "malformed session token"))?;
    let store = server.store.lock().unwrap();
    let now = now_unix();
    if let Some(session) = store
        .sessions
        .iter()
        .find(|s| s.token_hash == session_hash(token) && s.expires_at > now)
    {
        return Ok(session.account_id.clone());
    }
    // Wave 2 — suite single sign-in: a session token issued by
    // il-auth-service is honored for the Pass account linked to that
    // identity. The auth service is asked over its introspection endpoint
    // (configured by IL_AUTH_INTROSPECT_URL, e.g.
    // http://127.0.0.1:8732/api/v1/introspect); when it is not configured,
    // only Pass-native sessions work, exactly as in Wave 1.
    if let Some(identity_id) = introspect_suite_token(token) {
        if let Some(account) = store
            .accounts
            .iter()
            .find(|a| a.identity_id.as_deref() == Some(identity_id.as_str()))
        {
            return Ok(account.id.clone());
        }
    }
    Err(Response::error(401, "invalid or expired session"))
}

/// Ask the suite auth service whether `token` is a live suite session.
/// Returns the identity id when active. Any failure — endpoint not
/// configured, unreachable, malformed answer — returns `None` (the caller
/// then refuses, exactly as for an unknown Pass session).
fn introspect_suite_token(token: &str) -> Option<String> {
    let url = std::env::var("IL_AUTH_INTROSPECT_URL").ok()?;
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    let body = json!({ "token": token }).to_string();
    let mut stream = TcpStream::connect(host).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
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

#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    enrollment: Enrollment,
    /// Suite identity id when enrolling through the unified suite (Wave 2).
    #[serde(default)]
    identity_id: Option<String>,
}

fn register(server: &Server, request: &Request) -> Response {
    let req: RegisterRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if req.email.trim().is_empty() || !req.email.contains('@') {
        return Response::error(400, "a valid email is required");
    }
    let auth_salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
    let verifier = match compute_verifier(&req.enrollment.auth_token, &auth_salt) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    if store.accounts.iter().any(|a| a.email == req.email) {
        return Response::error(409, "an account with this email already exists");
    }
    let account_id = Uuid::new_v4().to_string();
    store.accounts.push(AccountRow {
        id: account_id.clone(),
        identity_id: req.identity_id,
        email: req.email,
        kdf_salt: req.enrollment.kdf_salt,
        kdf_params: req.enrollment.kdf_params,
        auth_salt: B64.encode(auth_salt),
        auth_verifier: verifier,
        protected_account_key: req.enrollment.protected_account_key,
        created_at: now_unix(),
    });
    server.save(&store);
    Response::json(201, json!({ "account_id": account_id }))
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    auth_token: String,
}

fn login(server: &Server, request: &Request) -> Response {
    let req: LoginRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    let account = match store.accounts.iter().find(|a| a.email == req.email) {
        Some(a) => (
            a.id.clone(),
            a.kdf_salt.clone(),
            a.kdf_params,
            a.auth_salt.clone(),
            a.auth_verifier.clone(),
            a.protected_account_key.clone(),
        ),
        None => return Response::error(401, "invalid credentials"),
    };
    let (account_id, kdf_salt, kdf_params, auth_salt_b64, auth_verifier, protected_key) = account;
    let auth_salt = match B64.decode(&auth_salt_b64) {
        Ok(s) => s,
        Err(_) => return Response::error(500, "corrupt auth salt"),
    };
    let candidate = match compute_verifier(&req.auth_token, &auth_salt) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !constant_time_eq(candidate.as_bytes(), auth_verifier.as_bytes()) {
        return Response::error(401, "invalid credentials");
    }
    let session_token = B64.encode(il_crypto::random_bytes::<32>());
    store.sessions.push(SessionRow {
        token_hash: session_hash(&session_token),
        account_id,
        expires_at: now_unix() + SESSION_TTL_SECS,
    });
    let response = json!({
        "session_token": session_token,
        "kdf_salt": kdf_salt,
        "kdf_params": kdf_params,
        "protected_account_key": protected_key,
    });
    server.save(&store);
    Response::json(200, response)
}

fn create_vault(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let record: VaultRecord = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    if store.vaults.iter().any(|v| v.record.id == record.id) {
        return Response::error(409, "a vault with this id already exists");
    }
    store.vaults.push(VaultRow {
        account_id,
        record: record.clone(),
    });
    server.save(&store);
    Response::json(201, serde_json::to_value(record).unwrap())
}

fn list_vaults(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    // Owned vaults plus vaults shared with the caller (P-6).
    let records: Vec<&VaultRecord> = store
        .vaults
        .iter()
        .filter(|v| {
            v.account_id == account_id
                || store.vault_members.iter().any(|m| {
                    m.vault_id == v.record.id && m.member_account_id == account_id
                })
        })
        .map(|v| &v.record)
        .collect();
    Response::json(200, serde_json::to_value(records).unwrap())
}

fn vault_owned(store: &Store, vault_id: &str, account_id: &str) -> bool {
    store
        .vaults
        .iter()
        .any(|v| v.record.id == vault_id && v.account_id == account_id)
}

// ---------------------------------------------------------------------------
// Vault sharing (P-6)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AddVaultMemberRequest {
    member_account_id: String,
    permission: VaultPermission,
    #[serde(default)]
    wrapped_blob: Option<String>,
}

fn add_vault_member(server: &Server, request: &Request, vault_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: AddVaultMemberRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    // OWNER only: a member or outsider gets 404, never leaking existence.
    if !vault_owned(&store, vault_id, &account_id) {
        return Response::error(404, "vault not found");
    }
    if req.member_account_id == account_id {
        return Response::error(400, "cannot add yourself as a vault member");
    }
    if !store.accounts.iter().any(|a| a.id == req.member_account_id) {
        return Response::error(404, "member account not found");
    }
    let now = now_unix();
    if let Some(existing) = store
        .vault_members
        .iter_mut()
        .find(|m| m.vault_id == vault_id && m.member_account_id == req.member_account_id)
    {
        existing.permission = req.permission;
        existing.wrapped_blob = req.wrapped_blob;
        existing.updated_at = now;
        let body = vault_member_json(existing);
        server.save(&store);
        return Response::json(200, body);
    }
    let row = VaultMemberRow {
        vault_id: vault_id.to_string(),
        member_account_id: req.member_account_id,
        permission: req.permission,
        wrapped_blob: req.wrapped_blob,
        created_at: now,
        updated_at: now,
    };
    let body = vault_member_json(&row);
    store.vault_members.push(row);
    server.save(&store);
    Response::json(201, body)
}

fn list_vault_members(server: &Server, request: &Request, vault_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    if !vault_owned(&store, vault_id, &account_id) {
        return Response::error(404, "vault not found");
    }
    let members: Vec<Value> = store
        .vault_members
        .iter()
        .filter(|m| m.vault_id == vault_id)
        .map(vault_member_json)
        .collect();
    Response::json(200, serde_json::to_value(members).unwrap())
}

fn remove_vault_member(
    server: &Server,
    request: &Request,
    vault_id: &str,
    member_account_id: &str,
) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    let is_owner = vault_owned(&store, vault_id, &account_id);
    let is_self_leave = account_id == member_account_id;
    if !is_owner && !is_self_leave {
        return Response::error(404, "vault not found");
    }
    let Some(pos) = store
        .vault_members
        .iter()
        .position(|m| m.vault_id == vault_id && m.member_account_id == member_account_id)
    else {
        return Response::error(404, "vault member not found");
    };
    store.vault_members.remove(pos);
    server.save(&store);
    if is_owner {
        Response::json(200, json!({ "revoked": true }))
    } else {
        Response::json(200, json!({ "left": true }))
    }
}

fn vault_membership(server: &Server, request: &Request, vault_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    match vault_access(&store, vault_id, &account_id) {
        Some(VaultAccess::Owner) => Response::json(200, json!({ "role": "owner" })),
        Some(VaultAccess::Member(permission)) => {
            let row = store
                .vault_members
                .iter()
                .find(|m| m.vault_id == vault_id && m.member_account_id == account_id)
                .unwrap();
            Response::json(
                200,
                json!({
                    "role": "member",
                    "permission": permission,
                    "wrapped_blob": row.wrapped_blob,
                }),
            )
        }
        None => Response::error(404, "vault not found"),
    }
}

fn create_item(server: &Server, request: &Request, vault_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut item: StoredItem = match parse_body(request) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    match vault_access(&store, vault_id, &account_id) {
        None => return Response::error(404, "vault not found"),
        Some(access) if !access.can_write() => {
            return Response::error(403, "read-only vault member cannot create items")
        }
        Some(_) => {}
    }
    item.vault_id = vault_id.to_string();
    if store.items.iter().any(|i| i.id == item.id) {
        return Response::error(409, "an item with this id already exists");
    }
    store.items.push(item.clone());
    server.save(&store);
    Response::json(201, serde_json::to_value(item).unwrap())
}

fn list_items(server: &Server, request: &Request, vault_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let include_trashed = request
        .query
        .split('&')
        .any(|kv| kv == "include_trashed=true");
    let store = server.store.lock().unwrap();
    if vault_access(&store, vault_id, &account_id).is_none() {
        return Response::error(404, "vault not found");
    }
    let items: Vec<&StoredItem> = store
        .items
        .iter()
        .filter(|i| i.vault_id == vault_id && (include_trashed || i.deleted_at.is_none()))
        .collect();
    Response::json(200, serde_json::to_value(items).unwrap())
}

fn update_item(server: &Server, request: &Request, item_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut replacement: StoredItem = match parse_body(request) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    match vault_access(&store, &replacement.vault_id, &account_id) {
        None => return Response::error(404, "vault not found"),
        Some(access) if !access.can_write() => {
            return Response::error(403, "read-only vault member cannot update items")
        }
        Some(_) => {}
    }
    match store
        .items
        .iter_mut()
        .find(|i| i.id == item_id && i.vault_id == replacement.vault_id)
    {
        Some(existing) => {
            replacement.id = item_id.to_string();
            *existing = replacement.clone();
            server.save(&store);
            Response::json(200, serde_json::to_value(replacement).unwrap())
        }
        None => Response::error(404, "item not found"),
    }
}

#[derive(Deserialize)]
struct ImportRequest {
    /// Vault records the client created for this import (via
    /// `AccountKeys::create_vault`) that are not on the server yet. Vaults
    /// the client reused — matched by decrypted name against
    /// `GET /api/v1/vaults` — are simply absent here; their items below
    /// reference the existing vault ids.
    #[serde(default)]
    vaults: Vec<VaultRecord>,
    /// The import's items, encrypted client-side under their vault keys
    /// (`il_pass_core::import::encrypt_parsed_vault`).
    #[serde(default)]
    items: Vec<StoredItem>,
    /// The reconciliation report from `il_pass_core::import`.
    report: ImportReport,
}

fn import_bundle(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: ImportRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    // Reconciliation gate: the report is the artifact the migration is
    // audited against, so a bundle whose counts do not reconcile — or whose
    // payload does not match its own report — is refused whole.
    if !req.report.reconciles() {
        return Response::error(
            400,
            "import report does not reconcile: items_seen must equal items_imported + items_skipped",
        );
    }
    if req.items.len() != req.report.stored_item_count() {
        return Response::error(
            400,
            "import bundle item count does not match its report (items_imported + extra_items_created)",
        );
    }
    let mut store = server.store.lock().unwrap();
    // Vaults first: an id already stored for another account is a conflict;
    // an id already stored for this account is a reuse and is skipped.
    for record in &req.vaults {
        if let Some(existing) = store.vaults.iter().find(|v| v.record.id == record.id) {
            if existing.account_id != account_id {
                return Response::error(409, "a vault with this id already exists");
            }
        }
    }
    // Every item must target a vault this account owns or this bundle
    // creates — the same ownership rule as the per-item endpoint.
    for item in &req.items {
        let in_bundle = req.vaults.iter().any(|v| v.id == item.vault_id);
        if !in_bundle && !vault_owned(&store, &item.vault_id, &account_id) {
            return Response::error(404, "vault not found");
        }
    }
    for record in req.vaults {
        if !store.vaults.iter().any(|v| v.record.id == record.id) {
            store.vaults.push(VaultRow {
                account_id: account_id.clone(),
                record,
            });
        }
    }
    for item in req.items {
        if !store.items.iter().any(|i| i.id == item.id) {
            store.items.push(item);
        }
    }
    server.save(&store);
    Response::json(200, serde_json::to_value(&req.report).unwrap())
}

// ---------------------------------------------------------------------------
// Single-item sharing (P-7)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateShareRequest {
    item_id: String,
    /// Recipient key-wrapped item key material, produced client-side.
    /// Opaque to this service: stored and handed back verbatim.
    wrapped_blob: String,
    expires_at: i64,
    max_views: u32,
}

fn create_share(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: CreateShareRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if req.wrapped_blob.trim().is_empty() {
        return Response::error(400, "wrapped_blob is required");
    }
    if req.max_views == 0 {
        return Response::error(400, "max_views must be at least 1");
    }
    let mut store = server.store.lock().unwrap();
    // The shared item must exist and sit in a vault this account owns —
    // the same ownership rule as every other item endpoint. (An already
    // past `expires_at` is accepted: the share is simply born expired
    // and every fetch is a 404, which keeps expiry handling in one place.)
    let item = store.items.iter().find(|i| i.id == req.item_id);
    match item {
        Some(item) if vault_owned(&store, &item.vault_id, &account_id) => {}
        _ => return Response::error(404, "item not found"),
    }
    let token = B64URL.encode(il_crypto::random_bytes::<32>());
    store.shares.push(ShareRow {
        token_hash: session_hash(&token),
        account_id,
        item_id: req.item_id.clone(),
        wrapped_blob: req.wrapped_blob,
        expires_at: req.expires_at,
        max_views: req.max_views,
        views_used: 0,
        revoked: false,
        created_at: now_unix(),
    });
    server.save(&store);
    Response::json(
        201,
        json!({
            "token": token,
            "item_id": req.item_id,
            "expires_at": req.expires_at,
            "max_views": req.max_views,
            "views_remaining": req.max_views,
        }),
    )
}

/// Unauthenticated by design: the token is the capability. Unknown,
/// expired, exhausted, and revoked tokens are indistinguishable — all 404.
fn fetch_share(server: &Server, _request: &Request, token: &str) -> Response {
    let hash = session_hash(token);
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    let Some(share) = store.shares.iter_mut().find(|s| s.token_hash == hash) else {
        return Response::error(404, "share not found");
    };
    if !share.is_live(now) {
        return Response::error(404, "share not found");
    }
    share.views_used += 1;
    let response = json!({
        "item_id": share.item_id,
        "wrapped_blob": share.wrapped_blob,
        "expires_at": share.expires_at,
        "max_views": share.max_views,
        "views_remaining": share.max_views - share.views_used,
    });
    server.save(&store);
    Response::json(200, response)
}

fn revoke_share(server: &Server, request: &Request, token: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let hash = session_hash(token);
    let mut store = server.store.lock().unwrap();
    // Owner only: a share owned by someone else is a 404, not a 403, so
    // the endpoint does not confirm other accounts' share tokens exist.
    let Some(share) = store
        .shares
        .iter_mut()
        .find(|s| s.token_hash == hash && s.account_id == account_id)
    else {
        return Response::error(404, "share not found");
    };
    share.revoked = true;
    server.save(&store);
    Response::json(200, json!({ "revoked": true }))
}

// ---------------------------------------------------------------------------
// Hide-my-email aliases inside Pass (P-11): delegation to il-alias-service
// ---------------------------------------------------------------------------

/// Outcome of one delegated call to `il-alias-service`.
enum AliasCall {
    Responded(u16, Value),
    NotConfigured,
    Unavailable,
}

/// One raw HTTP/1.1 call to the alias service, in the same style as
/// the suite-introspection call above: the caller's Bearer token is
/// forwarded verbatim (suite sessions are honored by both services
/// through auth introspection), and any failure to reach the
/// service is reported, never papered over with a local alias.
fn alias_service_call(
    server: &Server,
    method: &str,
    path: &str,
    bearer: &str,
    body: Option<&Value>,
) -> AliasCall {
    let Some(base) = &server.alias_service_url else {
        return AliasCall::NotConfigured;
    };
    let Some(rest) = base.strip_prefix("http://") else {
        return AliasCall::Unavailable;
    };
    let (host, prefix) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    let full_path = format!("{prefix}{path}");
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut stream = match TcpStream::connect(host) {
        Ok(s) => s,
        Err(_) => return AliasCall::Unavailable,
    };
    let request = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return AliasCall::Unavailable;
    }
    let mut raw = String::new();
    if stream.read_to_string(&mut raw).is_err() {
        return AliasCall::Unavailable;
    }
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status == 0 {
        return AliasCall::Unavailable;
    }
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    AliasCall::Responded(status, value)
}

/// P-11 errors are typed `{error, code}`, matching the alias
/// service's error shape (the rest of this service predates that
/// shape and keeps its own).
fn alias_error(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

/// Propagate an alias-service refusal unchanged: same status, same
/// typed code, same message — Pass adds no interpretation of its own.
fn delegated_error(status: u16, body: &Value) -> Response {
    let code = body["code"].as_str().unwrap_or("alias_service_rejected");
    let message = body["error"]
        .as_str()
        .unwrap_or("il-alias-service rejected the request");
    alias_error(status, code, message)
}

fn bearer_of(request: &Request) -> Option<String> {
    request
        .header("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

/// The item must exist, sit in a vault this account owns, and be a
/// login — another account's item is a 404, never a 403, exactly as
/// on the other item endpoints. Returns (vault_id, kind).
fn owned_item_kind(store: &Store, account_id: &str, item_id: &str) -> Option<(String, ItemKind)> {
    let item = store.items.iter().find(|i| i.id == item_id)?;
    if !vault_owned(store, &item.vault_id, account_id) {
        return None;
    }
    Some((item.vault_id.clone(), item.kind))
}

#[derive(Deserialize, Default)]
struct CreateItemAliasRequest {
    /// Real mailbox the alias forwards to; defaults to the Pass
    /// account's own email. Ownership is the alias service's call.
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    label: Option<String>,
    /// Explicit local part on the alias domain; omitted = the alias
    /// service generates one (its collision-retry rules apply).
    #[serde(default)]
    local_part: Option<String>,
}

fn create_item_alias(server: &Server, request: &Request, item_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let Some(bearer) = bearer_of(request) else {
        return alias_error(401, "unauthorized", "missing or malformed session token");
    };
    let req: CreateItemAliasRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if server.alias_service_url.is_none() {
        return alias_error(
            409,
            "alias_service_not_configured",
            "IL_PASS_ALIAS_SERVICE_URL is not configured, so no alias can be created; nothing was stored",
        );
    }
    // Validate the item (and resolve the default target) without
    // holding the store lock across the delegated HTTP call.
    let (vault_id, target) = {
        let store = server.store.lock().unwrap();
        let Some((vault_id, kind)) = owned_item_kind(&store, &account_id, item_id) else {
            return alias_error(404, "not_found", "item not found");
        };
        if kind != ItemKind::Login {
            return alias_error(
                400,
                "item_not_login",
                "hide-my-email aliases bind to login items only",
            );
        }
        let default_target = store
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .map(|a| a.email.clone())
            .unwrap_or_default();
        (vault_id, req.target.clone().unwrap_or(default_target))
    };
    let mut body = json!({ "kind": "hide_my_email", "target": target });
    if let Some(label) = &req.label {
        body["label"] = json!(label);
    }
    if let Some(local_part) = &req.local_part {
        body["local_part"] = json!(local_part);
    }
    let (alias_id, alias_address, alias_state, alias_target) =
        match alias_service_call(server, "POST", "/api/v1/aliases", &bearer, Some(&body)) {
            AliasCall::NotConfigured => {
                return alias_error(
                    409,
                    "alias_service_not_configured",
                    "IL_PASS_ALIAS_SERVICE_URL is not configured, so no alias can be created; nothing was stored",
                )
            }
            AliasCall::Unavailable => {
                return alias_error(
                    502,
                    "alias_service_unavailable",
                    "il-alias-service could not be reached; no alias was created and nothing was stored",
                )
            }
            AliasCall::Responded(201, body) => (
                body["id"].as_str().unwrap_or_default().to_string(),
                body["address"].as_str().unwrap_or_default().to_string(),
                body["state"].as_str().unwrap_or_default().to_string(),
                body["target"].as_str().unwrap_or_default().to_string(),
            ),
            AliasCall::Responded(status, body) => return delegated_error(status, &body),
        };
    if alias_id.is_empty() || alias_address.is_empty() {
        return alias_error(
            502,
            "alias_service_unavailable",
            "il-alias-service answered without an alias id/address; nothing was stored",
        );
    }
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    // Re-validate under the lock: the item may have been trashed or
    // moved while the delegated call was in flight.
    let Some((vault_id_now, _)) = owned_item_kind(&store, &account_id, item_id) else {
        return alias_error(404, "not_found", "item not found");
    };
    debug_assert_eq!(vault_id_now, vault_id);
    if let Some(existing) = store
        .item_aliases
        .iter()
        .find(|r| r.account_id == account_id && r.alias_id == alias_id)
    {
        return Response::json(201, item_alias_json(existing));
    }
    let row = ItemAliasRow {
        account_id,
        vault_id,
        item_id: item_id.to_string(),
        alias_id,
        alias_address,
        target: alias_target,
        label: req.label.clone(),
        alias_state,
        bound: true,
        created_at: now,
        updated_at: now,
    };
    let view = item_alias_json(&row);
    store.item_aliases.push(row);
    server.save(&store);
    Response::json(201, view)
}

fn list_item_aliases(server: &Server, request: &Request, item_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let include_unbound = request
        .query
        .split('&')
        .any(|kv| kv == "include_unbound=true");
    let store = server.store.lock().unwrap();
    if owned_item_kind(&store, &account_id, item_id).is_none() {
        return alias_error(404, "not_found", "item not found");
    }
    let rows: Vec<Value> = store
        .item_aliases
        .iter()
        .filter(|r| {
            r.account_id == account_id && r.item_id == item_id && (include_unbound || r.bound)
        })
        .map(item_alias_json)
        .collect();
    Response::json(200, serde_json::to_value(rows).unwrap())
}

/// Unbind ONLY: the binding leaves the item; the alias record in
/// the alias service is deliberately untouched (it stays active
/// there). Revocation is the DELETE endpoint below.
fn unbind_item_alias(
    server: &Server,
    request: &Request,
    item_id: &str,
    alias_id: &str,
) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    let Some(row) = store.item_aliases.iter_mut().find(|r| {
        r.account_id == account_id && r.item_id == item_id && r.alias_id == alias_id
    }) else {
        return alias_error(404, "not_found", "alias binding not found");
    };
    row.bound = false;
    row.updated_at = now_unix();
    let view = item_alias_json(row);
    server.save(&store);
    Response::json(200, view)
}

/// Revoke: delete the alias in the alias service (tombstone
/// semantics there), then mark the binding `deleted` + unbound
/// here. If the alias service refuses or cannot be reached, the
/// binding is left exactly as it was — a revoke is never claimed
/// locally that did not happen in the registry that owns the alias.
/// An alias already absent there (404) counts as revoked: the
/// binding lands in the same end state.
fn revoke_item_alias(
    server: &Server,
    request: &Request,
    item_id: &str,
    alias_id: &str,
) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let Some(bearer) = bearer_of(request) else {
        return alias_error(401, "unauthorized", "missing or malformed session token");
    };
    {
        let store = server.store.lock().unwrap();
        let exists = store.item_aliases.iter().any(|r| {
            r.account_id == account_id
                && r.item_id == item_id
                && r.alias_id == alias_id
                && r.alias_state != "deleted"
        });
        if !exists {
            return alias_error(404, "not_found", "alias binding not found");
        }
    }
    let path = format!("/api/v1/aliases/{alias_id}");
    match alias_service_call(server, "DELETE", &path, &bearer, None) {
        AliasCall::NotConfigured => {
            return alias_error(
                409,
                "alias_service_not_configured",
                "IL_PASS_ALIAS_SERVICE_URL is not configured, so the alias cannot be revoked; the binding is unchanged",
            )
        }
        AliasCall::Unavailable => {
            return alias_error(
                502,
                "alias_service_unavailable",
                "il-alias-service could not be reached; the alias was not revoked and the binding is unchanged",
            )
        }
        AliasCall::Responded(200, _) | AliasCall::Responded(404, _) => {}
        AliasCall::Responded(status, body) => return delegated_error(status, &body),
    }
    let mut store = server.store.lock().unwrap();
    let Some(row) = store.item_aliases.iter_mut().find(|r| {
        r.account_id == account_id && r.item_id == item_id && r.alias_id == alias_id
    }) else {
        return alias_error(404, "not_found", "alias binding not found");
    };
    row.alias_state = "deleted".to_string();
    row.bound = false;
    row.updated_at = now_unix();
    let view = item_alias_json(row);
    server.save(&store);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Drive-backed attachments (P-8)
// ---------------------------------------------------------------------------

fn attachment_error(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

/// Resolve item access for attachments: returns (access, vault_id)
/// or None for nonexistent/trashed item or no vault access (404).
fn item_access(store: &Store, account_id: &str, item_id: &str) -> Option<(VaultAccess, String)> {
    let item = store.items.iter().find(|i| i.id == item_id)?;
    if item.deleted_at.is_some() {
        return None;
    }
    let access = vault_access(store, &item.vault_id, account_id)?;
    Some((access, item.vault_id.clone()))
}

enum DriveCall {
    Responded(u16, Vec<u8>),
    NotConfigured,
    Unavailable,
}

/// One raw HTTP/1.1 call to il-drive-service using the configured
/// service token (not the caller's Pass session).
fn drive_call(
    server: &Server,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: &str,
) -> DriveCall {
    let Some(base) = &server.drive_service_url else {
        return DriveCall::NotConfigured;
    };
    let Some(rest) = base.strip_prefix("http://") else {
        return DriveCall::Unavailable;
    };
    let (host, prefix) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    let full_path = format!("{prefix}{path}");
    let body_bytes = body.unwrap_or(&[]);
    let mut stream = match TcpStream::connect(host) {
        Ok(s) => s,
        Err(_) => return DriveCall::Unavailable,
    };
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_bytes.len()
    );
    if let Some(token) = &server.drive_token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");
    if stream.write_all(req.as_bytes()).is_err() || stream.write_all(body_bytes).is_err() {
        return DriveCall::Unavailable;
    }
    let mut raw = Vec::new();
    if stream.read_to_end(&mut raw).is_err() {
        return DriveCall::Unavailable;
    }
    let status: u16 = String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status == 0 {
        return DriveCall::Unavailable;
    }
    // Split headers/body on \r\n\r\n in bytes (blob body handling is
    // via Drive's JSON envelope, but keep this byte-safe anyway).
    let body_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    DriveCall::Responded(status, raw[body_pos..].to_vec())
}

fn drive_not_configured() -> Response {
    attachment_error(
        503,
        "drive_not_configured",
        "IL_PASS_DRIVE_URL is not configured, so attachment content cannot be stored or fetched; nothing was stored",
    )
}

fn drive_unavailable() -> Response {
    attachment_error(
        502,
        "drive_unavailable",
        "il-drive-service could not be reached or refused the blob operation; nothing was stored",
    )
}

#[derive(Deserialize)]
struct UploadAttachmentRequest {
    name_ciphertext: String,
    content_base64: String,
}

fn upload_attachment(server: &Server, request: &Request, item_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: UploadAttachmentRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if req.name_ciphertext.trim().is_empty() {
        return attachment_error(400, "invalid_attachment", "name_ciphertext is required");
    }
    let bytes = match B64.decode(&req.content_base64) {
        Ok(b) => b,
        Err(_) => {
            return attachment_error(
                400,
                "invalid_base64",
                "content_base64 is not valid base64",
            )
        }
    };
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return attachment_error(
            400,
            "attachment_too_large",
            "attachment ciphertext exceeds the 10 MiB cap",
        );
    }
    // Access check before any Drive work.
    let vault_id = {
        let store = server.store.lock().unwrap();
        match item_access(&store, &account_id, item_id) {
            None => return Response::error(404, "item not found"),
            Some((access, vault_id)) => {
                if !access.can_write() {
                    return Response::error(
                        403,
                        "read-only vault member cannot upload attachments",
                    );
                }
                vault_id
            }
        }
    };
    if server.drive_service_url.is_none() {
        return drive_not_configured();
    }
    let attachment_id = Uuid::new_v4().to_string();
    let drive_ref = format!("pass-attachments-{attachment_id}");
    let sha256 = sha256_hex(&bytes);
    // Drive requires a registered file node for a blob_ref: register
    // first (name is the opaque drive_ref, never a file name), then
    // PUT the raw ciphertext bytes.
    let register_body = json!({
        "name": drive_ref,
        "parent_id": null,
        "size_bytes": bytes.len(),
        "blob_ref": drive_ref,
    })
    .to_string();
    match drive_call(
        server,
        "POST",
        "/api/v1/files",
        Some(register_body.as_bytes()),
        "application/json",
    ) {
        DriveCall::NotConfigured => return drive_not_configured(),
        DriveCall::Unavailable => return drive_unavailable(),
        DriveCall::Responded(201, _) => {}
        DriveCall::Responded(_, _) => return drive_unavailable(),
    }
    let put_path = format!("/api/v1/blobs/{drive_ref}");
    match drive_call(server, "PUT", &put_path, Some(&bytes), "application/octet-stream") {
        DriveCall::NotConfigured => return drive_not_configured(),
        DriveCall::Unavailable => return drive_unavailable(),
        DriveCall::Responded(201, _) => {}
        DriveCall::Responded(_, _) => return drive_unavailable(),
    }
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    // Re-validate under lock after the Drive calls.
    match item_access(&store, &account_id, item_id) {
        None => return Response::error(404, "item not found"),
        Some((access, _)) if !access.can_write() => {
            return Response::error(403, "read-only vault member cannot upload attachments")
        }
        Some(_) => {}
    }
    let row = AttachmentRow {
        attachment_id: attachment_id.clone(),
        item_id: item_id.to_string(),
        vault_id,
        name_ciphertext: req.name_ciphertext,
        size_bytes: bytes.len() as u64,
        sha256,
        drive_ref,
        created_at: now,
    };
    let view = attachment_json(&row);
    store.attachments.push(row);
    server.save(&store);
    Response::json(201, view)
}

fn list_attachments(server: &Server, request: &Request, item_id: &str) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    if item_access(&store, &account_id, item_id).is_none() {
        return Response::error(404, "item not found");
    }
    let rows: Vec<Value> = store
        .attachments
        .iter()
        .filter(|r| r.item_id == item_id)
        .map(attachment_json)
        .collect();
    Response::json(200, serde_json::to_value(rows).unwrap())
}

fn download_attachment(
    server: &Server,
    request: &Request,
    item_id: &str,
    attachment_id: &str,
) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let row = {
        let store = server.store.lock().unwrap();
        if item_access(&store, &account_id, item_id).is_none() {
            return Response::error(404, "item not found");
        }
        match store
            .attachments
            .iter()
            .find(|r| r.item_id == item_id && r.attachment_id == attachment_id)
        {
            Some(r) => r.clone(),
            None => return Response::error(404, "attachment not found"),
        }
    };
    if server.drive_service_url.is_none() {
        return drive_not_configured();
    }
    let get_path = format!("/api/v1/blobs/{}", row.drive_ref);
    let body = match drive_call(server, "GET", &get_path, None, "application/json") {
        DriveCall::NotConfigured => return drive_not_configured(),
        DriveCall::Unavailable => return drive_unavailable(),
        DriveCall::Responded(200, b) => b,
        DriveCall::Responded(404, _) => return Response::error(404, "attachment blob not found"),
        DriveCall::Responded(_, _) => return drive_unavailable(),
    };
    // Drive returns a JSON envelope { blob_ref, size_bytes, data_base64 }.
    let envelope: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return drive_unavailable(),
    };
    let Some(data_b64) = envelope["data_base64"].as_str() else {
        return drive_unavailable();
    };
    let bytes = match B64.decode(data_b64) {
        Ok(b) => b,
        Err(_) => return drive_unavailable(),
    };
    if sha256_hex(&bytes) != row.sha256 || bytes.len() as u64 != row.size_bytes {
        return attachment_error(
            500,
            "attachment_integrity_failed",
            "attachment ciphertext fetched from Drive does not match the stored SHA-256",
        );
    }
    let mut view = attachment_json(&row);
    view["content_base64"] = json!(B64.encode(&bytes));
    Response::json(200, view)
}

fn delete_attachment(
    server: &Server,
    request: &Request,
    item_id: &str,
    attachment_id: &str,
) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut store = server.store.lock().unwrap();
    match item_access(&store, &account_id, item_id) {
        None => return Response::error(404, "item not found"),
        Some((access, _)) => {
            if !access.can_write() {
                return Response::error(
                    403,
                    "read-only vault member cannot delete attachments",
                );
            }
        }
    }
    let Some(pos) = store
        .attachments
        .iter()
        .position(|r| r.item_id == item_id && r.attachment_id == attachment_id)
    else {
        return Response::error(404, "attachment not found");
    };
    store.attachments.remove(pos);
    server.save(&store);
    // Best-effort blob cleanup: Drive has no blob DELETE, so the blob
    // and its file registration remain orphaned in Drive (documented
    // remainder in the module header). The Pass record is gone.
    Response::json(200, json!({ "deleted": true }))
}

// ---------------------------------------------------------------------------
// Emergency access (P-12)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DesignateContactRequest {
    contact_account_id: String,
    wait_days: u32,
    scope: EmergencyScope,
    /// The key-wrapping slot (opaque, owner-client-produced; see
    /// `EmergencyContactRow::wrap_blob`).
    #[serde(default)]
    wrap_blob: Option<String>,
}

fn designate_contact(server: &Server, request: &Request) -> Response {
    let owner_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: DesignateContactRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if req.contact_account_id == owner_id {
        return Response::error(400, "an account cannot be its own emergency contact");
    }
    if req.wait_days > EMERGENCY_MAX_WAIT_DAYS {
        return Response::error(400, "wait_days is too large");
    }
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    if !store
        .accounts
        .iter()
        .any(|a| a.id == req.contact_account_id)
    {
        return Response::error(404, "contact account not found");
    }
    // Re-designating the same contact replaces the previous terms.
    store.emergency_contacts.retain(|c| {
        !(c.owner_account_id == owner_id && c.contact_account_id == req.contact_account_id)
    });
    let contact = EmergencyContactRow {
        owner_account_id: owner_id.clone(),
        contact_account_id: req.contact_account_id,
        wait_days: req.wait_days,
        scope: req.scope,
        wrap_blob: req.wrap_blob,
        created_at: now,
    };
    let body = emergency_contact_json(&contact);
    store.emergency_contacts.push(contact);
    push_audit(
        &mut store,
        &owner_id,
        &owner_id,
        None,
        "contact_designated",
        now,
    );
    server.save(&store);
    Response::json(201, body)
}

fn list_contacts(server: &Server, request: &Request) -> Response {
    let owner_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    let contacts: Vec<Value> = store
        .emergency_contacts
        .iter()
        .filter(|c| c.owner_account_id == owner_id)
        .map(emergency_contact_json)
        .collect();
    Response::json(200, serde_json::to_value(contacts).unwrap())
}

#[derive(Deserialize)]
struct CreateEmergencyRequest {
    owner_account_id: String,
}

fn create_emergency_request(server: &Server, request: &Request) -> Response {
    let contact_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let req: CreateEmergencyRequest = match parse_body(request) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    // Only a designated contact of this owner may request — anyone else
    // (a third account, an undesignated account, the owner themself)
    // is refused, and the refusal does not confirm designations exist.
    let Some(designation) = store
        .emergency_contacts
        .iter()
        .find(|c| c.owner_account_id == req.owner_account_id && c.contact_account_id == contact_id)
    else {
        return Response::error(403, "not a designated emergency contact for this account");
    };
    let (wait_days, scope, wrap_blob) = (
        designation.wait_days,
        designation.scope,
        designation.wrap_blob.clone(),
    );
    // Refresh this pair's existing requests, then refuse a duplicate
    // live (pending or active) request.
    let ids: Vec<String> = store
        .emergency_requests
        .iter()
        .filter(|r| {
            r.owner_account_id == req.owner_account_id && r.contact_account_id == contact_id
        })
        .map(|r| r.id.clone())
        .collect();
    for id in &ids {
        refresh_emergency_by_id(&mut store, id, now);
    }
    if store.emergency_requests.iter().any(|r| {
        r.owner_account_id == req.owner_account_id
            && r.contact_account_id == contact_id
            && matches!(r.status, EmergencyStatus::Pending | EmergencyStatus::Active)
    }) {
        return Response::error(
            409,
            "a live emergency request already exists for this contact",
        );
    }
    let mut row = EmergencyRequestRow {
        id: Uuid::new_v4().to_string(),
        owner_account_id: req.owner_account_id.clone(),
        contact_account_id: contact_id.clone(),
        scope,
        wait_days,
        wrap_blob,
        status: EmergencyStatus::Pending,
        requested_at: now,
        activated_at: None,
        grant_expires_at: None,
        grant_token_hash: None,
    };
    // A zero-day wait activates in the same instant it is requested.
    let transition = refresh_emergency(&mut row, now);
    let body = emergency_request_json(&row);
    let request_id = row.id.clone();
    store.emergency_requests.push(row);
    push_audit(
        &mut store,
        &req.owner_account_id,
        &contact_id,
        Some(&request_id),
        "access_requested",
        now,
    );
    if let Some(event) = transition {
        push_audit(
            &mut store,
            &req.owner_account_id,
            &contact_id,
            Some(&request_id),
            event,
            now,
        );
    }
    server.save(&store);
    Response::json(201, body)
}

fn list_emergency_requests(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    let ids: Vec<String> = store
        .emergency_requests
        .iter()
        .filter(|r| r.owner_account_id == account_id || r.contact_account_id == account_id)
        .map(|r| r.id.clone())
        .collect();
    for id in &ids {
        refresh_emergency_by_id(&mut store, id, now);
    }
    server.save(&store);
    let requests: Vec<Value> = store
        .emergency_requests
        .iter()
        .filter(|r| r.owner_account_id == account_id || r.contact_account_id == account_id)
        .map(emergency_request_json)
        .collect();
    Response::json(200, serde_json::to_value(requests).unwrap())
}

/// Shared owner-action plumbing for approve / deny / revoke: the caller
/// must be the request's owner (anyone else gets a 404, so the endpoint
/// does not confirm other accounts' request ids exist), and time-based
/// transitions land before the owner's action is applied.
fn owner_emergency_action(
    server: &Server,
    request: &Request,
    request_id: &str,
    action: &str,
) -> Response {
    let owner_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    refresh_emergency_by_id(&mut store, request_id, now);
    let Some(req) = store
        .emergency_requests
        .iter_mut()
        .find(|r| r.id == request_id && r.owner_account_id == owner_id)
    else {
        return Response::error(404, "emergency request not found");
    };
    let result = match action {
        "approve" => approve_emergency(req, now),
        "deny" => deny_emergency(req),
        "revoke" => revoke_emergency(req),
        _ => unreachable!(),
    };
    if let Err(message) = result {
        return Response::error(409, message);
    }
    // Approval mints the grant access token and returns it exactly once
    // (only its hash is stored).
    let mut access_token: Option<String> = None;
    if action == "approve" {
        let token = B64URL.encode(il_crypto::random_bytes::<32>());
        if let Some(req) = store
            .emergency_requests
            .iter_mut()
            .find(|r| r.id == request_id)
        {
            req.grant_token_hash = Some(session_hash(&token));
        }
        access_token = Some(token);
    }
    let event = match action {
        "approve" => "approved",
        "deny" => "denied",
        _ => "revoked",
    };
    push_audit(
        &mut store,
        &owner_id,
        &owner_id,
        Some(request_id),
        event,
        now,
    );
    let body = store
        .emergency_requests
        .iter()
        .find(|r| r.id == request_id)
        .map(|req| {
            let mut body = emergency_request_json(req);
            if let Some(token) = &access_token {
                body["access_token"] = json!(token);
            }
            body
        })
        .unwrap();
    server.save(&store);
    Response::json(200, body)
}

fn approve_emergency_request(server: &Server, request: &Request, id: &str) -> Response {
    owner_emergency_action(server, request, id, "approve")
}

fn deny_emergency_request(server: &Server, request: &Request, id: &str) -> Response {
    owner_emergency_action(server, request, id, "deny")
}

fn revoke_emergency_request(server: &Server, request: &Request, id: &str) -> Response {
    owner_emergency_action(server, request, id, "revoke")
}

/// The contact mints (rotating) the grant access token once the grant
/// is active — by approval or by the wait period having elapsed.
fn emergency_access_token(server: &Server, request: &Request, request_id: &str) -> Response {
    let contact_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    refresh_emergency_by_id(&mut store, request_id, now);
    let Some(req) = store
        .emergency_requests
        .iter_mut()
        .find(|r| r.id == request_id && r.contact_account_id == contact_id)
    else {
        return Response::error(404, "emergency request not found");
    };
    if req.status == EmergencyStatus::Pending {
        return Response::json(
            403,
            json!({
                "error": "emergency grant is still pending",
                "status": "pending",
                "activates_at": req.activates_at(),
            }),
        );
    }
    if !req.is_active_at(now) {
        return Response::error(403, "emergency grant is not active");
    }
    let token = B64URL.encode(il_crypto::random_bytes::<32>());
    req.grant_token_hash = Some(session_hash(&token));
    let (owner, scope, expires) = (
        req.owner_account_id.clone(),
        req.scope,
        req.grant_expires_at,
    );
    push_audit(
        &mut store,
        &owner,
        &contact_id,
        Some(request_id),
        "grant_token_issued",
        now,
    );
    server.save(&store);
    Response::json(
        200,
        json!({
            "access_token": token,
            "scope": scope,
            "grant_expires_at": expires,
        }),
    )
}

/// The grant read path. Bearer is the scoped grant access token, or the
/// contact's own session. Scope is enforced here: `view_only` never
/// returns item ciphertexts; `takeover` does. Everything returned is
/// ciphertext + the opaque wrap slot — the server can decrypt nothing.
fn read_emergency_grant(server: &Server, request: &Request, request_id: &str) -> Response {
    let now = now_unix();
    // Snapshot + refresh the request without holding the lock across
    // `authenticate` (which locks the store itself).
    let snapshot = {
        let mut store = server.store.lock().unwrap();
        refresh_emergency_by_id(&mut store, request_id, now);
        server.save(&store);
        store
            .emergency_requests
            .iter()
            .find(|r| r.id == request_id)
            .map(|r| {
                (
                    r.owner_account_id.clone(),
                    r.contact_account_id.clone(),
                    r.scope,
                    r.status,
                    r.activates_at(),
                    r.is_active_at(now),
                    r.wrap_blob.clone(),
                    r.grant_token_hash.clone(),
                )
            })
    };
    let Some((owner_id, contact_id, scope, status, activates_at, active, wrap_blob, token_hash)) =
        snapshot
    else {
        return Response::error(404, "emergency grant not found");
    };
    if status == EmergencyStatus::Pending {
        return Response::json(
            403,
            json!({
                "error": "emergency grant is still pending",
                "status": "pending",
                "activates_at": activates_at,
            }),
        );
    }
    if !active {
        return Response::error(403, "emergency grant is not active");
    }
    // Authorize the caller: grant token, or the contact's own session.
    let bearer = request
        .header("authorization")
        .and_then(|h| h.strip_prefix("Bearer "));
    let via_token = match (bearer, &token_hash) {
        (Some(token), Some(hash)) => {
            constant_time_eq(session_hash(token).as_bytes(), hash.as_bytes())
        }
        _ => false,
    };
    if !via_token {
        match authenticate(server, request) {
            Ok(account_id) if account_id == contact_id => {}
            _ => return Response::error(403, "not the grant's contact"),
        }
    }
    let store = server.store.lock().unwrap();
    let vaults: Vec<&VaultRecord> = store
        .vaults
        .iter()
        .filter(|v| v.account_id == owner_id)
        .map(|v| &v.record)
        .collect();
    let vault_ids: Vec<String> = vaults.iter().map(|v| v.id.clone()).collect();
    // Scope enforcement: view-only grants never receive item ciphertexts.
    let items: Vec<&StoredItem> = if scope == EmergencyScope::Takeover {
        store
            .items
            .iter()
            .filter(|i| vault_ids.contains(&i.vault_id))
            .collect()
    } else {
        Vec::new()
    };
    Response::json(
        200,
        json!({
            "owner_account_id": owner_id,
            "scope": scope,
            "wrap_blob": wrap_blob,
            "vaults": serde_json::to_value(vaults).unwrap(),
            "items": serde_json::to_value(items).unwrap(),
        }),
    )
}

fn emergency_audit(server: &Server, request: &Request) -> Response {
    let owner_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let now = now_unix();
    let mut store = server.store.lock().unwrap();
    // Land any pending time-based transitions first so the audit list
    // the owner reads is current.
    let ids: Vec<String> = store
        .emergency_requests
        .iter()
        .filter(|r| r.owner_account_id == owner_id)
        .map(|r| r.id.clone())
        .collect();
    for id in &ids {
        refresh_emergency_by_id(&mut store, id, now);
    }
    server.save(&store);
    let entries: Vec<Value> = store
        .emergency_audit
        .iter()
        .filter(|a| a.owner_account_id == owner_id)
        .map(|a| {
            json!({
                "owner_account_id": a.owner_account_id,
                "actor_account_id": a.actor_account_id,
                "request_id": a.request_id,
                "event": a.event,
                "at": a.at,
            })
        })
        .collect();
    Response::json(200, serde_json::to_value(entries).unwrap())
}

fn sync(server: &Server, request: &Request) -> Response {
    let account_id = match authenticate(server, request) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let store = server.store.lock().unwrap();
    // Owned vaults plus vaults shared with the caller (P-6).
    let is_accessible = |v: &VaultRow| {
        v.account_id == account_id
            || store.vault_members.iter().any(|m| {
                m.vault_id == v.record.id && m.member_account_id == account_id
            })
    };
    let vault_ids: Vec<String> = store
        .vaults
        .iter()
        .filter(|v| is_accessible(v))
        .map(|v| v.record.id.clone())
        .collect();
    let vaults: Vec<&VaultRecord> = store
        .vaults
        .iter()
        .filter(|v| is_accessible(v))
        .map(|v| &v.record)
        .collect();
    let items: Vec<&StoredItem> = store
        .items
        .iter()
        .filter(|i| vault_ids.contains(&i.vault_id))
        .collect();
    // P-11: the account's bound alias bindings ride along so a
    // syncing client sees each login's aliases with its items.
    let item_aliases: Vec<Value> = store
        .item_aliases
        .iter()
        .filter(|r| r.account_id == account_id && r.bound)
        .map(item_alias_json)
        .collect();
    // P-8: attachment metadata (no content) for accessible items.
    let item_attachments: Vec<Value> = store
        .attachments
        .iter()
        .filter(|r| vault_ids.contains(&r.vault_id))
        .map(attachment_json)
        .collect();
    Response::json(
        200,
        json!({
            "vaults": serde_json::to_value(vaults).unwrap(),
            "items": serde_json::to_value(items).unwrap(),
            "item_aliases": item_aliases,
            "item_attachments": item_attachments,
        }),
    )
}

#[cfg(test)]
mod emergency_tests {
    use super::*;

    const T0: i64 = 1_700_000_000;
    const DAY: i64 = 24 * 60 * 60;

    fn pending_request(wait_days: u32) -> EmergencyRequestRow {
        EmergencyRequestRow {
            id: "req-1".to_string(),
            owner_account_id: "owner".to_string(),
            contact_account_id: "contact".to_string(),
            scope: EmergencyScope::ViewOnly,
            wait_days,
            wrap_blob: Some("opaque-wrap".to_string()),
            status: EmergencyStatus::Pending,
            requested_at: T0,
            activated_at: None,
            grant_expires_at: None,
            grant_token_hash: None,
        }
    }

    #[test]
    fn wait_period_activation_with_explicit_time() {
        let mut req = pending_request(7);
        // Before the deadline: no transition, not active.
        assert_eq!(refresh_emergency(&mut req, T0 + 7 * DAY - 1), None);
        assert_eq!(req.status, EmergencyStatus::Pending);
        assert!(!req.is_active_at(T0 + 7 * DAY - 1));
        // At the deadline: auto-activation, stamped at the deadline.
        assert_eq!(
            refresh_emergency(&mut req, T0 + 7 * DAY),
            Some("auto_activated")
        );
        assert_eq!(req.status, EmergencyStatus::Active);
        assert_eq!(req.activated_at, Some(T0 + 7 * DAY));
        assert_eq!(
            req.grant_expires_at,
            Some(T0 + 7 * DAY + EMERGENCY_GRANT_TTL_SECS)
        );
        assert!(req.is_active_at(T0 + 7 * DAY));
        // After the grant TTL: expired, and the token slot is cleared.
        req.grant_token_hash = Some("hash".to_string());
        let after = T0 + 7 * DAY + EMERGENCY_GRANT_TTL_SECS;
        assert_eq!(refresh_emergency(&mut req, after), Some("grant_expired"));
        assert_eq!(req.status, EmergencyStatus::Expired);
        assert!(!req.is_active_at(after));
        assert!(req.grant_token_hash.is_none());
    }

    #[test]
    fn deny_kills_the_request_permanently() {
        let mut req = pending_request(1);
        assert!(deny_emergency(&mut req).is_ok());
        // However much time passes, a denied request never activates.
        assert_eq!(refresh_emergency(&mut req, T0 + 365 * DAY), None);
        assert_eq!(req.status, EmergencyStatus::Denied);
        assert!(!req.is_active_at(T0 + 365 * DAY));
        // And it cannot be approved or denied again.
        assert!(approve_emergency(&mut req, T0).is_err());
        assert!(deny_emergency(&mut req).is_err());
    }

    #[test]
    fn approve_is_immediate_and_revoke_kills_mid_grant() {
        let mut req = pending_request(30);
        // Approval ignores the 30-day wait entirely.
        assert!(approve_emergency(&mut req, T0 + 60).is_ok());
        assert_eq!(req.status, EmergencyStatus::Active);
        assert_eq!(req.activated_at, Some(T0 + 60));
        assert!(req.is_active_at(T0 + 61));
        // Revocation mid-grant kills it at once, token and all.
        req.grant_token_hash = Some("hash".to_string());
        assert!(revoke_emergency(&mut req).is_ok());
        assert_eq!(req.status, EmergencyStatus::Revoked);
        assert!(!req.is_active_at(T0 + 62));
        assert!(req.grant_token_hash.is_none());
        assert_eq!(refresh_emergency(&mut req, T0 + 365 * DAY), None);
        assert_eq!(req.status, EmergencyStatus::Revoked);
    }
}
