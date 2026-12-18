//! `il-contacts-service` — Interstitium Contacts: the account-scoped
//! contacts service over `il-contacts-core` (spec §2.4, rows K-1..K-8).
//! The twin of `il-calendar-service` (lane L-62), built in lane L-65.
//!
//! Implemented in this slice:
//!
//! - **K-1 address books** — create / get / list / update / delete
//!   over the core's [`AddressBook`]. Multiple books per owner; books
//!   are fully separate collections and nothing ever merges them.
//! - **K-1 sharing** — per-book grants of the core's [`BookRole`]
//!   `Viewer` / `Editor`, stored as the core's [`BookAclEntry`]
//!   records (`POST/GET /api/v1/books/{id}/shares`,
//!   `DELETE .../shares/{principal}`) and enforced on every read and
//!   write: a Viewer may read, search, list groups and export but may
//!   not create / edit / trash / restore contacts, manage shares or
//!   modify the book (`403`); an Editor may do everything except
//!   update / delete the book itself and is, per the core's grant
//!   rule, allowed to grant and revoke; a caller with no access
//!   cannot distinguish the book from a nonexistent one (`404`
//!   isolation, the suite pattern). The owner is implicitly `Owner`
//!   and can never be granted or revoked, exactly as in the core.
//! - **K-2 full vCard fields** — contact CRUD on the core's
//!   [`Contact`] / [`ContactDraft`] model (formatted + structured
//!   name, org, title, typed emails / phones, structured addresses,
//!   urls, birthday, anniversary, notes, groups, `photo_ref`). Draft
//!   validation (name, birthday / anniversary shape) is run through
//!   a scratch core
//!   [`ContactsStore`] so the core — not this service — is the
//!   validator. Contact views carry the core's [`contact_etag`];
//!   `PUT` / `DELETE` honor an `If-Match` header against that ETag
//!   (stale → `412`, the core's `PreconditionFailed`).
//! - **K-3 groups / labels** — groups ride the core model as
//!   `Contact::groups` (vCard `CATEGORIES`). `GET
//!   /api/v1/books/{id}/groups` lists each group with its live
//!   contact count; contact listing and search filter by group
//!   (exact name, case-insensitive — the core search rule).
//! - **K-4 search, duplicates, favorites** — `GET
//!   /api/v1/books/{id}/search?q=&group=&favorite=` is a
//!   **service-level scan implementing the core search's documented
//!   semantics exactly** (case-insensitive substring over formatted
//!   name, structured name parts, org, email values and phone
//!   values; optional group filter; the book's deterministic order).
//!   It is a scan, not a call into `ContactsStore::search`, for the
//!   same reason the calendar service does not persist a core store:
//!   `ContactsStore` is not serializable and has no rehydration API,
//!   so the persisted state is the core's serializable record types
//!   (see Persistence below). Duplicate detection (`GET
//!   .../duplicates`) IS built on core code — the grouping uses the
//!   core's [`normalize_email`] / [`normalize_phone`] and mirrors
//!   `find_duplicates`' report-only shape (detection never merges
//!   anything). **Merge (K-4, lane L-118)**: `POST
//!   /api/v1/books/{id}/contacts/{target_id}/merge` with
//!   `{source_id}` merges the source into the target under the
//!   core's [`merge_contact_records`] semantics (the one
//!   implementation — this service calls it on its persisted
//!   records), under exactly the contact-write access control
//!   (Editor+; Viewer `403`; stranger `404` isolation; no token
//!   `401`); self-merge and cross-book merge surface as the core's
//!   typed errors. Before the merge lands, the source record is
//!   snapshotted into the service trash (its data untouched, only
//!   the trash stamp set), so the existing restore endpoint
//!   recovers it with its pre-merge fields, and the merge is
//!   recorded in a persisted merge log (the core's report, actor
//!   and time) readable at `GET /api/v1/books/{id}/merges`.
//!   **Favorites are service-level state**: the core `Contact` has
//!   no favorite field, so a `favorite` flag is stored alongside the
//!   core record (like the calendar service's `visibility`), set at
//!   create / replace, toggled via `POST
//!   .../contacts/{cid}/favorite`, and filterable in list / search.
//! - **K-6 vCard + CSV export / import (real)** — unlike the
//!   calendar core, this core HAS real serializers: per-contact
//!   export (`GET .../contacts/{cid}/vcard`) and per-book export
//!   (`GET .../export/vcf`, in the core's deterministic book order —
//!   the same concatenation `ContactsStore::export_book_vcf`
//!   performs) return the core's [`contact_to_vcard`] output as
//!   `text/vcard`; per-book CSV export (`GET .../export/csv`)
//!   returns the core's [`contacts_to_csv`] output as `text/csv`,
//!   over the same live contacts in the same order. Import (`POST
//!   .../import/vcf`) splits a multi-card stream and parses each
//!   card with the core's [`parse_vcard`]; the response carries a
//!   **per-card result list with typed per-card errors** (the core
//!   [`VCardError`] variant as `code`) — one bad card neither fails
//!   nor silently vanishes from the batch. A parsed card's UID is
//!   preserved when it is free in this service's store; on a
//!   collision a fresh id is minted (an import is a copy, and ids
//!   are store-unique here). CSV import (`POST .../import/csv`)
//!   delegates to the core's [`parse_csv`] under the SAME access
//!   control as the vCard import (a write: Viewers get `403`,
//!   strangers `404` isolation); the response carries the core's
//!   import report — imported count, per-row rejections with their
//!   typed codes, and the unmapped-columns list — alongside the
//!   per-row result list in the vCard import's shape. CSV carries
//!   no identity (the core's documented export-excluded fields), so
//!   every imported row mints a fresh id here.
//! - **K-7 trash / restore — service-level state, said plainly**:
//!   the core hard-deletes contacts from its live model (only a
//!   change-log tombstone survives, without the contact's data), so
//!   a core-level restore is impossible. Trash here is therefore a
//!   service-level state on the persisted record: `DELETE` on a
//!   contact stamps `trashed_at` and the contact leaves every live
//!   view (get / list / search / groups / export) while appearing in
//!   `GET .../trash`; `POST .../contacts/{cid}/restore` clears the
//!   stamp; `DELETE .../contacts/{cid}/permanent` (trashed contacts
//!   only) removes the record for good.
//!
//! - **K-1 CardDAV two-way sync (lane L-125)** — the core's
//!   DAV-shaped model wrapped in real HTTP under `/carddav/`:
//!   each book is the collection `/carddav/{book_id}/` and each
//!   contact the resource `/carddav/{book_id}/{contact_id}.vcf`
//!   (the core's href shape verbatim; the resource name is the
//!   contact id, which is also the vCard UID). `GET` returns the
//!   core serializer's vCard with the core ETag in the `ETag`
//!   header; `PUT` parses with the core codec (malformed → `400`
//!   with the codec's typed error, nothing stored; a UID that
//!   disagrees with the resource name → `400 uid_mismatch`) and
//!   enforces `If-Match` / `If-None-Match: *` (stale → `412`,
//!   nothing written); `DELETE` removes the resource outright
//!   (the JSON DELETE's trash state is a JSON-API affordance)
//!   under the same `If-Match` rule. `PROPFIND` answers `207`
//!   Multi-Status (Depth `0` = collection only, `1` = members,
//!   absent = `0`, anything else incl. `infinity` → `403`
//!   `propfind-finite-depth`), and `REPORT sync-collection`
//!   (RFC 6578) answers deltas driven by a persisted change log
//!   in the core's `ChangeEntry` form with the core's token
//!   semantics (token 0 / empty = initial sync; a token ahead of
//!   the log → `403` with the `valid-sync-token` error, the
//!   recoverable restart signal). ACL is the JSON endpoints'
//!   own: no access → `404` isolation, Viewer read-only (`403`
//!   on PUT/DELETE). Because `il_platform::Response` cannot
//!   carry headers, this service serves through its own loop
//!   (see the CardDAV section below) — connection semantics are
//!   il-platform's. NOT in this slice, named plainly: the
//!   `addressbook-query` REPORT filters and
//!   `addressbook-multiget` (both landed L-127), principal /
//!   addressbook-home discovery and `.well-known/carddav`
//!   (landed L-128), and any scheduling extension.
//! - **K-1 CardDAV query REPORTs (lane L-127)** — the two REPORTs
//!   L-125 named as exclusions, built on a hand-rolled minimal
//!   XML tree parser (the DAV section's shape, extended from the
//!   flat element-text scan). `REPORT addressbook-query`
//!   (RFC 6352 §8.6): prop-filters over FN / N / ORG / TITLE /
//!   EMAIL / TEL with text-match (substring by default,
//!   case-insensitive under the default collation — the core
//!   search's own rule), is-not-defined against the model's
//!   real definedness, `test` anyof/allof honored, and the
//!   `limit` element truncating in the book's deterministic
//!   order. An anyof contains-query over the core-indexed
//!   fields returns exactly the JSON search's set for the same
//!   needle (pinned by test); TITLE is filterable here but is
//!   not in the core search index — a named difference.
//!   Prop-filters naming anything else (NICKNAME, which the
//!   model does not carry, included) are refused `403`
//!   `unsupported-filter`, malformed filters `403`
//!   `valid-filter` — never a silently widened result.
//!   `REPORT addressbook-multiget` (§8.7): one response per
//!   requested href in request order, live resources with their
//!   data, unknown / foreign-book / trashed hrefs as per-href
//!   `404` entries in the same multistatus. Both honor the
//!   request's property selection (allprop / propname / named
//!   props, unknown props answered with a `404` propstat), the
//!   PROPFIND supported-report-set now advertises exactly these
//!   three REPORTs (pinned by test), and ACL is the DAV
//!   surface's own (queries are reads: Viewer included,
//!   stranger `404`, no token `401`).
//! - **K-1 CardDAV discovery (lane L-128)** — principal /
//!   addressbook-home discovery and `.well-known/carddav`
//!   (RFC 5397 + RFC 6764 shape). The principal URL is
//!   `/principals/{identity}/`, derived ONLY from the
//!   authenticated Bearer identity — a principal path naming
//!   anyone else is a `404`. `PROPFIND` on `/`, on `/carddav/`
//!   or on the principal URL returns `current-user-principal`;
//!   the principal URL also returns `addressbook-home-set`
//!   (`/carddav/`, the collection root under which the caller's
//!   books live), and `PROPFIND` Depth `1` on the home lists
//!   exactly the books the caller's ACL can see — the same
//!   [`effective_access`] filter the JSON book list uses, no
//!   second ACL path. `GET /.well-known/carddav` answers
//!   `308` (chosen over `301`: it preserves the request
//!   method across the redirect) with `Location` set to the
//!   caller's principal URL. Unauthenticated discovery of any
//!   of these is `401` — home sets are never leaked. Discovery
//!   is not a REPORT and is never advertised as one; the
//!   supported-report-set still lists exactly the three
//!   implemented REPORTs. Still NOT in this service, named
//!   plainly: any scheduling extension.
//!
//! Named remainders (not in this slice, never faked): **K-5
//! PGP key association & signature verification**
//! (the core deliberately holds nothing for K-5: key storage and
//! verification are web-client concerns, spec G-C1), **K-8 Google
//! Contacts coexistence** (a deployment / migration posture —
//! separate books, nothing merges implicitly, which this model
//! already honors — not a service feature). K-4's merge is built
//! (see the K-4 bullet above): it is an explicit caller-requested
//! operation, never an automation — duplicate *detection* stays
//! report-only.
//!
//! Persistence: `il-platform`'s JSON document store (the sibling
//! approach) — one snapshot of every book record, contact record
//! and ACL grant, atomically rewritten per mutation, so a restart
//! restores the exact state. The core's [`ContactsStore`] is
//! deliberately **not** the persisted state: it is not serializable
//! and assigns fresh ids on every create, so it cannot be rebuilt
//! with stable ids. This service therefore persists the core's
//! serializable record types ([`AddressBook`], [`Contact`],
//! [`BookAclEntry`]) directly — exactly as `il-docs-service` and
//! `il-calendar-service` persist core records rather than a core
//! store — and delegates ETag, vCard, normalization and validation
//! logic to the core's functions.
//!
//! Auth: Bearer tokens, the suite pattern (as `il-calendar-service`)
//! — validated against the auth service's introspection endpoint
//! when `IL_AUTH_INTROSPECT_URL` is configured, and/or against
//! configured token→identity pairs (`IL_CONTACTS_SERVICE_TOKENS`,
//! comma-separated `token=identity` entries; a bare token maps to
//! `service-token`). The Bearer identity IS the account. Missing /
//! invalid token → 401 on every API route.
//!
//! Errors: typed JSON `{error, code}` everywhere. Core
//! [`ContactsError`]s map as: not-found class → 404, invalid
//! name / birthday / anniversary / grant role → 400, permission → 403,
//! precondition (stale ETag) → 412, vCard errors → 400 with the
//! variant named in `code` on import results.

use il_contacts_core::{
    contact_etag, contact_to_vcard, contacts_to_csv, merge_contact_records, normalize_email,
    normalize_phone, parse_csv, parse_vcard, AddressBook, BookAclEntry, BookId, BookRole,
    ChangeEntry, ChangeKind, Contact, ContactDraft, ContactId, ContactName, ContactsError,
    ContactsStore, CsvError, MergeReport, StructuredAddress, SyncChanges, TypedValue, VCardError,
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

/// Bearer-token validation mapping each accepted token to the contacts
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
        for entry in std::env::var("IL_CONTACTS_SERVICE_TOKENS")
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
/// (same mechanism as `il-pass-service` / `il-calendar-service`).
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

pub struct ContactsConfig {
    pub auth: ServiceAuth,
}

impl ContactsConfig {
    pub fn from_env() -> ContactsConfig {
        ContactsConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Service-level model: favorite + trash (no core fields) + persisted state
// ---------------------------------------------------------------------------

/// One persisted contact: the core record plus the two service-level
/// states the core does not model — `favorite` (K-4; no core field)
/// and `trashed_at` (K-7; the core hard-deletes, so trash is a
/// service-level state on the record — see the crate docs).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredContact {
    contact: Contact,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    trashed_at: Option<i64>,
}

/// One persisted merge-log entry (K-4): the core's [`MergeReport`]
/// plus when and by whom, recorded by the merge handler so a merge
/// is discoverable after a restart (the core's change log has no
/// place to record that a removal was a merge). Read back via
/// `GET /api/v1/books/{id}/merges`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMerge {
    book_id: String,
    actor: String,
    at: i64,
    source_fn_name: String,
    report: MergeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// book id -> core address book record.
    books: BTreeMap<String, AddressBook>,
    /// contact id -> stored contact (ids are store-unique).
    contacts: BTreeMap<String, StoredContact>,
    /// Sharing grants, as core ACL entries.
    acl: Vec<BookAclEntry>,
    /// Merge log (K-4), chronological; empty in stores written
    /// before merges existed.
    #[serde(default)]
    merges: Vec<StoredMerge>,
    /// CardDAV sync state (K-1): the persisted change log, in the
    /// core's own [`ChangeEntry`] form, plus the global sequence
    /// counter its entries are numbered from. This mirrors the
    /// core `ContactsStore` change log exactly (same entry shape,
    /// same token semantics — see [`store_changes_since`]) because
    /// the store itself is not persisted (see the crate docs):
    /// every mutation that changes a book's live resources appends
    /// an entry here, so sync tokens and deletion tombstones
    /// survive a restart exactly like the rest of the state.
    /// Stores written before CardDAV existed load with an empty
    /// log and sequence 0 (a client's first sync is a full sync).
    #[serde(default)]
    sync_seq: u64,
    #[serde(default)]
    change_log: Vec<ChangeEntry>,
}

/// Append one entry to the persisted change log (the core change
/// log's semantics: the sequence increments first, so entry
/// sequence numbers start at 1 and token 0 means "before
/// everything"). `etag` is the resource's ETag after the change,
/// or the one it had just before a deletion (the core's rule).
fn log_change(
    data: &mut StoreData,
    book_id: &str,
    contact_id: Option<&str>,
    kind: ChangeKind,
    etag: Option<String>,
) {
    data.sync_seq += 1;
    let seq = data.sync_seq;
    data.change_log.push(ChangeEntry {
        seq,
        book_id: BookId(book_id.to_string()),
        contact_id: contact_id.map(|c| ContactId(c.to_string())),
        kind,
        etag,
        at: now_unix(),
    });
}

/// The persisted log's answer to a sync query — the core's
/// `ContactsStore::changes_since` semantics replicated over the
/// persisted entries (the store cannot be rebuilt with stable
/// ids, so the core function itself cannot be called here; the
/// entry type, the token space and the error are the core's):
/// every entry for `book_id` with `seq > token`, in sequence
/// order, plus the token to present next time. A token ahead of
/// the log is the core's [`ContactsError::InvalidSyncToken`].
fn store_changes_since(
    data: &StoreData,
    book_id: &str,
    token: u64,
) -> Result<SyncChanges, ContactsError> {
    if token > data.sync_seq {
        return Err(ContactsError::InvalidSyncToken);
    }
    let changes = data
        .change_log
        .iter()
        .filter(|c| c.book_id.as_str() == book_id && c.seq > token)
        .cloned()
        .collect();
    Ok(SyncChanges { changes, new_token: data.sync_seq })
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

/// The caller's effective access to a book — the service mirror of
/// the core's `ContactsStore::effective_role`: the owner is
/// implicitly Owner; otherwise their stored grant, if any.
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
    fn role(&self) -> BookRole {
        match self {
            Access::Owner => BookRole::Owner,
            Access::Editor => BookRole::Editor,
            Access::Viewer => BookRole::Viewer,
        }
    }
    fn can_write(&self) -> bool {
        matches!(self, Access::Owner | Access::Editor)
    }
}

fn effective_access(data: &StoreData, book: &AddressBook, caller: &str) -> Option<Access> {
    if book.owner == caller {
        return Some(Access::Owner);
    }
    data.acl
        .iter()
        .find(|e| e.book == book.id && e.principal == caller)
        .map(|e| match e.role {
            BookRole::Editor => Access::Editor,
            BookRole::Viewer => Access::Viewer,
            BookRole::Owner => Access::Owner,
        })
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn contacts_error_response(err: &ContactsError) -> Response {
    let (status, code) = match err {
        ContactsError::BookNotFound => (404, "book_not_found"),
        ContactsError::ContactNotFound => (404, "contact_not_found"),
        ContactsError::InvalidName => (400, "invalid_name"),
        ContactsError::InvalidBirthday => (400, "invalid_birthday"),
        ContactsError::InvalidAnniversary => (400, "invalid_anniversary"),
        ContactsError::PermissionDenied => (403, "permission_denied"),
        ContactsError::InvalidGrantRole => (400, "invalid_grant_role"),
        ContactsError::PreconditionFailed => (412, "precondition_failed"),
        ContactsError::InvalidSyncToken => (400, "invalid_sync_token"),
        ContactsError::BookMismatch => (400, "book_mismatch"),
        ContactsError::SelfMerge => (400, "self_merge"),
        ContactsError::CrossBookMerge => (400, "cross_book_merge"),
        ContactsError::VCard(e) => {
            return typed(400, vcard_error_code(e), e.to_string());
        }
    };
    typed(status, code, err.to_string())
}

/// The stable machine name of a core [`CsvError`] variant — the
/// `code` a whole-input CSV import failure answers with.
fn csv_error_code(err: &CsvError) -> &'static str {
    match err {
        CsvError::Empty => "empty_import",
        CsvError::MissingNameColumn => "missing_name_column",
        CsvError::MalformedHeader(_) => "malformed_csv",
    }
}

fn csv_error_response(err: &CsvError) -> Response {
    typed(400, csv_error_code(err), err.to_string())
}

/// The stable machine name of a core [`VCardError`] variant — the
/// per-card error `code` in import results.
fn vcard_error_code(err: &VCardError) -> &'static str {
    match err {
        VCardError::Empty => "empty",
        VCardError::MissingBegin => "missing_begin",
        VCardError::MissingEnd => "missing_end",
        VCardError::MissingVersion => "missing_version",
        VCardError::UnsupportedVersion(_) => "unsupported_version",
        VCardError::MissingFn => "missing_fn",
        VCardError::MalformedLine(_) => "malformed_line",
        VCardError::OrphanContinuation => "orphan_continuation",
        VCardError::InvalidValue { .. } => "invalid_value",
    }
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn forbidden(message: &str) -> Response {
    typed(403, "forbidden", message)
}

/// Resolve the caller's access to book `id`, or the response to send:
/// a book the caller holds no access to is a 404, exactly as if it
/// did not exist (per-account isolation by 404).
fn visible<'a>(
    data: &'a StoreData,
    caller: &str,
    id: &str,
) -> Result<(&'a AddressBook, Access), Response> {
    let Some(book) = data.books.get(id) else {
        return Err(not_found("address book"));
    };
    match effective_access(data, book, caller) {
        Some(access) => Ok((book, access)),
        None => Err(not_found("address book")),
    }
}

/// Resolve a LIVE (non-trashed) contact inside a visible book; a
/// contact in another book, a trashed one, or a missing one is a 404.
fn visible_contact<'a>(
    data: &'a StoreData,
    book_id: &str,
    contact_id: &str,
) -> Result<&'a StoredContact, Response> {
    match data.contacts.get(contact_id) {
        Some(stored)
            if stored.contact.book_id.as_str() == book_id && stored.trashed_at.is_none() =>
        {
            Ok(stored)
        }
        _ => Err(not_found("contact")),
    }
}

/// Resolve a contact inside a visible book in EITHER trash state.
fn stored_contact<'a>(
    data: &'a StoreData,
    book_id: &str,
    contact_id: &str,
) -> Result<&'a StoredContact, Response> {
    match data.contacts.get(contact_id) {
        Some(stored) if stored.contact.book_id.as_str() == book_id => Ok(stored),
        _ => Err(not_found("contact")),
    }
}

// ---------------------------------------------------------------------------
// JSON views + request helpers
// ---------------------------------------------------------------------------

fn book_json(book: &AddressBook, access: Access) -> Value {
    let mut value = serde_json::to_value(book).unwrap();
    value["access"] = json!(access.as_str());
    value["role"] = serde_json::to_value(access.role()).unwrap();
    value
}

fn contact_json(stored: &StoredContact) -> Value {
    let mut value = serde_json::to_value(&stored.contact).unwrap();
    value["etag"] = json!(contact_etag(&stored.contact));
    value["favorite"] = json!(stored.favorite);
    value["trashed"] = json!(stored.trashed_at.is_some());
    value["trashed_at"] = match stored.trashed_at {
        Some(at) => json!(at),
        None => Value::Null,
    };
    value
}

fn grant_json(entry: &BookAclEntry) -> Value {
    json!({
        "book_id": entry.book.as_str(),
        "book": entry.book.as_str(),
        "principal": entry.principal,
        "grantee_account_id": entry.principal,
        "role": serde_json::to_value(entry.role).unwrap(),
        // The K-1 vocabulary: a Viewer grant is a view grant, Editor is edit.
        "access": match entry.role {
            BookRole::Viewer => "view",
            BookRole::Editor => "edit",
            BookRole::Owner => "owner",
        },
    })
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

/// A boolean query filter (`?favorite=true`); absent = no filter,
/// anything but `true`/`false` is a typed 400.
fn bool_query_param(request: &Request, key: &str) -> Result<Option<bool>, Response> {
    match query_param(request, key).as_deref() {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(other) => Err(typed(
            400,
            "bad_request",
            format!("{key} must be true or false, got '{other}'"),
        )),
    }
}

fn auth(config: &ContactsConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

/// Honor an `If-Match` header against the core ETag of `contact`:
/// a stale ETag is a typed 412 and nothing changes.
fn check_if_match(request: &Request, contact: &Contact) -> Result<(), Response> {
    if let Some(expected) = request.header("if-match") {
        if expected != contact_etag(contact) {
            return Err(contacts_error_response(&ContactsError::PreconditionFailed));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Core delegation: draft / book validation through a scratch store
// ---------------------------------------------------------------------------

/// Validate a draft *through the core*: a scratch `ContactsStore`
/// creates a throwaway book and attempts the create; the core's
/// typed error is the answer. The scratch store is discarded — ids
/// and state never come from it (see the crate docs on persistence).
fn validate_draft_via_core(draft: &ContactDraft) -> Result<(), Response> {
    let mut scratch = ContactsStore::new();
    let book = scratch
        .create_book("validator", "Validation", 0)
        .expect("scratch book is valid by construction");
    let mut probe = draft.clone();
    probe.book_id = book;
    match scratch.create_contact(probe, 0) {
        Ok(_) => Ok(()),
        Err(e) => Err(contacts_error_response(&e)),
    }
}

/// Validate a book name *through the core* the same way.
fn validate_book_via_core(name: &str) -> Result<(), Response> {
    let mut scratch = ContactsStore::new();
    match scratch.create_book("validator", name, 0) {
        Ok(_) => Ok(()),
        Err(e) => Err(contacts_error_response(&e)),
    }
}

// ---------------------------------------------------------------------------
// Search scan (K-4) — the core search's documented semantics, over the
// persisted records (see the crate docs for why this is a scan)
// ---------------------------------------------------------------------------

/// Does `contact` match `query` / `group` under the core search's
/// rules? Case-insensitive substring over the formatted name, the
/// structured name parts, org, email values and phone values; an
/// empty query matches everything; a group filter requires an exact
/// group name, case-insensitive.
fn matches_search(contact: &Contact, query: &str, group: Option<&str>) -> bool {
    if let Some(g) = group {
        let g = g.to_lowercase();
        if !contact.groups.iter().any(|cg| cg.to_lowercase() == g) {
            return false;
        }
    }
    let needle = query.to_lowercase();
    if needle.is_empty() {
        return true;
    }
    let mut fields: Vec<&str> = vec![
        contact.fn_name.as_str(),
        contact.names.given.as_str(),
        contact.names.family.as_str(),
    ];
    for add in &contact.names.additional {
        fields.push(add.as_str());
    }
    if let Some(org) = &contact.org {
        fields.push(org.as_str());
    }
    for e in &contact.emails {
        fields.push(e.value.as_str());
    }
    for p in &contact.phones {
        fields.push(p.value.as_str());
    }
    fields.iter().any(|f| f.to_lowercase().contains(&needle))
}

/// The book's live contacts in the core's deterministic order
/// (fn_name case-insensitive, then id), optionally filtered.
fn live_contacts<'a>(
    data: &'a StoreData,
    book_id: &str,
    query: &str,
    group: Option<&str>,
    favorite: Option<bool>,
) -> Vec<&'a StoredContact> {
    let mut out: Vec<&StoredContact> = data
        .contacts
        .values()
        .filter(|s| {
            s.contact.book_id.as_str() == book_id
                && s.trashed_at.is_none()
                && favorite.map(|f| s.favorite == f).unwrap_or(true)
                && matches_search(&s.contact, query, group)
        })
        .collect();
    out.sort_by(|a, b| {
        a.contact
            .fn_name
            .to_lowercase()
            .cmp(&b.contact.fn_name.to_lowercase())
            .then_with(|| a.contact.id.0.cmp(&b.contact.id.0))
    });
    out
}

// ---------------------------------------------------------------------------
// Handlers: address books (K-1)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateBookRequest {
    name: String,
}

fn create_book(shared: &Shared, config: &ContactsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateBookRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_book_via_core(&req.name) {
        return resp;
    }
    let book = AddressBook {
        id: BookId(uuid::Uuid::new_v4().to_string()),
        owner: caller.clone(),
        name: req.name,
    };
    let view = book_json(&book, Access::Owner);
    let id = book.id.as_str().to_string();
    let mut data = shared.data.lock().unwrap();
    log_change(&mut data, &id, None, ChangeKind::BookCreated, None);
    data.books.insert(id, book);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_books(shared: &Shared, config: &ContactsConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    // The caller's own books plus books shared with them; anything
    // else is invisible (never listed, never leaked).
    let mut books: Vec<Value> = data
        .books
        .values()
        .filter_map(|book| effective_access(&data, book, &caller).map(|a| book_json(book, a)))
        .collect();
    books.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
    });
    Response::json(200, json!({ "books": books.clone(), "address_books": books }))
}

fn get_book(shared: &Shared, config: &ContactsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, id) {
        Ok((book, access)) => Response::json(200, book_json(book, access)),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct UpdateBookRequest {
    name: String,
}

fn update_book(shared: &Shared, config: &ContactsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateBookRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's update rule: owner only.
    if access != Access::Owner {
        return forbidden("only the address book owner can update it");
    }
    if let Err(resp) = validate_book_via_core(&req.name) {
        return resp;
    }
    let book = data.books.get_mut(id).expect("book visible above");
    book.name = req.name;
    let view = book_json(book, Access::Owner);
    log_change(&mut data, id, None, ChangeKind::BookUpdated, None);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_book(shared: &Shared, config: &ContactsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's delete rule: owner only. Its contacts (live and
    // trashed) and its grants go too.
    if access != Access::Owner {
        return forbidden("only the address book owner can delete it");
    }
    // Live contacts leave the DAV view with the book: one
    // tombstone each (trashed contacts already have theirs),
    // then the book's own tombstone — the core delete_book order.
    let live: Vec<(String, String)> = data
        .contacts
        .values()
        .filter(|s| s.contact.book_id.as_str() == id && s.trashed_at.is_none())
        .map(|s| (s.contact.id.as_str().to_string(), contact_etag(&s.contact)))
        .collect();
    for (cid, etag) in &live {
        log_change(&mut data, id, Some(cid), ChangeKind::ContactDeleted, Some(etag.clone()));
    }
    log_change(&mut data, id, None, ChangeKind::BookDeleted, None);
    data.books.remove(id);
    data.contacts.retain(|_, s| s.contact.book_id.as_str() != id);
    data.acl.retain(|e| e.book.as_str() != id);
    data.merges.retain(|m| m.book_id != id);
    shared.persist(&data);
    Response::json(200, json!({ "id": id, "deleted": "removed" }))
}

// ---------------------------------------------------------------------------
// Handlers: sharing (K-1)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateShareRequest {
    #[serde(alias = "grantee_account_id", alias = "account_id", alias = "user_id")]
    principal: String,
    role: ShareRoleInput,
}

/// Grant role input: the core roles in both vocabularies
/// (`viewer`/`view`, `editor`/`edit`). Owner is not grantable — a
/// request for it fails deserialization as a typed 400, mirroring
/// the core's `InvalidGrantRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ShareRoleInput {
    #[serde(alias = "view", alias = "Viewer", alias = "View")]
    Viewer,
    #[serde(alias = "edit", alias = "Editor", alias = "Edit")]
    Editor,
}

impl ShareRoleInput {
    fn book_role(&self) -> BookRole {
        match self {
            ShareRoleInput::Viewer => BookRole::Viewer,
            ShareRoleInput::Editor => BookRole::Editor,
        }
    }
}

fn create_share(shared: &Shared, config: &ContactsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateShareRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.principal.trim().is_empty() {
        return typed(400, "invalid_grant", "principal must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's grant rule: the actor needs Editor or better.
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    if req.principal == data.books[id].owner {
        return typed(400, "invalid_grant", "the owner already has full access");
    }
    let entry = BookAclEntry {
        book: BookId(id.to_string()),
        principal: req.principal.clone(),
        role: req.role.book_role(),
    };
    // One grant row per principal (the core's rule): replace, not stack.
    let existed =
        data.acl.iter().any(|e| e.book.as_str() == id && e.principal == req.principal);
    data.acl.retain(|e| !(e.book.as_str() == id && e.principal == req.principal));
    data.acl.push(entry.clone());
    shared.persist(&data);
    Response::json(if existed { 200 } else { 201 }, grant_json(&entry))
}

fn list_shares(shared: &Shared, config: &ContactsConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    let shares: Vec<Value> =
        data.acl.iter().filter(|e| e.book.as_str() == id).map(grant_json).collect();
    Response::json(200, json!({ "shares": shares }))
}

fn delete_share(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    id: &str,
    principal: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal = url_decode(principal);
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    let before = data.acl.len();
    data.acl.retain(|e| !(e.book.as_str() == id && e.principal == principal));
    if data.acl.len() == before {
        return typed(404, "share_not_found", "no share grant for that principal");
    }
    shared.persist(&data);
    Response::json(200, json!({ "book_id": id, "principal": principal, "revoked": true }))
}

// ---------------------------------------------------------------------------
// Handlers: contacts (K-2 model, K-3 groups, K-4 favorites)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
struct NameInput {
    #[serde(default)]
    given: String,
    #[serde(default)]
    family: String,
    #[serde(default)]
    additional: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TypedInput {
    #[serde(default)]
    kind: String,
    value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct AddressInput {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    po_box: String,
    #[serde(default)]
    extended: String,
    #[serde(default)]
    street: String,
    #[serde(default)]
    locality: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
}

/// A contact as clients supply it: the core draft's fields, with
/// lenient sub-objects (missing name parts / address components /
/// type kinds default to empty, exactly as an untyped vCard value
/// would). `favorite` is the service-level flag (see crate docs).
#[derive(Debug, Clone, Deserialize)]
struct ContactRequest {
    #[serde(alias = "formatted_name", alias = "name")]
    fn_name: String,
    #[serde(default)]
    names: NameInput,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    emails: Vec<TypedInput>,
    #[serde(default)]
    phones: Vec<TypedInput>,
    #[serde(default)]
    addresses: Vec<AddressInput>,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    birthday: Option<String>,
    #[serde(default)]
    anniversary: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    photo_ref: Option<String>,
    /// Service-level favorite flag. Absent on replace = keep the
    /// stored flag; absent on create = not a favorite.
    #[serde(default)]
    favorite: Option<bool>,
}

impl ContactRequest {
    fn into_draft(self, book_id: &str) -> ContactDraft {
        ContactDraft {
            book_id: BookId(book_id.to_string()),
            fn_name: self.fn_name,
            names: ContactName {
                given: self.names.given,
                family: self.names.family,
                additional: self.names.additional,
            },
            org: self.org,
            title: self.title,
            emails: self
                .emails
                .into_iter()
                .map(|t| TypedValue { kind: t.kind.to_lowercase(), value: t.value })
                .collect(),
            phones: self
                .phones
                .into_iter()
                .map(|t| TypedValue { kind: t.kind.to_lowercase(), value: t.value })
                .collect(),
            addresses: self
                .addresses
                .into_iter()
                .map(|a| StructuredAddress {
                    kind: a.kind.to_lowercase(),
                    po_box: a.po_box,
                    extended: a.extended,
                    street: a.street,
                    locality: a.locality,
                    region: a.region,
                    postal_code: a.postal_code,
                    country: a.country,
                })
                .collect(),
            urls: self.urls,
            birthday: self.birthday,
            anniversary: self.anniversary,
            notes: self.notes,
            groups: self.groups,
            photo_ref: self.photo_ref,
        }
    }
}

fn create_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ContactRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot create contacts");
    }
    let favorite = req.favorite.unwrap_or(false);
    let draft = req.into_draft(book_id);
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp;
    }
    let now = now_unix();
    let contact = Contact {
        id: ContactId(uuid::Uuid::new_v4().to_string()),
        book_id: draft.book_id,
        fn_name: draft.fn_name,
        names: draft.names,
        org: draft.org,
        title: draft.title,
        emails: draft.emails,
        phones: draft.phones,
        addresses: draft.addresses,
        urls: draft.urls,
        birthday: draft.birthday,
        anniversary: draft.anniversary,
        notes: draft.notes,
        groups: draft.groups,
        photo_ref: draft.photo_ref,
        created_at: now,
        updated_at: now,
    };
    let stored = StoredContact { contact, favorite, trashed_at: None };
    let view = contact_json(&stored);
    let id = stored.contact.id.as_str().to_string();
    let etag = contact_etag(&stored.contact);
    log_change(&mut data, book_id, Some(&id), ChangeKind::ContactCreated, Some(etag));
    data.contacts.insert(id, stored);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_contacts(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let favorite = match bool_query_param(request, "favorite") {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let query = query_param(request, "q").unwrap_or_default();
    let group = query_param(request, "group");
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let views: Vec<Value> = live_contacts(&data, book_id, &query, group.as_deref(), favorite)
        .iter()
        .map(|s| contact_json(s))
        .collect();
    Response::json(200, json!({ "contacts": views }))
}

fn get_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    match visible_contact(&data, book_id, contact_id) {
        Ok(stored) => Response::json(200, contact_json(stored)),
        Err(resp) => resp,
    }
}

fn replace_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: ContactRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot edit contacts");
    }
    let (created_at, favorite, current) = match visible_contact(&data, book_id, contact_id) {
        Ok(s) => (s.contact.created_at, req.favorite.unwrap_or(s.favorite), s.contact.clone()),
        Err(resp) => return resp,
    };
    if let Err(resp) = check_if_match(request, &current) {
        return resp;
    }
    let draft = req.into_draft(book_id);
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp;
    }
    let contact = Contact {
        id: ContactId(contact_id.to_string()),
        book_id: draft.book_id,
        fn_name: draft.fn_name,
        names: draft.names,
        org: draft.org,
        title: draft.title,
        emails: draft.emails,
        phones: draft.phones,
        addresses: draft.addresses,
        urls: draft.urls,
        birthday: draft.birthday,
        anniversary: draft.anniversary,
        notes: draft.notes,
        groups: draft.groups,
        photo_ref: draft.photo_ref,
        created_at,
        updated_at: now_unix(),
    };
    let stored = data.contacts.get_mut(contact_id).expect("contact visible above");
    stored.contact = contact;
    stored.favorite = favorite;
    let view = contact_json(stored);
    let etag = contact_etag(&stored.contact);
    log_change(&mut data, book_id, Some(contact_id), ChangeKind::ContactUpdated, Some(etag));
    shared.persist(&data);
    Response::json(200, view)
}

/// DELETE on a contact = move to trash (K-7, service-level state —
/// see the crate docs). Honors `If-Match` like a core delete would.
fn trash_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot delete contacts");
    }
    let current = match visible_contact(&data, book_id, contact_id) {
        Ok(s) => s.contact.clone(),
        Err(resp) => return resp,
    };
    if let Err(resp) = check_if_match(request, &current) {
        return resp;
    }
    let now = now_unix();
    let stored = data.contacts.get_mut(contact_id).expect("contact visible above");
    stored.trashed_at = Some(now);
    let view = contact_json(stored);
    // Trashing removes the contact from every live view, the DAV
    // collection included: the change log gains the tombstone a
    // sync client needs to drop the resource.
    log_change(
        &mut data,
        book_id,
        Some(contact_id),
        ChangeKind::ContactDeleted,
        Some(contact_etag(&current)),
    );
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "id": contact_id,
            "deleted": "trashed",
            "trashed": true,
            "permanent": false,
            "contact": view,
        }),
    )
}

fn list_trash(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let mut trashed: Vec<&StoredContact> = data
        .contacts
        .values()
        .filter(|s| s.contact.book_id.as_str() == book_id && s.trashed_at.is_some())
        .collect();
    trashed.sort_by(|a, b| {
        a.contact
            .fn_name
            .to_lowercase()
            .cmp(&b.contact.fn_name.to_lowercase())
            .then_with(|| a.contact.id.0.cmp(&b.contact.id.0))
    });
    let views: Vec<Value> = trashed.iter().map(|s| contact_json(s)).collect();
    Response::json(200, json!({ "contacts": views, "trash": views }))
}

fn restore_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot restore contacts");
    }
    match stored_contact(&data, book_id, contact_id) {
        Ok(s) if s.trashed_at.is_some() => {}
        Ok(_) => {
            return typed(409, "not_trashed", "that contact is not in the trash");
        }
        Err(resp) => return resp,
    }
    let stored = data.contacts.get_mut(contact_id).expect("contact resolved above");
    stored.trashed_at = None;
    let view = contact_json(stored);
    // The contact re-enters every live view, the DAV collection
    // included: a creation entry, so sync clients pick it back up.
    let etag = contact_etag(&stored.contact);
    log_change(&mut data, book_id, Some(contact_id), ChangeKind::ContactCreated, Some(etag));
    shared.persist(&data);
    Response::json(200, view)
}

/// Permanent removal — trashed contacts only, so a live contact can
/// never be destroyed in one step.
fn delete_contact_permanent(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot delete contacts");
    }
    match stored_contact(&data, book_id, contact_id) {
        Ok(s) if s.trashed_at.is_some() => {}
        Ok(_) => {
            return typed(
                409,
                "not_trashed",
                "only a trashed contact can be permanently deleted; trash it first",
            );
        }
        Err(resp) => return resp,
    }
    // No new change-log entry: the contact's tombstone was logged
    // when it was trashed (permanent removal deletes a resource
    // sync clients have already been told is gone).
    data.contacts.remove(contact_id);
    shared.persist(&data);
    Response::json(
        200,
        json!({ "id": contact_id, "deleted": "removed", "permanent": true }),
    )
}

#[derive(Deserialize)]
struct FavoriteRequest {
    favorite: bool,
}

fn set_favorite(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: FavoriteRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot change favorites");
    }
    if visible_contact(&data, book_id, contact_id).is_err() {
        return not_found("contact");
    }
    let stored = data.contacts.get_mut(contact_id).expect("contact visible above");
    stored.favorite = req.favorite;
    // No change-log entry: favorite is service-level state that
    // is not part of the resource's vCard bytes or ETag, so a
    // CardDAV sync has nothing to learn from it.
    let view = contact_json(stored);
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: contact merge (K-4)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MergeRequest {
    source_id: String,
}

/// Merge the request's `source_id` contact into the path's target
/// contact (`POST /api/v1/books/{id}/contacts/{target_id}/merge`),
/// under exactly the access control of a contact write: no token is
/// a 401 (the auth step), a caller with no access to the book gets
/// the 404 isolation every route gives, and a Viewer gets 403.
///
/// The merge semantics are the core's — [`merge_contact_records`]
/// is the one implementation, called here on the persisted records
/// (this service persists core record types rather than a core
/// store; see the crate docs). Self-merge and cross-book merge
/// surface as the core's typed errors (`self_merge` /
/// `cross_book_merge`, both 400); a source that does not exist (or
/// is already trashed) in this book is a 404.
///
/// Recoverability + discoverability, by design: BEFORE the merged
/// record replaces the target, the source's stored record is
/// snapshotted into the service trash — its contact data is left
/// untouched and only `trashed_at` is stamped, which is exactly the
/// state the existing trash machinery already restores from
/// (`POST .../contacts/{source_id}/restore` clears the stamp and
/// the source returns as a live contact with its pre-merge fields;
/// the target keeps the merged fields — a restore recovers the
/// source, it does not un-merge the target). The trash machinery
/// supports this because trash here is a state on the record, not a
/// separate store: a trashed record with the source's id restores
/// under that same id. The merge is additionally recorded in the
/// persisted merge log (see [`StoredMerge`]) with the core's
/// report, readable via `GET /api/v1/books/{id}/merges`, so the
/// operation survives restart in the audit record as well.
fn merge_contact(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    target_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: MergeRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.source_id.trim().is_empty() {
        return typed(400, "bad_request", "source_id must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot merge contacts");
    }
    let target = match visible_contact(&data, book_id, target_id) {
        Ok(s) => s.contact.clone(),
        Err(resp) => return resp,
    };
    // Self-merge and cross-book merge are the core's typed errors,
    // produced by the core function itself (never a service guess).
    if req.source_id == target_id {
        let err = merge_contact_records(&target, &target, now_unix())
            .expect_err("merging a contact into itself must fail in the core");
        return contacts_error_response(&err);
    }
    let source = match data.contacts.get(&req.source_id) {
        None => return typed(404, "contact_not_found", "contact not found"),
        Some(stored) if stored.contact.book_id.as_str() != book_id => {
            let err = merge_contact_records(&stored.contact, &target, now_unix())
                .expect_err("a cross-book merge must fail in the core");
            return contacts_error_response(&err);
        }
        Some(stored) if stored.trashed_at.is_some() => {
            return typed(404, "contact_not_found", "contact not found");
        }
        Some(stored) => stored.contact.clone(),
    };
    let now = now_unix();
    let (merged, report) = match merge_contact_records(&source, &target, now) {
        Ok(pair) => pair,
        Err(e) => return contacts_error_response(&e),
    };
    let merged_etag = contact_etag(&merged);
    let source_etag = contact_etag(&source);
    // Snapshot the source into the trash BEFORE the merge lands:
    // its record keeps its pre-merge fields and gains only the
    // trash stamp (the source's favorite flag is preserved too).
    let source_stored =
        data.contacts.get_mut(&req.source_id).expect("source resolved above");
    source_stored.trashed_at = Some(now);
    // The target keeps its own favorite flag; only its core record
    // is replaced by the merged one.
    let target_stored = data.contacts.get_mut(target_id).expect("target resolved above");
    target_stored.contact = merged;
    let view = contact_json(target_stored);
    data.merges.push(StoredMerge {
        book_id: book_id.to_string(),
        actor: caller,
        at: now,
        source_fn_name: source.fn_name.clone(),
        report: report.clone(),
    });
    // The change log mirrors the core merge's two entries: the
    // target updated, then the source deleted (its tombstone).
    log_change(&mut data, book_id, Some(target_id), ChangeKind::ContactUpdated, Some(merged_etag));
    log_change(
        &mut data,
        book_id,
        Some(&req.source_id),
        ChangeKind::ContactDeleted,
        Some(source_etag),
    );
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "contact": view.clone(),
            "merged_contact": view,
            "report": serde_json::to_value(&report).unwrap(),
            "source_id": req.source_id,
            "target_id": target_id,
            "source_trashed": true,
            "source_in_trash": true,
        }),
    )
}

/// The book's merge log (K-4): every merge recorded for the book,
/// chronological, each with the core's per-field report. A read —
/// any caller who can see the book may read it.
fn list_merges(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let merges: Vec<Value> = data
        .merges
        .iter()
        .filter(|m| m.book_id == book_id)
        .map(|m| {
            json!({
                "book_id": m.book_id,
                "actor": m.actor,
                "at": m.at,
                "source_fn_name": m.source_fn_name,
                "source_id": m.report.source_id,
                "target_id": m.report.target_id,
                "report": serde_json::to_value(&m.report).unwrap(),
            })
        })
        .collect();
    Response::json(200, json!({ "book_id": book_id, "merges": merges }))
}

// ---------------------------------------------------------------------------
// Handlers: groups (K-3), search + duplicates (K-4)
// ---------------------------------------------------------------------------

fn list_groups(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for stored in live_contacts(&data, book_id, "", None, None) {
        for group in &stored.contact.groups {
            *counts.entry(group.clone()).or_insert(0) += 1;
        }
    }
    let groups: Vec<Value> = counts
        .iter()
        .map(|(name, count)| json!({ "name": name, "contact_count": count }))
        .collect();
    Response::json(200, json!({ "groups": groups }))
}

fn search_contacts(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let favorite = match bool_query_param(request, "favorite") {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let query = query_param(request, "q").unwrap_or_default();
    let group = query_param(request, "group");
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let hits = live_contacts(&data, book_id, &query, group.as_deref(), favorite);
    let views: Vec<Value> = hits.iter().map(|s| contact_json(s)).collect();
    Response::json(
        200,
        json!({
            "book_id": book_id,
            "query": query,
            "group": group,
            "count": views.len(),
            "contacts": views,
        }),
    )
}

/// Duplicate report (K-4): groups of 2+ live contacts sharing a
/// normalized email or phone. The normalization is the core's
/// ([`normalize_email`] / [`normalize_phone`]); the grouping mirrors
/// `ContactsStore::find_duplicates`. Report-only — nothing merges.
fn list_duplicates(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    let mut by_email: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_phone: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stored in live_contacts(&data, book_id, "", None, None) {
        let contact = &stored.contact;
        for email in &contact.emails {
            let key = normalize_email(&email.value);
            if !key.is_empty() {
                let ids = by_email.entry(key).or_default();
                if !ids.contains(&contact.id.0) {
                    ids.push(contact.id.0.clone());
                }
            }
        }
        for phone in &contact.phones {
            let key = normalize_phone(&phone.value);
            if key.len() >= 7 {
                let ids = by_phone.entry(key).or_default();
                if !ids.contains(&contact.id.0) {
                    ids.push(contact.id.0.clone());
                }
            }
        }
    }
    // Email groups before phone groups, then key (the core's order).
    let mut tagged: Vec<Value> = Vec::new();
    for (key, ids) in &by_email {
        if ids.len() >= 2 {
            tagged.push(json!({ "kind": "email", "key": key, "contact_ids": ids }));
        }
    }
    for (key, ids) in &by_phone {
        if ids.len() >= 2 {
            tagged.push(json!({ "kind": "phone", "key": key, "contact_ids": ids }));
        }
    }
    Response::json(200, json!({ "book_id": book_id, "duplicates": tagged }))
}

// ---------------------------------------------------------------------------
// Handlers: vCard + CSV export / import (K-6) + JSON export
// ---------------------------------------------------------------------------

fn vcard_response(body: String) -> Response {
    Response { status: 200, content_type: "text/vcard; charset=utf-8", body }
}

fn csv_response(body: String) -> Response {
    Response { status: 200, content_type: "text/csv; charset=utf-8", body }
}

fn export_contact_vcard(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, book_id) {
        return resp;
    }
    match visible_contact(&data, book_id, contact_id) {
        // The core's real serializer: these are exactly the bytes a
        // CardDAV GET of this resource would return (and the bytes
        // the contact's ETag hashes).
        Ok(stored) => vcard_response(contact_to_vcard(&stored.contact)),
        Err(resp) => resp,
    }
}

fn export_book(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    format_segment: Option<&str>,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let format = format_segment
        .map(|s| s.to_string())
        .or_else(|| query_param(request, "format"))
        .unwrap_or_else(|| "json".to_string());
    let data = shared.data.lock().unwrap();
    let (book, access) = match visible(&data, &caller, book_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    match format.as_str() {
        "json" => {
            let views: Vec<Value> = live_contacts(&data, book_id, "", None, None)
                .iter()
                .map(|s| contact_json(s))
                .collect();
            Response::json(
                200,
                json!({
                    "format": "json",
                    "book": book_json(book, access),
                    "contacts": views,
                }),
            )
        }
        // The same concatenation the core's `export_book_vcf`
        // performs: every live contact's canonical vCard, in the
        // book's deterministic order.
        "vcf" | "vcard" => {
            let mut out = String::new();
            for stored in live_contacts(&data, book_id, "", None, None) {
                out.push_str(&contact_to_vcard(&stored.contact));
            }
            vcard_response(out)
        }
        // The core's real CSV codec over the same live contacts in
        // the same order (see the core's CSV mapping docs for the
        // column layout and the export-excluded fields).
        "csv" => {
            let contacts: Vec<&Contact> =
                live_contacts(&data, book_id, "", None, None)
                    .iter()
                    .map(|s| &s.contact)
                    .collect();
            csv_response(contacts_to_csv(contacts))
        }
        other => typed(
            400,
            "unsupported_format",
            format!("export format '{other}' is not supported (json, vcf, csv)"),
        ),
    }
}

/// Split a multi-card .vcf stream into per-card chunks on
/// BEGIN:VCARD / END:VCARD boundaries. A trailing chunk without its
/// END:VCARD is kept as its own chunk so the core parser can fail it
/// with its typed error (`missing_end`) instead of the splitter
/// silently dropping it. Text outside any card is ignored (the core
/// parser owns all structural judgments inside a card).
fn split_vcards(input: &str) -> Vec<String> {
    let mut cards: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for line in input.lines() {
        let trimmed = line.trim();
        if current.is_none() && trimmed.eq_ignore_ascii_case("BEGIN:VCARD") {
            current = Some(String::new());
        }
        if let Some(buf) = &mut current {
            buf.push_str(line);
            buf.push('\n');
            if trimmed.eq_ignore_ascii_case("END:VCARD") {
                cards.push(current.take().unwrap());
            }
        }
    }
    if let Some(buf) = current {
        cards.push(buf);
    }
    cards
}

fn import_vcf(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // Body: JSON {"vcf": "..."} (or {"content": ...}), or the raw
    // .vcf stream as the body.
    let raw = String::from_utf8_lossy(&request.body).into_owned();
    let input = match serde_json::from_str::<Value>(&raw) {
        Ok(v) if v.is_object() => {
            match v.get("vcf").or_else(|| v.get("content")).and_then(|c| c.as_str()) {
                Some(text) => text.to_string(),
                None => {
                    return typed(
                        400,
                        "bad_request",
                        "JSON import body must carry the .vcf stream in a \"vcf\" field",
                    )
                }
            }
        }
        _ => raw,
    };
    if input.trim().is_empty() {
        return typed(400, "empty_import", "the import stream is empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot import contacts");
    }
    let cards = split_vcards(&input);
    if cards.is_empty() {
        // No BEGIN:VCARD anywhere: report the whole stream as one
        // failed card (the parser's typed error), never a silent 0.
        let err = parse_vcard(&input, &BookId(book_id.to_string()), now_unix())
            .expect_err("a stream with no card boundary cannot parse as a card");
        return Response::json(
            200,
            json!({
                "book_id": book_id,
                "total": 1,
                "imported": 0,
                "failed": 1,
                "results": [{
                    "index": 0,
                    "status": "error",
                    "code": vcard_error_code(&err),
                    "error": err.to_string(),
                }],
            }),
        );
    }
    let now = now_unix();
    let mut results: Vec<Value> = Vec::new();
    let mut imported = 0usize;
    for (index, card) in cards.iter().enumerate() {
        match parse_vcard(card, &BookId(book_id.to_string()), now) {
            Ok((mut contact, unknown)) => {
                // Ids are store-unique here: preserve the card's UID
                // when free, mint a fresh id on collision (an import
                // is a copy into this store).
                if data.contacts.contains_key(contact.id.as_str()) {
                    contact.id = ContactId(uuid::Uuid::new_v4().to_string());
                }
                let contact_id = contact.id.as_str().to_string();
                let etag = contact_etag(&contact);
                log_change(
                    &mut data,
                    book_id,
                    Some(&contact_id),
                    ChangeKind::ContactCreated,
                    Some(etag),
                );
                data.contacts.insert(
                    contact_id.clone(),
                    StoredContact { contact, favorite: false, trashed_at: None },
                );
                imported += 1;
                results.push(json!({
                    "index": index,
                    "status": "imported",
                    "contact_id": contact_id,
                    "unknown_properties": unknown,
                }));
            }
            Err(e) => {
                results.push(json!({
                    "index": index,
                    "status": "error",
                    "code": vcard_error_code(&e),
                    "error": e.to_string(),
                }));
            }
        }
    }
    if imported > 0 {
        shared.persist(&data);
    }
    Response::json(
        200,
        json!({
            "book_id": book_id,
            "total": cards.len(),
            "imported": imported,
            "failed": cards.len() - imported,
            "results": results,
        }),
    )
}

/// CSV import (K-6): delegates to the core's [`parse_csv`] under
/// the SAME access control as the vCard import — the book must be
/// visible to the caller (a stranger gets the 404 isolation every
/// route gives) and import is a write (a Viewer gets 403). The
/// response carries the core's import report (imported count,
/// per-row rejections with their typed codes, unmapped columns)
/// alongside a per-row result list in the vCard import's shape.
fn import_csv(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // Body: JSON {"csv": "..."} (or {"content": ...}), or the raw
    // CSV text as the body — the vCard import's two body forms.
    let raw = String::from_utf8_lossy(&request.body).into_owned();
    let input = match serde_json::from_str::<Value>(&raw) {
        Ok(v) if v.is_object() => {
            match v.get("csv").or_else(|| v.get("content")).and_then(|c| c.as_str()) {
                Some(text) => text.to_string(),
                None => {
                    return typed(
                        400,
                        "bad_request",
                        "JSON import body must carry the CSV text in a \"csv\" field",
                    )
                }
            }
        }
        _ => raw,
    };
    if input.trim().is_empty() {
        return typed(400, "empty_import", "the import stream is empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, book_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot import contacts");
    }
    let outcome = match parse_csv(&input, &BookId(book_id.to_string()), now_unix()) {
        Ok(outcome) => outcome,
        Err(e) => return csv_error_response(&e),
    };
    let mut results: Vec<Value> = Vec::new();
    for (contact, row) in outcome.contacts.iter().zip(outcome.report.imported_rows.iter()) {
        // Ids are store-unique here (the vCard import's rule): the
        // core already minted a fresh id per row — CSV carries no
        // identity — but a collision still mints another rather
        // than overwriting an existing contact.
        let mut contact = contact.clone();
        if data.contacts.contains_key(contact.id.as_str()) {
            contact.id = ContactId(uuid::Uuid::new_v4().to_string());
        }
        let contact_id = contact.id.as_str().to_string();
        let etag = contact_etag(&contact);
        log_change(
            &mut data,
            book_id,
            Some(&contact_id),
            ChangeKind::ContactCreated,
            Some(etag),
        );
        data.contacts.insert(
            contact_id.clone(),
            StoredContact { contact, favorite: false, trashed_at: None },
        );
        results.push(json!({
            "index": row - 1,
            "row": row,
            "status": "imported",
            "contact_id": contact_id,
        }));
    }
    for rejection in &outcome.report.rejected {
        results.push(json!({
            "index": rejection.row - 1,
            "row": rejection.row,
            "status": "error",
            "code": rejection.code,
            "error": rejection.reason,
        }));
    }
    results.sort_by_key(|r| r["row"].as_u64().unwrap_or(0));
    if outcome.report.imported > 0 {
        shared.persist(&data);
    }
    Response::json(
        200,
        json!({
            "book_id": book_id,
            "format": "csv",
            "total": outcome.report.imported + outcome.report.rejected.len(),
            "imported": outcome.report.imported,
            "failed": outcome.report.rejected.len(),
            "unmapped_columns": outcome.report.unmapped_columns,
            "rejected": outcome.report.rejected.iter().map(|r| json!({
                "row": r.row,
                "code": r.code,
                "error": r.reason,
            })).collect::<Vec<_>>(),
            "results": results,
        }),
    )
}

// ---------------------------------------------------------------------------
// CardDAV HTTP layer (K-1 two-way sync) — RFC 6352 + RFC 6578 subset
//
// The core's DAV shape, wrapped in HTTP. Href mapping is the
// core's own (ContactsStore::dav_collection / dav_resources):
// a book is the collection `/carddav/{book_id}/` and a contact
// is the resource `/carddav/{book_id}/{contact_id}.vcf` inside
// it — the resource name is the contact id, which is also the
// vCard UID the core serializer writes, so the three never
// disagree. Sync tokens are the change log's sequence numbers
// rendered as decimal text (the core's token space, verbatim).
//
// `il_platform::Response` cannot carry response headers, and a
// CardDAV surface without an ETag header is not a CardDAV
// surface, so this service serves through its own loop (below)
// whose response type adds headers; the request parser mirrors
// il-platform's exactly (one request per connection, body by
// Content-Length, any method token dispatched).
// ---------------------------------------------------------------------------

/// An HTTP response with headers — the DAV layer's ETag carrier.
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: String,
    headers: Vec<(String, String)>,
}

impl From<Response> for HttpResponse {
    fn from(resp: Response) -> HttpResponse {
        HttpResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
            headers: Vec::new(),
        }
    }
}

fn dav_typed(status: u16, code: &str, message: impl Into<String>) -> HttpResponse {
    typed(status, code, message).into()
}

/// Escape a text value for XML content / attribute use — the
/// `il-iso20022` core's hand-rolled `esc` pattern (the tree's one
/// existing XML writer), all five predefined entities.
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Undo XML entity escaping (the `il-iso20022` `unesc` pattern:
/// `&amp;` is replaced LAST so `&amp;lt;` reads back as `&lt;`).
fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The text of the first element whose LOCAL name (namespace
/// prefix stripped) is `local`, or None. Hand-rolled scanning in
/// the same spirit as the writers above: this reads exactly the
/// two elements a sync-collection request carries (`sync-token`,
/// `sync-level`) and judges nothing else about the document. A
/// self-closing element yields None (no text) — for `sync-token`
/// that is the RFC's empty token, an initial sync.
fn xml_element_text(xml: &str, local: &str) -> Option<String> {
    let mut rest = xml;
    loop {
        let lt = rest.find('<')?;
        let gt = lt + rest[lt..].find('>')?;
        let tag = rest[lt + 1..gt].trim();
        if tag.starts_with('?') || tag.starts_with('!') || tag.starts_with('/') {
            rest = &rest[gt + 1..];
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let local_name = name.rsplit(':').next().unwrap_or(name);
        if local_name == local && !tag.ends_with('/') {
            let after = &rest[gt + 1..];
            let close = after.find('<')?;
            return Some(xml_unescape(after[..close].trim()));
        }
        rest = &rest[gt + 1..];
    }
}

// ---------------------------------------------------------------------------
// Minimal XML tree parser + DAV filter machinery (lane L-127) —
// the REPORT bodies (addressbook-query / addressbook-multiget)
// are nested, so the flat `xml_element_text` scan above cannot
// read them. This is the same hand-rolled spirit extended to a
// tiny recursive tree: elements (local name + qualified name),
// attributes, text (entity-unescaped, CDATA taken raw), comments
// and processing instructions skipped. Anything not well-formed
// by these rules is an Err — the query handlers turn that into
// the RFC's `valid-filter` refusal, never a guessed reading.
// (il-calendar-service carries the same parser shape for its
// CalDAV REPORTs; the two copies are deliberate — a shared DAV
// crate is a coordinator-level refactor, out of lane scope.)
// ---------------------------------------------------------------------------

struct XmlNode {
    qname: String,
    name: String,
    /// (qualified name, local name, value) per attribute.
    attrs: Vec<(String, String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

impl XmlNode {
    fn child(&self, local: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == local)
    }

    fn children_named<'a>(&'a self, local: &str) -> Vec<&'a XmlNode> {
        self.children.iter().filter(|c| c.name == local).collect()
    }

    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(_, l, _)| l == local)
            .map(|(_, _, v)| v.as_str())
    }
}

fn xml_local_name(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

fn xml_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

/// Index of the `>` closing the tag that starts at `from`,
/// skipping over quoted attribute values.
fn xml_tag_end(xml: &str, from: usize) -> Result<usize, ()> {
    let b = xml.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = from + 1;
    while i < b.len() {
        match quote {
            Some(q) => {
                if b[i] == q {
                    quote = None;
                }
            }
            None => match b[i] {
                b'"' | b'\'' => quote = Some(b[i]),
                b'>' => return Ok(i),
                b'<' => return Err(()),
                _ => {}
            },
        }
        i += 1;
    }
    Err(())
}

fn xml_parse_open_tag(inner: &str) -> Result<XmlNode, ()> {
    let inner = inner.trim();
    if inner.is_empty() {
        return Err(());
    }
    let mut parts = inner.splitn(2, |c: char| c.is_whitespace());
    let qname = parts.next().unwrap_or("");
    if !xml_name_ok(qname) {
        return Err(());
    }
    let mut attrs = Vec::new();
    let mut rest = parts.next().unwrap_or("").trim();
    while !rest.is_empty() {
        let eq = rest.find('=').ok_or(())?;
        let aname = rest[..eq].trim();
        if !xml_name_ok(aname) {
            return Err(());
        }
        let after = rest[eq + 1..].trim_start();
        let quote = after.chars().next().ok_or(())?;
        if quote != '"' && quote != '\'' {
            return Err(());
        }
        let vend = after[1..].find(quote).ok_or(())? + 1;
        let value = xml_unescape(&after[1..vend]);
        attrs.push((
            aname.to_string(),
            xml_local_name(aname).to_string(),
            value,
        ));
        rest = after[vend + 1..].trim();
    }
    Ok(XmlNode {
        qname: qname.to_string(),
        name: xml_local_name(qname).to_string(),
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn parse_xml(xml: &str) -> Result<XmlNode, ()> {
    let b = xml.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;
    while pos < b.len() {
        if b[pos] == b'<' {
            if xml[pos..].starts_with("<!--") {
                let end = xml[pos + 4..].find("-->").ok_or(())? + pos + 4;
                pos = end + 3;
            } else if xml[pos..].starts_with("<![CDATA[") {
                let end = xml[pos + 9..].find("]]>").ok_or(())? + pos + 9;
                match stack.last_mut() {
                    Some(top) => top.text.push_str(&xml[pos + 9..end]),
                    None => return Err(()),
                }
                pos = end + 3;
            } else if xml[pos..].starts_with("<?") {
                let end = xml[pos + 2..].find("?>").ok_or(())? + pos + 2;
                pos = end + 2;
            } else if xml[pos..].starts_with("<!") {
                pos = xml_tag_end(xml, pos)? + 1;
            } else if xml[pos..].starts_with("</") {
                let end = xml[pos..].find('>').ok_or(())? + pos;
                let qname = xml[pos + 2..end].trim();
                let node = stack.pop().ok_or(())?;
                if node.qname != qname {
                    return Err(());
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => {
                        if root.is_some() {
                            return Err(());
                        }
                        root = Some(node);
                    }
                }
                pos = end + 1;
            } else {
                let end = xml_tag_end(xml, pos)?;
                let inner = xml[pos + 1..end].trim_end();
                let (inner, self_closing) = match inner.strip_suffix('/') {
                    Some(stripped) => (stripped, true),
                    None => (inner, false),
                };
                let node = xml_parse_open_tag(inner)?;
                if self_closing {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(node),
                        None => {
                            if root.is_some() {
                                return Err(());
                            }
                            root = Some(node);
                        }
                    }
                } else {
                    stack.push(node);
                }
                pos = end + 1;
            }
        } else {
            let end = xml[pos..].find('<').map(|i| i + pos).unwrap_or(b.len());
            let chunk = &xml[pos..end];
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&xml_unescape(chunk));
            } else if !chunk.trim().is_empty() {
                return Err(());
            }
            pos = end;
        }
    }
    if !stack.is_empty() {
        return Err(());
    }
    root.ok_or(())
}

/// Why a REPORT body was refused: `Valid` is a malformed or
/// misplaced filter (403 `valid-filter` — the client fixes its
/// XML), `Unsupported` is a well-formed construct this service
/// does not implement (403 `unsupported-filter` — the client
/// must not be handed a silently widened result instead).
#[derive(Debug)]
enum FilterError {
    Valid,
    Unsupported,
}

fn dav_filter_error(err: FilterError) -> HttpResponse {
    match err {
        FilterError::Valid => xml_response(
            403,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><C:valid-filter/></D:error>\n".to_string(),
        ),
        FilterError::Unsupported => xml_response(
            403,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><C:unsupported-filter/></D:error>\n".to_string(),
        ),
    }
}

/// The request's property selection, read the way the REPORT
/// RFCs define it: a `prop` element names the wanted properties,
/// `propname` asks for names only, and `allprop` — or no
/// selection element at all — asks for the full set. (PROPFIND
/// in this service predates body reading and always returns its
/// fixed set; the REPORTs are the surfaces that honor a
/// selection, and they say so here rather than pretending
/// PROPFIND does too.)
enum PropSelection {
    All,
    Names,
    Props(Vec<String>),
}

fn prop_selection(root: &XmlNode) -> PropSelection {
    if let Some(prop) = root.child("prop") {
        return PropSelection::Props(
            prop.children.iter().map(|c| c.qname.clone()).collect(),
        );
    }
    if root.child("propname").is_some() {
        return PropSelection::Names;
    }
    PropSelection::All
}

/// One member's `<D:response>` for the query / multiget REPORTs:
/// like `dav_member_response`, but the selection decides whether
/// the resource's data (`address-data`) rides along, and a
/// requested property outside the member vocabulary is answered
/// with a 404 propstat naming it (RFC 4918 §9.1's rule) instead
/// of being silently dropped.
fn dav_data_member_response(
    book_id: &str,
    stored: &StoredContact,
    selection: &PropSelection,
) -> String {
    let contact = &stored.contact;
    let href = xml_escape(&resource_href(book_id, contact.id.as_str()));
    let etag = xml_escape(&contact_etag(contact));
    let display = xml_escape(&contact.fn_name);
    let data = xml_escape(&contact_to_vcard(contact));
    // The member vocabulary, in canonical order: (local name,
    // rendered element for a value response).
    let known: Vec<(&str, String)> = vec![
        ("displayname", format!("<D:displayname>{display}</D:displayname>")),
        ("getetag", format!("<D:getetag>{etag}</D:getetag>")),
        (
            "getcontenttype",
            "<D:getcontenttype>text/vcard; charset=utf-8</D:getcontenttype>".to_string(),
        ),
        ("resourcetype", "<D:resourcetype/>".to_string()),
        (
            "address-data",
            format!("<C:address-data>{data}</C:address-data>"),
        ),
    ];
    let names_only: Vec<String> = known
        .iter()
        .map(|(local, _)| {
            if *local == "address-data" {
                "<C:address-data/>".to_string()
            } else {
                format!("<D:{local}/>")
            }
        })
        .collect();
    match selection {
        PropSelection::All => {
            let props: Vec<&str> = known.iter().map(|(_, el)| el.as_str()).collect();
            format!(
                " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
                props.join("\n    ")
            )
        }
        PropSelection::Names => format!(
            " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
            names_only.join("\n    ")
        ),
        PropSelection::Props(wanted) => {
            let wanted_locals: Vec<&str> =
                wanted.iter().map(|q| xml_local_name(q)).collect();
            let mut ok_props: Vec<&str> = Vec::new();
            for (local, el) in &known {
                if wanted_locals.contains(local) {
                    ok_props.push(el.as_str());
                }
            }
            let mut unknown: Vec<&str> = Vec::new();
            for q in wanted {
                if !known.iter().any(|(local, _)| *local == xml_local_name(q)) {
                    unknown.push(q.as_str());
                }
            }
            let mut out = format!(
                " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n",
                ok_props.join("\n    ")
            );
            if !unknown.is_empty() {
                let named: Vec<String> =
                    unknown.iter().map(|q| format!("<{q}/>")).collect();
                out.push_str(&format!(
                    "  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 404 Not Found</D:status>\n  </D:propstat>\n",
                    named.join("\n    ")
                ));
            }
            out.push_str(" </D:response>\n");
            out
        }
    }
}

/// A bare 404 `<D:response>` for an href a multiget named that
/// does not resolve to a live resource in the addressed
/// collection — the same isolation shape the rest of this DAV
/// surface uses (a resource in another book, or nowhere, is a
/// 404 entry, never a whole-request failure and never a 403
/// that would confirm it exists elsewhere).
fn dav_href_404_response(href: &str) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:status>HTTP/1.1 404 Not Found</D:status>\n </D:response>\n",
        xml_escape(href)
    )
}

// -- text-match (RFC 6352 §8.4.5 shape) --------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchType {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

struct TextMatch {
    needle: String,
    match_type: MatchType,
    negate: bool,
    /// `i;octet` collation: byte-exact, case-sensitive. The
    /// default (`i;ascii-casemap`, also what an absent collation
    /// attribute means) compares case-insensitively — the same
    /// rule the core search (and its JSON surface) uses.
    octet: bool,
}

fn parse_text_match(node: &XmlNode) -> Result<TextMatch, FilterError> {
    let octet = match node.attr("collation") {
        None | Some("i;ascii-casemap") => false,
        Some("i;octet") => true,
        Some(_) => return Err(FilterError::Unsupported),
    };
    let match_type = match node.attr("match-type") {
        None | Some("contains") => MatchType::Contains,
        Some("equals") => MatchType::Equals,
        Some("starts-with") => MatchType::StartsWith,
        Some("ends-with") => MatchType::EndsWith,
        Some(_) => return Err(FilterError::Unsupported),
    };
    let negate = match node.attr("negate-condition") {
        None | Some("no") => false,
        Some("yes") => true,
        Some(_) => return Err(FilterError::Valid),
    };
    Ok(TextMatch {
        needle: node.text.trim().to_string(),
        match_type,
        negate,
        octet,
    })
}

fn text_match_eval(tm: &TextMatch, value: &str) -> bool {
    let (v, n) = if tm.octet {
        (value.to_string(), tm.needle.clone())
    } else {
        (value.to_lowercase(), tm.needle.to_lowercase())
    };
    let hit = match tm.match_type {
        MatchType::Equals => v == n,
        MatchType::Contains => v.contains(&n),
        MatchType::StartsWith => v.starts_with(&n),
        MatchType::EndsWith => v.ends_with(&n),
    };
    hit != tm.negate
}

fn collection_href(book_id: &str) -> String {
    format!("/carddav/{book_id}/")
}

fn resource_href(book_id: &str, contact_id: &str) -> String {
    format!("/carddav/{book_id}/{contact_id}.vcf")
}

fn xml_response(status: u16, body: String) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "application/xml; charset=utf-8",
        body,
        headers: Vec::new(),
    }
}

/// A DAV protocol error in XML form (RFC 4918 §16): the error
/// element a client keys its recovery on.
fn dav_xml_error(status: u16, error_element: &str) -> HttpResponse {
    xml_response(
        status,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:{error_element}/></D:error>\n"
        ),
    )
}

fn vcard_http_response(status: u16, contact: &Contact) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "text/vcard; charset=utf-8",
        body: contact_to_vcard(contact),
        headers: vec![("ETag".to_string(), contact_etag(contact))],
    }
}

/// One member's `<D:response>` for a live resource (PROPFIND and
/// sync-collection share this shape).
fn dav_member_response(book_id: &str, stored: &StoredContact) -> String {
    let contact = &stored.contact;
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:getetag>{}</D:getetag>\n    <D:getcontenttype>text/vcard; charset=utf-8</D:getcontenttype>\n    <D:resourcetype/>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&resource_href(book_id, contact.id.as_str())),
        xml_escape(&contact.fn_name),
        xml_escape(&contact_etag(contact)),
    )
}

/// A deleted member's `<D:response>` in a sync report: href plus
/// a bare 404 status, no propstat (RFC 6578 §3.5).
fn dav_tombstone_response(book_id: &str, contact_id: &str) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:status>HTTP/1.1 404 Not Found</D:status>\n </D:response>\n",
        xml_escape(&resource_href(book_id, contact_id)),
    )
}

/// The collection's own `<D:response>` for PROPFIND: displayname,
/// collection + addressbook resourcetype, the collection's
/// current sync token — as the RFC 6578 `sync-token` property and
/// as the widely implemented `getctag` equivalent, both carrying
/// the core's current token for this store — and the
/// supported-report-set advertising exactly the REPORTs this
/// service implements (sync-collection, addressbook-query,
/// addressbook-multiget; the set is pinned against the handlers
/// by test — an advertised-but-unimplemented or
/// implemented-but-unadvertised report is a defect).
fn dav_collection_response(book: &AddressBook, sync_token: u64) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>\n    <D:sync-token>{}</D:sync-token>\n    <CS:getctag>{}</CS:getctag>\n    <D:supported-report-set><D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report><D:supported-report><D:report><C:addressbook-query/></D:report></D:supported-report><D:supported-report><D:report><C:addressbook-multiget/></D:report></D:supported-report></D:supported-report-set>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&collection_href(book.id.as_str())),
        xml_escape(&book.name),
        sync_token,
        sync_token,
    )
}

fn multistatus(responses: &str, sync_token: Option<u64>) -> String {
    let token = match sync_token {
        Some(t) => format!(" <D:sync-token>{t}</D:sync-token>\n"),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\" xmlns:CS=\"http://calendarserver.org/ns/\">\n{responses}{token}</D:multistatus>\n"
    )
}

/// Authenticate and resolve the caller's access to a DAV book —
/// the JSON endpoints' rules verbatim (no token → 401, no access
/// → 404 isolation), shared by every DAV handler.
fn dav_visible(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> Result<(String, Access), HttpResponse> {
    let caller = auth(config, request).map_err(HttpResponse::from)?;
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, book_id) {
        Ok((_, access)) => Ok((caller, access)),
        Err(resp) => Err(resp.into()),
    }
}

// -- DAV resources: GET / PUT / DELETE --------------------------------------

fn dav_get_resource(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, book_id) {
        return resp;
    }
    let data = shared.data.lock().unwrap();
    let stored = match visible_contact(&data, book_id, contact_id) {
        Ok(s) => s,
        Err(resp) => return resp.into(),
    };
    // If-None-Match: a client that already holds this ETag gets a
    // bodyless 304 instead of the card again.
    if let Some(inm) = request.header("if-none-match") {
        if inm.trim() == "*" || inm.trim() == contact_etag(&stored.contact) {
            return HttpResponse {
                status: 304,
                content_type: "text/vcard; charset=utf-8",
                body: String::new(),
                headers: vec![("ETag".to_string(), contact_etag(&stored.contact))],
            };
        }
    }
    vcard_http_response(200, &stored.contact)
}

/// Evaluate the conditional-write preconditions of a DAV PUT
/// against the resource's current state (`None` = no live
/// resource at this href). A failed precondition is a 412 and
/// the caller writes nothing (RFC 4918 §9.2 / RFC 6352 §6.3.2).
fn dav_put_preconditions(
    request: &Request,
    current: Option<&Contact>,
) -> Result<(), HttpResponse> {
    let failed = || dav_typed(412, "precondition_failed", "If-Match ETag does not match the resource's current ETag");
    if let Some(if_match) = request.header("if-match") {
        let if_match = if_match.trim();
        match current {
            None => return Err(failed()),
            Some(contact) => {
                if if_match != "*" && if_match != contact_etag(contact) {
                    return Err(failed());
                }
            }
        }
    }
    if let Some(inm) = request.header("if-none-match") {
        let inm = inm.trim();
        if let Some(contact) = current {
            if inm == "*" || inm == contact_etag(contact) {
                return Err(failed());
            }
        }
    }
    Ok(())
}

fn dav_put_resource(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> HttpResponse {
    let (_caller, access) = match dav_visible(shared, config, request, book_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot write contacts").into();
    }
    // Parse FIRST, with the core codec: a malformed card is a 400
    // carrying the codec's typed error and nothing is stored.
    let body = match String::from_utf8(request.body.clone()) {
        Ok(text) => text,
        Err(_) => return dav_typed(400, "bad_request", "request body is not valid UTF-8"),
    };
    let now = now_unix();
    let (parsed, _unknown) = match parse_vcard(&body, &BookId(book_id.to_string()), now) {
        Ok(pair) => pair,
        Err(e) => {
            return typed(400, vcard_error_code(&e), e.to_string()).into();
        }
    };
    // The href is the resource's identity: a card whose UID names
    // a different resource is refused rather than filed under two
    // names (a serialize → parse round trip always agrees, since
    // the serializer writes the contact id as the UID). A card
    // with NO UID takes the href's name — the parser mints a
    // fresh id for those, which is not a mismatch.
    let uid_line = body.lines().find_map(|line| {
        let head = line.split([':', ';']).next().unwrap_or("");
        let name = head.rsplit('.').next().unwrap_or(head).trim();
        if name.eq_ignore_ascii_case("UID") {
            line.split_once(':').map(|(_, v)| v.trim().to_string())
        } else {
            None
        }
    });
    if let Some(uid) = uid_line {
        if !uid.is_empty() && uid != contact_id {
            return dav_typed(
                400,
                "uid_mismatch",
                "the vCard UID does not match the resource name in the request URL",
            );
        }
    }
    // The parsed card still passes the core's draft validation,
    // like every other write path in this service.
    let draft = ContactDraft {
        book_id: BookId(book_id.to_string()),
        fn_name: parsed.fn_name.clone(),
        names: parsed.names.clone(),
        org: parsed.org.clone(),
        title: parsed.title.clone(),
        emails: parsed.emails.clone(),
        phones: parsed.phones.clone(),
        addresses: parsed.addresses.clone(),
        urls: parsed.urls.clone(),
        birthday: parsed.birthday.clone(),
        anniversary: parsed.anniversary.clone(),
        notes: parsed.notes.clone(),
        groups: parsed.groups.clone(),
        photo_ref: parsed.photo_ref.clone(),
    };
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp.into();
    }
    let mut data = shared.data.lock().unwrap();
    // A trashed record at this id is not a live resource: a PUT
    // creates over it (the JSON trash view loses it), exactly as
    // a PUT to a never-used href creates.
    let current: Option<Contact> = match data.contacts.get(contact_id) {
        Some(stored)
            if stored.contact.book_id.as_str() == book_id && stored.trashed_at.is_none() =>
        {
            Some(stored.contact.clone())
        }
        _ => None,
    };
    if let Err(resp) = dav_put_preconditions(request, current.as_ref()) {
        return resp;
    }
    let existed = current.is_some();
    let contact = Contact {
        id: ContactId(contact_id.to_string()),
        book_id: BookId(book_id.to_string()),
        fn_name: draft.fn_name,
        names: draft.names,
        org: draft.org,
        title: draft.title,
        emails: draft.emails,
        phones: draft.phones,
        addresses: draft.addresses,
        urls: draft.urls,
        birthday: draft.birthday,
        anniversary: draft.anniversary,
        notes: draft.notes,
        groups: draft.groups,
        photo_ref: draft.photo_ref,
        created_at: current.as_ref().map(|c| c.created_at).unwrap_or(now),
        updated_at: now,
    };
    let etag = contact_etag(&contact);
    let favorite =
        data.contacts.get(contact_id).map(|s| s.favorite).unwrap_or(false);
    data.contacts.insert(
        contact_id.to_string(),
        StoredContact { contact, favorite, trashed_at: None },
    );
    log_change(
        &mut data,
        book_id,
        Some(contact_id),
        if existed { ChangeKind::ContactUpdated } else { ChangeKind::ContactCreated },
        Some(etag),
    );
    shared.persist(&data);
    let stored = data.contacts.get(contact_id).expect("contact written above");
    vcard_http_response(if existed { 200 } else { 201 }, &stored.contact)
}

fn dav_delete_resource(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: &str,
) -> HttpResponse {
    let (_caller, access) = match dav_visible(shared, config, request, book_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot delete contacts").into();
    }
    let mut data = shared.data.lock().unwrap();
    let current = match visible_contact(&data, book_id, contact_id) {
        Ok(s) => s.contact.clone(),
        Err(resp) => return resp.into(),
    };
    if let Some(if_match) = request.header("if-match") {
        let if_match = if_match.trim();
        if if_match != "*" && if_match != contact_etag(&current) {
            return contacts_error_response(&ContactsError::PreconditionFailed).into();
        }
    }
    // A DAV DELETE removes the resource outright (the JSON
    // DELETE's trash state is a JSON-API affordance; a sync
    // client's delete is final). The change log keeps the
    // tombstone, carrying the ETag the resource had just before
    // deletion — the core delete's rule.
    let last_etag = contact_etag(&current);
    data.contacts.remove(contact_id);
    log_change(
        &mut data,
        book_id,
        Some(contact_id),
        ChangeKind::ContactDeleted,
        Some(last_etag),
    );
    shared.persist(&data);
    HttpResponse { status: 204, content_type: "text/plain", body: String::new(), headers: Vec::new() }
}

// -- DAV PROPFIND -------------------------------------------------------------

/// Depth handling, stated: `0` names the target alone, `1` adds
/// the collection's members, an absent Depth header is treated
/// as `0` (a deliberate subset choice — the RFC's infinity
/// default is not implemented), and any other value, `infinity`
/// included, is refused 403 with the RFC's
/// `propfind-finite-depth` error, which a client recovers from
/// by re-asking at a finite depth.
fn dav_depth(request: &Request) -> Result<u32, HttpResponse> {
    match request.header("depth") {
        None => Ok(0),
        Some("0") => Ok(0),
        Some("1") => Ok(1),
        Some(_) => Err(dav_xml_error(403, "propfind-finite-depth")),
    }
}

fn dav_propfind(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
    contact_id: Option<&str>,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, book_id) {
        return resp;
    }
    let depth = match dav_depth(request) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Some(cid) = contact_id {
        if depth != 0 {
            return dav_xml_error(403, "propfind-finite-depth");
        }
        return match visible_contact(&data, book_id, cid) {
            Ok(stored) => xml_response(207, multistatus(&dav_member_response(book_id, stored), None)),
            Err(resp) => resp.into(),
        };
    }
    let book = data.books.get(book_id).expect("book visible above").clone();
    let mut responses = dav_collection_response(&book, data.sync_seq);
    if depth == 1 {
        // Members in the core dav_resources order: by href.
        let mut members: Vec<&StoredContact> = data
            .contacts
            .values()
            .filter(|s| s.contact.book_id.as_str() == book_id && s.trashed_at.is_none())
            .collect();
        members.sort_by(|a, b| {
            resource_href(book_id, a.contact.id.as_str())
                .cmp(&resource_href(book_id, b.contact.id.as_str()))
        });
        for member in members {
            responses.push_str(&dav_member_response(book_id, member));
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV REPORT: sync-collection (RFC 6578) -----------------------------------

fn dav_report_sync(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, book_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    if !body.contains("sync-collection") {
        return dav_typed(
            400,
            "unsupported_report",
            "this REPORT is not supported on an address book collection (supported: sync-collection, addressbook-query, addressbook-multiget)",
        );
    }
    // sync-level: 1 is the member level; `infinite` is accepted
    // and means the same thing here (an address book's members
    // are flat — there are no nested collections to recurse into).
    match xml_element_text(&body, "sync-level").as_deref() {
        None | Some("1") | Some("infinite") => {}
        Some(other) => {
            return dav_typed(400, "bad_request", format!("unsupported sync-level '{other}'"));
        }
    }
    // The request token: absent, empty or "0" is an initial sync.
    // Anything else must be a token this store issued; an
    // unparseable or ahead-of-the-log token is refused 403 with
    // the RFC 6578 `valid-sync-token` error — the recoverable
    // signal that tells the client to restart from an initial
    // sync, never a silently wrong delta.
    let token: u64 = match xml_element_text(&body, "sync-token") {
        None => 0,
        Some(text) if text.is_empty() => 0,
        Some(text) => match text.parse::<u64>() {
            Ok(t) => t,
            Err(_) => return dav_xml_error(403, "valid-sync-token"),
        },
    };
    let data = shared.data.lock().unwrap();
    let sync = match store_changes_since(&data, book_id, token) {
        Ok(sync) => sync,
        Err(ContactsError::InvalidSyncToken) => {
            return dav_xml_error(403, "valid-sync-token");
        }
        Err(e) => return contacts_error_response(&e).into(),
    };
    let mut responses = String::new();
    if token == 0 {
        // Initial sync: every live member once, in href order,
        // with its current ETag.
        let mut members: Vec<&StoredContact> = data
            .contacts
            .values()
            .filter(|s| s.contact.book_id.as_str() == book_id && s.trashed_at.is_none())
            .collect();
        members.sort_by(|a, b| {
            resource_href(book_id, a.contact.id.as_str())
                .cmp(&resource_href(book_id, b.contact.id.as_str()))
        });
        for member in members {
            responses.push_str(&dav_member_response(book_id, member));
        }
    } else {
        // Delta sync: coalesce the window's entries per contact —
        // only each contact's LAST disposition in the window is
        // reported (a create followed by an update is one member
        // at its current ETag; any contact whose last entry is a
        // deletion, or which is no longer live, is the RFC's 404
        // tombstone response). Book-level entries advance the
        // token but name no member.
        let mut last: Vec<(String, ChangeKind, u64)> = Vec::new();
        for entry in &sync.changes {
            let Some(cid) = &entry.contact_id else { continue };
            match entry.kind {
                ChangeKind::ContactCreated
                | ChangeKind::ContactUpdated
                | ChangeKind::ContactDeleted => {
                    let cid = cid.as_str().to_string();
                    match last.iter_mut().find(|(id, _, _)| *id == cid) {
                        Some(slot) => {
                            slot.1 = entry.kind;
                            slot.2 = entry.seq;
                        }
                        None => last.push((cid, entry.kind, entry.seq)),
                    }
                }
                _ => {}
            }
        }
        last.sort_by_key(|(_, _, seq)| *seq);
        for (cid, kind, _) in &last {
            let live = data.contacts.get(cid).filter(|s| {
                s.contact.book_id.as_str() == book_id && s.trashed_at.is_none()
            });
            match (kind, live) {
                (ChangeKind::ContactDeleted, _) | (_, None) => {
                    responses.push_str(&dav_tombstone_response(book_id, cid));
                }
                (_, Some(stored)) => {
                    responses.push_str(&dav_member_response(book_id, stored));
                }
            }
        }
    }
    xml_response(207, multistatus(&responses, Some(sync.new_token)))
}

// -- DAV REPORT: addressbook-query (RFC 6352 §8.6) ---------------------------
//
// The filter subset, stated exactly. A query's filter is a list
// of prop-filters combined by its `test` attribute (`anyof`,
// the default, is an OR; `allof` is an AND — both honored). A
// prop-filter names one of the properties this service can
// evaluate correctly against the model:
//
//   FN, N (matched over the structured name's parts — given,
//   family, additional), ORG, TITLE, EMAIL, TEL.
//
// FN / N / ORG / EMAIL / TEL are exactly the fields the core
// search indexes, so an anyof query of contains text-matches
// over those five returns the same set as the JSON search for
// the same needle (pinned by test). TITLE is carried by the
// model and filterable here, but is NOT part of the core search
// index — a per-property DAV filter with no JSON equivalent, a
// named difference, not a divergent answer to an equivalent
// query. A text-match is a substring by default
// (`match-type` equals / contains / starts-with / ends-with),
// case-insensitive under the default `i;ascii-casemap`
// collation (the core search's own rule); `i;octet` is honored
// as the byte-exact, case-sensitive comparison the RFC names.
// is-not-defined is evaluated against the model's real
// definedness (FN / N always, ORG / TITLE when present, EMAIL /
// TEL when non-empty), and a bare prop-filter is an existence
// test.
//
// Refused with 403 `unsupported-filter`, never approximated:
// any prop-filter naming a property outside the set above —
// including NICKNAME, which the model does not carry at all,
// and NOTE / URL / ADR / BDAY / ANNIVERSARY / CATEGORIES /
// PHOTO, which it carries but this query surface does not
// evaluate — param-filters, and unknown collations or
// match-types. Malformed XML, a missing prop-filter name, a
// bad `test` value, or a malformed limit is 403 `valid-filter`.
// The `limit` element is honored when present: `nresults`
// truncates to the first N matches in the book's deterministic
// order (fn_name case-insensitive, then id — the JSON list
// order), with no marker claimed beyond the shorter result.

enum AddrPropKind {
    IsNotDefined,
    Exists,
    Text(TextMatch),
}

struct AddrPropFilter {
    name: String,
    kind: AddrPropKind,
}

struct AddrFilter {
    /// `test="allof"`: every prop-filter must match. Otherwise
    /// (`anyof`, the RFC default) at least one must.
    all: bool,
    props: Vec<AddrPropFilter>,
}

fn parse_addr_prop_filter(node: &XmlNode) -> Result<AddrPropFilter, FilterError> {
    let name = match node.attr("name") {
        Some(n) if !n.trim().is_empty() => n.trim().to_uppercase(),
        _ => return Err(FilterError::Valid),
    };
    match name.as_str() {
        "FN" | "N" | "ORG" | "TITLE" | "EMAIL" | "TEL" => {}
        _ => return Err(FilterError::Unsupported),
    }
    let mut text: Option<TextMatch> = None;
    let mut not_defined = false;
    for child in &node.children {
        match child.name.as_str() {
            "is-not-defined" => not_defined = true,
            "text-match" => {
                if text.is_some() {
                    return Err(FilterError::Valid);
                }
                text = Some(parse_text_match(child)?);
            }
            "param-filter" => return Err(FilterError::Unsupported),
            _ => return Err(FilterError::Valid),
        }
    }
    if not_defined {
        if text.is_some() || node.children.len() != 1 {
            return Err(FilterError::Valid);
        }
        return Ok(AddrPropFilter { name, kind: AddrPropKind::IsNotDefined });
    }
    let kind = match text {
        Some(tm) => AddrPropKind::Text(tm),
        None => AddrPropKind::Exists,
    };
    Ok(AddrPropFilter { name, kind })
}

/// The parsed query: the filter (None = no filter element, the
/// RFC's unfiltered query) and the limit (None = no limit).
struct AddrQuery {
    filter: Option<AddrFilter>,
    limit: Option<usize>,
}

fn parse_addressbook_query(root: &XmlNode) -> Result<AddrQuery, FilterError> {
    let mut limit = None;
    if let Some(limit_node) = root.child("limit") {
        if let Some(n) = limit_node.child("nresults") {
            limit = Some(
                n.text
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| FilterError::Valid)?,
            );
        }
    }
    let Some(filter_node) = root.child("filter") else {
        return Ok(AddrQuery { filter: None, limit });
    };
    let all = match filter_node.attr("test") {
        None | Some("anyof") => false,
        Some("allof") => true,
        Some(_) => return Err(FilterError::Valid),
    };
    let mut props = Vec::new();
    for child in &filter_node.children {
        if child.name != "prop-filter" {
            return Err(FilterError::Valid);
        }
        props.push(parse_addr_prop_filter(child)?);
    }
    Ok(AddrQuery { filter: Some(AddrFilter { all, props }), limit })
}

fn addr_prop_defined(contact: &Contact, name: &str) -> bool {
    match name {
        "FN" | "N" => true,
        "ORG" => contact.org.is_some(),
        "TITLE" => contact.title.is_some(),
        "EMAIL" => !contact.emails.is_empty(),
        "TEL" => !contact.phones.is_empty(),
        _ => false,
    }
}

fn addr_prop_values<'a>(contact: &'a Contact, name: &str) -> Vec<&'a str> {
    match name {
        "FN" => vec![contact.fn_name.as_str()],
        "N" => {
            let mut out = vec![
                contact.names.given.as_str(),
                contact.names.family.as_str(),
            ];
            for add in &contact.names.additional {
                out.push(add.as_str());
            }
            out
        }
        "ORG" => contact.org.as_deref().into_iter().collect(),
        "TITLE" => contact.title.as_deref().into_iter().collect(),
        "EMAIL" => contact.emails.iter().map(|e| e.value.as_str()).collect(),
        "TEL" => contact.phones.iter().map(|p| p.value.as_str()).collect(),
        _ => Vec::new(),
    }
}

fn addr_prop_matches(contact: &Contact, pf: &AddrPropFilter) -> bool {
    match &pf.kind {
        AddrPropKind::IsNotDefined => !addr_prop_defined(contact, &pf.name),
        AddrPropKind::Exists => addr_prop_defined(contact, &pf.name),
        AddrPropKind::Text(tm) => {
            let values = addr_prop_values(contact, &pf.name);
            !values.is_empty() && values.iter().any(|v| text_match_eval(tm, v))
        }
    }
}

fn addr_filter_matches(contact: &Contact, filter: &AddrFilter) -> bool {
    if filter.props.is_empty() {
        return true;
    }
    if filter.all {
        filter.props.iter().all(|pf| addr_prop_matches(contact, pf))
    } else {
        filter.props.iter().any(|pf| addr_prop_matches(contact, pf))
    }
}

fn dav_report_query(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, book_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let root = match parse_xml(&body) {
        Ok(root) if root.name == "addressbook-query" => root,
        _ => return dav_filter_error(FilterError::Valid),
    };
    let query = match parse_addressbook_query(&root) {
        Ok(q) => q,
        Err(e) => return dav_filter_error(e),
    };
    let selection = prop_selection(&root);
    let data = shared.data.lock().unwrap();
    // The book's live contacts in its deterministic order — the
    // JSON list order — filtered, then truncated by the limit.
    let mut responses = String::new();
    let mut emitted = 0usize;
    for stored in live_contacts(&data, book_id, "", None, None) {
        if let Some(limit) = query.limit {
            if emitted >= limit {
                break;
            }
        }
        let matched = match &query.filter {
            None => true,
            Some(f) => addr_filter_matches(&stored.contact, f),
        };
        if matched {
            responses.push_str(&dav_data_member_response(book_id, stored, &selection));
            emitted += 1;
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV REPORT: addressbook-multiget (RFC 6352 §8.7) ------------------------

fn dav_report_multiget(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, book_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let root = match parse_xml(&body) {
        Ok(root) if root.name == "addressbook-multiget" => root,
        _ => {
            return dav_typed(
                400,
                "bad_request",
                "an addressbook-multiget REPORT body must be an addressbook-multiget document",
            )
        }
    };
    let selection = prop_selection(&root);
    let data = shared.data.lock().unwrap();
    let prefix = collection_href(book_id);
    let mut responses = String::new();
    // One response per requested href, in request order —
    // duplicates included, exactly as the RFC's multiget reads.
    // A trashed contact is not a live resource: it answers 404
    // like any other non-resource.
    for href_node in root.children_named("href") {
        let href = href_node.text.trim();
        let stored = href
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".vcf"))
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .and_then(|id| visible_contact(&data, book_id, id).ok());
        match stored {
            Some(stored) => {
                responses.push_str(&dav_data_member_response(book_id, stored, &selection))
            }
            None => responses.push_str(&dav_href_404_response(href)),
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV discovery: principals, home sets, .well-known (lane L-128) ----------
//
// RFC 5397 + RFC 6764 shape, honest subset — the calendar
// service's L-128 discovery discipline, verbatim in shape. The
// principal URL is `/principals/{identity}/` where the
// identity segment is the AUTHENTICATED Bearer identity the
// service already holds — never a request-supplied value: a
// principal path naming anyone else is a 404 (the suite's
// isolation shape), and every href this layer emits is derived
// from the session identity. The address book home set is the
// single href `/carddav/` — the collection root under which
// the caller's books live; enumerating it (PROPFIND Depth 1)
// runs the same `effective_access` filter as the JSON book
// list, so a caller sees exactly their own plus
// shared-with-them books and nothing else. Discovery is not a
// REPORT and is never advertised as one.

fn principal_href(caller: &str) -> String {
    format!("/principals/{caller}/")
}

/// The root response (service root or address book home): the
/// caller's `current-user-principal` plus the address book
/// home set, both derived from the session identity.
fn dav_root_response(root_href: &str, caller: &str, display: &str) -> String {
    let principal = xml_escape(&principal_href(caller));
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:collection/></D:resourcetype>\n    <D:current-user-principal><D:href>{principal}</D:href></D:current-user-principal>\n    <C:addressbook-home-set><D:href>/carddav/</D:href></C:addressbook-home-set>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(root_href),
        xml_escape(display),
    )
}

/// The principal resource's own response: a `principal`
/// resourcetype, its URL (as `principal-url` and as
/// `current-user-principal` — it IS the caller's principal),
/// and the address book home set.
fn dav_principal_response(caller: &str) -> String {
    let href = xml_escape(&principal_href(caller));
    format!(
        " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:principal/></D:resourcetype>\n    <D:principal-url><D:href>{href}</D:href></D:principal-url>\n    <D:current-user-principal><D:href>{href}</D:href></D:current-user-principal>\n    <C:addressbook-home-set><D:href>/carddav/</D:href></C:addressbook-home-set>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(caller),
    )
}

/// PROPFIND on the service root (`/`) or the address book home
/// (`/carddav/`). Depth 0 names the root alone; Depth 1 on the
/// home additionally lists the caller's accessible book
/// collections (the ACL-filtered home enumeration); Depth 1 on
/// `/` lists the same collections (the root's only members are
/// the home's). Unauthenticated → 401.
fn dav_propfind_root(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    root_href: &str,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    let depth = match dav_depth(request) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let display = if root_href == "/" { "Interstitium Contacts" } else { "Address Book Home" };
    let mut responses = dav_root_response(root_href, &caller, display);
    if depth == 1 {
        let data = shared.data.lock().unwrap();
        let mut accessible: Vec<&AddressBook> = data
            .books
            .values()
            .filter(|book| effective_access(&data, book, &caller).is_some())
            .collect();
        accessible.sort_by(|a, b| {
            collection_href(a.id.as_str()).cmp(&collection_href(b.id.as_str()))
        });
        for book in accessible {
            responses.push_str(&dav_collection_response(book, data.sync_seq));
        }
    }
    xml_response(207, multistatus(&responses, None))
}

/// PROPFIND on a principal path. The path's segment is only an
/// address: the resource served is the AUTHENTICATED caller's
/// principal, so a segment naming anyone else is a 404 — this
/// layer never derives a principal from a request value.
fn dav_propfind_principal(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    named: Option<&str>,
) -> HttpResponse {
    let _ = shared;
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if let Some(name) = named {
        if url_decode(name) != caller {
            return dav_typed(404, "not_found", "not found");
        }
    }
    if let Err(resp) = dav_depth(request) {
        return resp;
    }
    xml_response(207, multistatus(&dav_principal_response(&caller), None))
}

/// `GET /.well-known/carddav` (RFC 6764): a redirect to the
/// caller's principal URL. The status is 308 (chosen over 301:
/// it preserves the request method across the redirect, so a
/// PROPFIND sent to the well-known URI still arrives as a
/// PROPFIND). Unauthenticated → 401: the redirect target is
/// per-caller, so there is nothing honest to redirect an
/// anonymous request to, and no home set is ever leaked.
fn dav_well_known(config: &ContactsConfig, request: &Request) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    HttpResponse {
        status: 308,
        content_type: "text/plain",
        body: String::new(),
        headers: vec![("Location".to_string(), principal_href(&caller))],
    }
}

/// Dispatch a REPORT on an address book collection to the
/// REPORT the body names. An unrecognized REPORT keeps the
/// L-125 answer (a typed 400 from the sync handler's own check).
fn dav_report(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    book_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&request.body);
    if body.contains("addressbook-query") {
        dav_report_query(shared, config, request, book_id)
    } else if body.contains("addressbook-multiget") {
        dav_report_multiget(shared, config, request, book_id)
    } else {
        dav_report_sync(shared, config, request, book_id)
    }
}

/// Route the `/carddav/...` subtree. Shapes: the address book
/// home (`/carddav/` — PROPFIND discovery only; REPORTs
/// address collections, so a REPORT here is a typed 405), the
/// collection (`/carddav/{book}` — PROPFIND, REPORT) and a
/// resource (`/carddav/{book}/{contact}.vcf` — GET, PUT,
/// DELETE, PROPFIND). Any other method on these shapes is a
/// 405; any other shape under the prefix is a 404.
fn dav_route(
    shared: &Shared,
    config: &ContactsConfig,
    request: &Request,
    segments: &[&str],
) -> HttpResponse {
    match segments {
        ["carddav"] => match request.method.as_str() {
            "PROPFIND" => dav_propfind_root(shared, config, request, "/carddav/"),
            _ => dav_typed(
                405,
                "method_not_allowed",
                "the address book home supports PROPFIND",
            ),
        },
        ["carddav", book] => match request.method.as_str() {
            "PROPFIND" => dav_propfind(shared, config, request, book, None),
            "REPORT" => dav_report(shared, config, request, book),
            _ => dav_typed(
                405,
                "method_not_allowed",
                "an address book collection supports PROPFIND and REPORT",
            ),
        },
        ["carddav", book, file] => {
            let Some(contact_id) = file.strip_suffix(".vcf") else {
                return dav_typed(404, "not_found", "not found");
            };
            match request.method.as_str() {
                "GET" => dav_get_resource(shared, config, request, book, contact_id),
                "PUT" => dav_put_resource(shared, config, request, book, contact_id),
                "DELETE" => dav_delete_resource(shared, config, request, book, contact_id),
                "PROPFIND" => dav_propfind(shared, config, request, book, Some(contact_id)),
                _ => dav_typed(
                    405,
                    "method_not_allowed",
                    "a contact resource supports GET, PUT, DELETE and PROPFIND",
                ),
            }
        }
        _ => dav_typed(404, "not_found", "not found"),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Contacts</title></head>
<body>
<h1>Interstitium Contacts</h1>
<p>Account-scoped contacts service over the Interstitium contacts
core: address books, view/edit sharing, contacts with full vCard
fields, groups/labels, search, duplicate detection, favorites,
trash/restore, and real vCard and CSV export/import.
An Interstitium Labs product.</p>
<p>CardDAV two-way sync is served under /carddav/ (PROPFIND,
REPORT sync-collection, addressbook-query and
addressbook-multiget, and GET/PUT/DELETE on contact
resources). Principal discovery is served at /principals/
(derived from the authenticated identity), the address book
home at /carddav/, and /.well-known/carddav redirects to
the caller's principal. Not in this service: PGP key
association (a web client concern) and scheduling
extensions.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &ContactsConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-contacts-service", "Interstitium Contacts", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "books"]) => list_books(shared, config, request),
        ("POST", ["api", "v1", "books"]) => create_book(shared, config, request),
        ("GET", ["api", "v1", "books", id]) => get_book(shared, config, request, id),
        ("PUT", ["api", "v1", "books", id]) => update_book(shared, config, request, id),
        ("DELETE", ["api", "v1", "books", id]) => delete_book(shared, config, request, id),
        ("GET", ["api", "v1", "books", id, "shares"]) => list_shares(shared, config, request, id),
        ("POST", ["api", "v1", "books", id, "shares"]) => {
            create_share(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "books", id, "shares", principal]) => {
            delete_share(shared, config, request, id, principal)
        }
        ("GET", ["api", "v1", "books", id, "contacts"]) => {
            list_contacts(shared, config, request, id)
        }
        ("POST", ["api", "v1", "books", id, "contacts"]) => {
            create_contact(shared, config, request, id)
        }
        ("GET", ["api", "v1", "books", id, "contacts", cid]) => {
            get_contact(shared, config, request, id, cid)
        }
        ("PUT", ["api", "v1", "books", id, "contacts", cid]) => {
            replace_contact(shared, config, request, id, cid)
        }
        ("DELETE", ["api", "v1", "books", id, "contacts", cid]) => {
            trash_contact(shared, config, request, id, cid)
        }
        ("GET", ["api", "v1", "books", id, "contacts", cid, "vcard"]) => {
            export_contact_vcard(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "books", id, "contacts", cid, "restore"]) => {
            restore_contact(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "books", id, "contacts", cid, "favorite"]) => {
            set_favorite(shared, config, request, id, cid)
        }
        ("POST", ["api", "v1", "books", id, "contacts", cid, "merge"]) => {
            merge_contact(shared, config, request, id, cid)
        }
        ("GET", ["api", "v1", "books", id, "merges"]) => {
            list_merges(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "books", id, "contacts", cid, "permanent"]) => {
            delete_contact_permanent(shared, config, request, id, cid)
        }
        ("GET", ["api", "v1", "books", id, "trash"]) => list_trash(shared, config, request, id),
        ("GET", ["api", "v1", "books", id, "groups"]) => list_groups(shared, config, request, id),
        ("GET", ["api", "v1", "books", id, "search"]) => {
            search_contacts(shared, config, request, id)
        }
        ("GET", ["api", "v1", "books", id, "duplicates"]) => {
            list_duplicates(shared, config, request, id)
        }
        ("GET", ["api", "v1", "books", id, "export"]) => {
            export_book(shared, config, request, id, None)
        }
        ("GET", ["api", "v1", "books", id, "export", format]) => {
            export_book(shared, config, request, id, Some(format))
        }
        ("POST", ["api", "v1", "books", id, "import", "vcf"]) => {
            import_vcf(shared, config, request, id)
        }
        ("POST", ["api", "v1", "books", id, "import", "csv"]) => {
            import_csv(shared, config, request, id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// The full dispatch: the well-known URI, the `/carddav/`
/// subtree, the principal paths and a PROPFIND on the service
/// root go to the DAV layer, everything else to the JSON API's
/// `route`.
fn dispatch(shared: &Shared, config: &ContactsConfig, request: &Request) -> HttpResponse {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.as_slice() == [".well-known", "carddav"] {
        return match request.method.as_str() {
            "GET" => dav_well_known(config, request),
            _ => dav_typed(405, "method_not_allowed", "the well-known URI supports GET"),
        };
    }
    if segments.first() == Some(&"carddav") {
        return dav_route(shared, config, request, &segments);
    }
    if segments.first() == Some(&"principals") {
        return match (request.method.as_str(), segments.as_slice()) {
            ("PROPFIND", ["principals"]) => {
                dav_propfind_principal(shared, config, request, None)
            }
            ("PROPFIND", ["principals", name]) => {
                dav_propfind_principal(shared, config, request, Some(name))
            }
            _ => dav_typed(404, "not_found", "not found"),
        };
    }
    if segments.is_empty() && request.method == "PROPFIND" {
        return dav_propfind_root(shared, config, request, "/");
    }
    route(shared, config, request).into()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        207 => "Multi-Status",
        304 => "Not Modified",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Read one HTTP request from `stream` — il-platform's parser,
/// mirrored (its reader is private): headers up to the blank
/// line, then exactly Content-Length body bytes; the target
/// splits into path + query at the first `?`.
fn read_http_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > il_platform::MAX_BODY_BYTES + 65536 {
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
    Some(Request { method, path, query, headers, body })
}

fn write_http_response(stream: &mut TcpStream, response: &HttpResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

/// Serve forever on `listener`, storing state at `store_path`.
/// The serve loop is this service's own (not `il_platform::serve`)
/// for one reason: platform responses cannot carry headers, and
/// the CardDAV layer's ETag header is load-bearing. Connection
/// semantics are il-platform's: thread per connection, one
/// request per connection, `Connection: close`.
pub fn serve(listener: TcpListener, store_path: &Path, config: ContactsConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store });
    let config = Arc::new(config);
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let shared = Arc::clone(&shared);
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    if let Some(request) = read_http_request(&mut stream) {
                        let response = dispatch(&shared, &config, &request);
                        write_http_response(&mut stream, &response);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Contacts", "il-contacts-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T>(r: Result<T, Response>) -> T {
        match r {
            Ok(v) => v,
            Err(resp) => panic!("expected Ok, got {} {}", resp.status, resp.body),
        }
    }

    fn err<T>(r: Result<T, Response>) -> Response {
        match r {
            Ok(_) => panic!("expected Err"),
            Err(resp) => resp,
        }
    }

    fn contact(fn_name: &str) -> Contact {
        Contact {
            id: ContactId("c-1".to_string()),
            book_id: BookId("b-1".to_string()),
            fn_name: fn_name.to_string(),
            names: ContactName {
                given: "Alice".to_string(),
                family: "Example".to_string(),
                additional: vec![],
            },
            org: Some("Interstitium Labs".to_string()),
            title: None,
            emails: vec![TypedValue {
                kind: "work".to_string(),
                value: "alice@example.com".to_string(),
            }],
            phones: vec![TypedValue {
                kind: "cell".to_string(),
                value: "+1 407-555-0100".to_string(),
            }],
            addresses: vec![],
            urls: vec![],
            birthday: None,
            anniversary: None,
            notes: None,
            groups: vec!["Friends".to_string()],
            photo_ref: None,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn search_scan_matches_the_core_semantics() {
        let c = contact("Alice Example");
        // Substring over name / org / email / phone, case-insensitive.
        assert!(matches_search(&c, "alice", None));
        assert!(matches_search(&c, "EXAMPLE", None));
        assert!(matches_search(&c, "interstitium", None));
        assert!(matches_search(&c, "alice@example", None));
        assert!(matches_search(&c, "555-0100", None));
        assert!(matches_search(&c, "", None));
        assert!(!matches_search(&c, "zzz", None));
        // Group filter: exact name, case-insensitive, combined.
        assert!(matches_search(&c, "", Some("friends")));
        assert!(matches_search(&c, "alice", Some("Friends")));
        assert!(!matches_search(&c, "alice", Some("Work")));
        assert!(!matches_search(&c, "alice", Some("Friend")));
    }

    #[test]
    fn split_vcards_keeps_an_unterminated_tail_as_its_own_card() {
        let stream = concat!(
            "BEGIN:VCARD\nVERSION:4.0\nFN:One\nEND:VCARD\n",
            "BEGIN:VCARD\nVERSION:4.0\nFN:Two\nEND:VCARD\n",
        );
        let cards = split_vcards(stream);
        assert_eq!(cards.len(), 2);
        assert!(cards[0].contains("FN:One"));
        assert!(cards[1].contains("FN:Two"));
        // No END:VCARD: the tail is a card chunk of its own, so the
        // core parser fails it typed instead of it vanishing.
        let broken = split_vcards("BEGIN:VCARD\nVERSION:4.0\nFN:Cut Off\n");
        assert_eq!(broken.len(), 1);
        let e = parse_vcard(&broken[0], &BookId("b".to_string()), 0).unwrap_err();
        assert_eq!(vcard_error_code(&e), "missing_end");
        assert!(split_vcards("no cards here").is_empty());
    }

    #[test]
    fn draft_validation_is_the_cores() {
        let mut draft = ContactDraft::new(BookId("any".to_string()), "Ok Name");
        assert!(validate_draft_via_core(&draft).is_ok());
        draft.birthday = Some("May 17".to_string());
        let e = err(validate_draft_via_core(&draft));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_birthday"));
        draft.birthday = None;
        draft.anniversary = Some("June 20".to_string());
        let e = err(validate_draft_via_core(&draft));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_anniversary"));
        draft.anniversary = Some("2015-06-20".to_string());
        assert!(validate_draft_via_core(&draft).is_ok());
        let mut bad_name = ContactDraft::new(BookId("any".to_string()), " padded ");
        bad_name.birthday = None;
        let e = err(validate_draft_via_core(&bad_name));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_name"));
    }

    #[test]
    fn anniversary_error_code_and_legacy_record_load() {
        // The service's typed mapping for the core's anniversary error.
        let resp = contacts_error_response(&ContactsError::InvalidAnniversary);
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("invalid_anniversary"), "{}", resp.body);
        // A pre-L119 stored record: the contact JSON written before
        // the anniversary field existed carries no `anniversary` key
        // at all. It loads with anniversary None (the core field's
        // serde default) — existing stores survive the field's
        // addition. (This lives here, not in the core's tests, because
        // the core has no JSON parser among its dependencies and this
        // lane changes no manifest; the type under test is the core's
        // `Contact`, exactly as this service persists it.)
        let legacy = concat!(
            "{",
            "\"id\":\"c-legacy\",\"book_id\":\"b-1\",",
            "\"fn_name\":\"Legacy Contact\",",
            "\"names\":{\"given\":\"Legacy\",\"family\":\"Contact\",\"additional\":[]},",
            "\"org\":null,\"title\":null,\"emails\":[],\"phones\":[],",
            "\"addresses\":[],\"urls\":[],\"birthday\":\"1990-05-17\",",
            "\"notes\":null,\"groups\":[],\"photo_ref\":null,",
            "\"created_at\":1,\"updated_at\":1",
            "}"
        );
        let contact: Contact = serde_json::from_str(legacy).unwrap();
        assert_eq!(contact.anniversary, None);
        assert_eq!(contact.birthday.as_deref(), Some("1990-05-17"));
        // And a record WITH the field round-trips through the same
        // JSON form the store persists.
        let mut with_ann = contact.clone();
        with_ann.anniversary = Some("2015-06-20".to_string());
        let text = serde_json::to_string(&with_ann).unwrap();
        assert!(text.contains("\"anniversary\":\"2015-06-20\""), "{text}");
        let back: Contact = serde_json::from_str(&text).unwrap();
        assert_eq!(back, with_ann);
    }

    #[test]
    fn csv_error_codes_name_the_variant() {
        assert_eq!(csv_error_code(&CsvError::Empty), "empty_import");
        assert_eq!(csv_error_code(&CsvError::MissingNameColumn), "missing_name_column");
        assert_eq!(
            csv_error_code(&CsvError::MalformedHeader("unterminated quoted field".to_string())),
            "malformed_csv"
        );
        let resp = csv_error_response(&CsvError::MissingNameColumn);
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("missing_name_column"));
    }

    #[test]
    fn merge_error_codes_name_the_core_variant() {
        let resp = contacts_error_response(&ContactsError::SelfMerge);
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("self_merge"), "{}", resp.body);
        let resp = contacts_error_response(&ContactsError::CrossBookMerge);
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("cross_book_merge"), "{}", resp.body);
    }

    #[test]
    fn xml_escape_and_element_text() {
        // The five predefined entities (the il-iso20022 pattern).
        assert_eq!(
            xml_escape("A & B <Co> \"Q\" 'x'"),
            "A &amp; B &lt;Co&gt; &quot;Q&quot; &apos;x&apos;"
        );
        assert_eq!(xml_unescape("A &amp; B &lt;Co&gt;"), "A & B <Co>");
        // &amp; unescapes last: &amp;lt; is the literal text &lt;.
        assert_eq!(xml_unescape("&amp;lt;"), "&lt;");
        // Element text is found by LOCAL name across prefixes, and
        // a prefixed and an unprefixed document read identically.
        let doc = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>42</D:sync-token><D:sync-level>1</D:sync-level></D:sync-collection>";
        assert_eq!(xml_element_text(doc, "sync-token").as_deref(), Some("42"));
        assert_eq!(xml_element_text(doc, "sync-level").as_deref(), Some("1"));
        let plain = "<sync-collection><sync-token></sync-token></sync-collection>";
        assert_eq!(xml_element_text(plain, "sync-token").as_deref(), Some(""));
        // A self-closing token element carries no text (an initial
        // sync), and a missing element is None.
        let self_closed = "<sync-collection><sync-token/></sync-collection>";
        assert_eq!(xml_element_text(self_closed, "sync-token"), None);
        assert_eq!(xml_element_text(doc, "prop"), None);
    }

    #[test]
    fn xml_tree_parser_reads_structure_attrs_and_text() {
        // The L-127 parser: nesting, attributes (either quote
        // style), self-closing elements, entity-unescaped text,
        // and a prolog + comment skipped.
        let doc = "<?xml version=\"1.0\"?><!-- c --><C:addressbook-query xmlns:C='urn:x'><D:prop><D:getetag/><C:address-data/></D:prop><C:filter test=\"allof\"><C:prop-filter name=\"FN\"><C:text-match match-type='equals'>Alice</C:text-match></C:prop-filter></C:filter><C:limit><C:nresults>5</C:nresults></C:limit></C:addressbook-query>";
        let root = parse_xml(doc).expect("well-formed document parses");
        assert_eq!(root.name, "addressbook-query");
        let query = parse_addressbook_query(&root).expect("query parses");
        assert_eq!(query.limit, Some(5));
        let filter = query.filter.expect("filter present");
        assert!(filter.all, "test=allof is honored");
        assert_eq!(filter.props.len(), 1);
        // Text is unescaped exactly once (&amp; last, as always).
        let text_doc = "<A>x &amp; y &lt;z&gt;</A>";
        assert_eq!(parse_xml(text_doc).unwrap().text, "x & y <z>");
        // Malformed documents are errors, never partial reads.
        assert!(parse_xml("<A><B></A></B>").is_err());
        assert!(parse_xml("<A><B></B>").is_err());
        assert!(parse_xml("stray<A/>").is_err());
        assert!(parse_xml("<A/><B/>").is_err());
        assert!(parse_xml("<A x=1/>").is_err());
        assert!(parse_xml("").is_err());
    }

    #[test]
    fn addressbook_filter_semantics() {
        // One contact, evaluated directly: the anyof/allof
        // combination rule, is-not-defined against the model's
        // definedness, and the unsupported set.
        let mut draft = ContactDraft::new(BookId("b1".to_string()), "Alice Example");
        draft.names.given = "Alice".to_string();
        draft.names.family = "Example".to_string();
        draft.org = Some("Interstitium Labs".to_string());
        draft.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "alice@example.com".to_string(),
        }];
        let contact = Contact {
            id: ContactId("c1".to_string()),
            book_id: draft.book_id.clone(),
            fn_name: draft.fn_name.clone(),
            names: draft.names.clone(),
            org: draft.org.clone(),
            title: None,
            emails: draft.emails.clone(),
            phones: Vec::new(),
            addresses: Vec::new(),
            urls: Vec::new(),
            birthday: None,
            anniversary: None,
            notes: None,
            groups: Vec::new(),
            photo_ref: None,
            created_at: 0,
            updated_at: 0,
        };
        let query = |xml: &str| -> AddrQuery {
            parse_addressbook_query(&parse_xml(xml).unwrap()).unwrap()
        };
        let matches = |xml: &str| -> bool {
            let q = query(xml);
            addr_filter_matches(&contact, q.filter.as_ref().unwrap())
        };
        // anyof: FN misses, EMAIL hits → match.
        assert!(matches(
            "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter><C:prop-filter name=\"FN\"><C:text-match>zzz</C:text-match></C:prop-filter><C:prop-filter name=\"EMAIL\"><C:text-match>EXAMPLE.com</C:text-match></C:prop-filter></C:filter></C:addressbook-query>"
        ));
        // allof: the same pair must BOTH hit → no match.
        assert!(!matches(
            "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter test=\"allof\"><C:prop-filter name=\"FN\"><C:text-match>zzz</C:text-match></C:prop-filter><C:prop-filter name=\"EMAIL\"><C:text-match>EXAMPLE.com</C:text-match></C:prop-filter></C:filter></C:addressbook-query>"
        ));
        // N matches over the family part; TITLE is-not-defined
        // (the contact carries none); TEL existence fails (no
        // phones).
        assert!(matches(
            "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter><C:prop-filter name=\"N\"><C:text-match>exam</C:text-match></C:prop-filter></C:filter></C:addressbook-query>"
        ));
        assert!(matches(
            "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter><C:prop-filter name=\"TITLE\"><C:is-not-defined/></C:prop-filter></C:filter></C:addressbook-query>"
        ));
        assert!(!matches(
            "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter><C:prop-filter name=\"TEL\"/></C:filter></C:addressbook-query>"
        ));
        // NICKNAME is not carried by the model: unsupported,
        // never a silent empty result.
        let nick = "<C:addressbook-query xmlns:C=\"urn:x\"><C:filter><C:prop-filter name=\"NICKNAME\"><C:text-match>a</C:text-match></C:prop-filter></C:filter></C:addressbook-query>";
        assert!(matches!(
            parse_addressbook_query(&parse_xml(nick).unwrap()),
            Err(FilterError::Unsupported)
        ));
    }

    #[test]
    fn discovery_responses_derive_the_principal_from_the_identity() {
        // The principal href is a pure function of the
        // authenticated identity — there is no other input.
        assert_eq!(principal_href("owner-1"), "/principals/owner-1/");
        let principal = dav_principal_response("alice & co");
        assert!(principal.contains("<D:href>/principals/alice &amp; co/</D:href>"), "{principal}");
        assert!(principal.contains("<D:resourcetype><D:principal/></D:resourcetype>"), "{principal}");
        assert!(principal.contains("<C:addressbook-home-set><D:href>/carddav/</D:href></C:addressbook-home-set>"), "{principal}");
        assert!(principal.contains("<D:current-user-principal>"), "{principal}");
        let root = dav_root_response("/", "owner-1", "Interstitium Contacts");
        assert!(root.contains("<D:href>/</D:href>"), "{root}");
        assert!(
            root.contains("<D:current-user-principal><D:href>/principals/owner-1/</D:href></D:current-user-principal>"),
            "{root}"
        );
        // Discovery is not a REPORT: neither response advertises
        // a supported-report-set.
        assert!(!principal.contains("supported-report"), "{principal}");
        assert!(!root.contains("supported-report"), "{root}");
    }

    #[test]
    fn persisted_changes_since_mirrors_the_core() {
        let mut data = StoreData::default();
        log_change(&mut data, "b-1", None, ChangeKind::BookCreated, None);
        log_change(&mut data, "b-1", Some("c-1"), ChangeKind::ContactCreated, Some("\"e1\"".into()));
        log_change(&mut data, "b-2", Some("c-9"), ChangeKind::ContactCreated, Some("\"e9\"".into()));
        log_change(&mut data, "b-1", Some("c-1"), ChangeKind::ContactDeleted, Some("\"e1\"".into()));
        // Token 0 = the book's whole retained log, book-filtered.
        let full = store_changes_since(&data, "b-1", 0).unwrap();
        assert_eq!(full.changes.len(), 3);
        assert_eq!(full.new_token, 4);
        assert_eq!(full.changes[2].kind, ChangeKind::ContactDeleted);
        // A mid-log token returns only what follows it.
        let delta = store_changes_since(&data, "b-1", 2).unwrap();
        assert_eq!(delta.changes.len(), 1);
        assert_eq!(delta.changes[0].kind, ChangeKind::ContactDeleted);
        // The current token returns an empty delta at the same token.
        let none = store_changes_since(&data, "b-1", 4).unwrap();
        assert!(none.changes.is_empty());
        assert_eq!(none.new_token, 4);
        // A token ahead of the log is the core's typed error.
        assert_eq!(
            store_changes_since(&data, "b-1", 5),
            Err(ContactsError::InvalidSyncToken)
        );
        // The log round-trips through the persisted JSON form —
        // sync state survives the store file exactly.
        let text = serde_json::to_string(&data).unwrap();
        let back: StoreData = serde_json::from_str(&text).unwrap();
        assert_eq!(back.sync_seq, 4);
        assert_eq!(back.change_log.len(), 4);
        // And a pre-CardDAV store file (no sync fields at all)
        // loads as an empty log at token 0.
        let legacy: StoreData = serde_json::from_str(
            "{\"books\":{},\"contacts\":{},\"acl\":[],\"merges\":[]}",
        )
        .unwrap();
        assert_eq!(legacy.sync_seq, 0);
        assert!(legacy.change_log.is_empty());
    }

    #[test]
    fn vcard_error_codes_name_the_variant() {
        assert_eq!(vcard_error_code(&VCardError::Empty), "empty");
        assert_eq!(vcard_error_code(&VCardError::MissingFn), "missing_fn");
        assert_eq!(
            vcard_error_code(&VCardError::UnsupportedVersion("2.1".to_string())),
            "unsupported_version"
        );
        // And the contacts-error mapping surfaces precondition as 412.
        let resp = contacts_error_response(&ContactsError::PreconditionFailed);
        assert_eq!(resp.status, 412);
        assert!(resp.body.contains("precondition_failed"));
        let _ = ok::<()>(Ok(()));
    }
}
