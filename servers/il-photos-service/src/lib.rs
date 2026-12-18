//! `il-photos-service` — Interstitium Photos (spec §2.2, register
//! G-D4, row D-9): a photo-library service over Drive blob
//! references (Lane L-35, 2026-11-17). Built on the house pattern
//! of `il-writer-service` / `il-sheets-service`: lib + thin main,
//! Bearer auth, typed `{error, code}` JSON, `il-platform`
//! `JsonStore`, per-owner isolation by 404.
//!
//! # Spec row D-9, verbatim (VISIONARY-EQUIVALENT-STACK-SPEC §2.2)
//!
//! "D-9 | **Photos**: timeline view, **albums** (incl. shared
//! albums with invited members), favorites, original-quality
//! storage, EXIF metadata retained | **CUSTOM — Photos module
//! (G-D4, L)**: thumbnail/preview pipeline (Rust `image`
//! pipeline), EXIF parse, album model in Drive metadata DB,
//! shared-album ACLs reuse D-6 | CUSTOM"
//!
//! # What is real in this slice
//!
//! - **Photo records** — `{id, owner, drive_blob_id, filename,
//!   mime, width?, height?, taken_at?, imported_at, favorite,
//!   archived}` with create / get / list / update (PATCH) /
//!   delete, per-owner isolated (another owner's photo is 404).
//!   `mime` is shape-validated as `image/*`. `taken_at` is a
//!   caller-supplied Unix timestamp: this service does NOT parse
//!   EXIF (see non-goals), so any EXIF-derived value must be
//!   supplied by the caller that owns the blob.
//! - **Drive references, not Drive storage** — a photo's
//!   `drive_blob_id` is an opaque reference into Drive. This
//!   service stores NO image bytes and serves NO image bytes.
//!   Existence of the blob in Drive is NOT checked here —
//!   documented deliberately: the Drive service owns blobs, and
//!   `il-photos-core` (Lane L-43) likewise stores no bytes and
//!   checks no blob existence, so there is still no existence
//!   API to build on; the reference stays opaque by design.
//! - **Albums** — `{id, owner, name, photo_ids (ordered),
//!   cover_photo_id?}`: create, rename (PATCH), delete, add /
//!   remove photos, and reorder as data (the reorder body must be
//!   an exact permutation of the album's current photo ids).
//!   Adding a photo that belongs to another owner is 404. Album
//!   delete does NOT delete photos; deleting a photo removes it
//!   from any album that referenced it and clears a dangling
//!   cover.
//! - **Timeline + search** — `GET /api/v1/timeline` lists the
//!   owner's photos sorted by effective time (`taken_at`,
//!   falling back to `imported_at`), newest first, grouped into
//!   month buckets whose keys are `YYYY-MM` strings derived from
//!   the effective time in UTC. List and timeline accept
//!   `favorite=` / `archived=` filters and a `q=` filename
//!   substring search (case-insensitive). This is metadata
//!   search only: no content or image recognition exists here,
//!   and none is claimed.
//! - **Sharing** — album-level grants `{album_id, grantee,
//!   role: Viewer}`. View-only in this slice: any other role is
//!   a typed 400. A grantee can read the shared album and, through
//!   that album read, the metadata of its photos — never the
//!   blobs (blob access stays Drive's E2EE domain, D-11). A
//!   grantee's write attempt on a shared album is 403; a
//!   non-grantee is 404, so existence is not leaked.
//!
//! # Rewire onto `il-photos-core` (Lane L-44, 2026-11-17)
//!
//! The named follow-up from Lane L-43: this service now
//! delegates its photo/album/timeline/search logic to
//! `il-photos-core`. `MediaMeta::validate` is the create/update
//! validation (the service's own `valid_image_mime` /
//! `month_key` are thin delegating wrappers, kept for API
//! compatibility); an owner-scoped core `Library` graph backs
//! album create/rename/delete, album add/remove/reorder, the
//! PATCH cover rule and the photo-delete cascade;
//! `bucket_by_month` backs the timeline; `filename_matches`
//! backs `q=` filename search. The service keeps HTTP, auth,
//! `JsonStore` persistence, sharing grants and response
//! shaping. The core's smart-album rules (`Rule` / `eval_all`)
//! and `album_move_photo` have no service endpoint and are not
//! exposed — no new API was added by this rewire.
//!
//! ## Identity mapping (the adapter)
//!
//! The core keys photos by `blob_id`; this service keys them
//! by a surrogate `id` (UUID) and treats `drive_blob_id` as a
//! non-unique reference field. Core views of the store are
//! therefore built per owner with the core `blob_id` set to
//! the service `id` (so album `photo_ids`, which hold service
//! ids, are core photo ids), while create/update validation
//! uses a separate validation view whose `blob_id` is the
//! caller's `drive_blob_id`, so the core's `EmptyBlobId` check
//! tests the field it means. Core views are built by direct
//! field insertion, never via `Library::add_photo`, so stored
//! records that predate the core's stricter rules still load
//! and operate — loading never drops data.
//!
//! ## Divergence decisions (core stricter than the old service)
//!
//! 1. **Positive dimensions** — ADOPTED. The old service
//!    accepted `width`/`height` of 0; the core rejects them
//!    (`InvalidDimensions`). Create and PATCH now answer a
//!    present 0 dimension with 400 `invalid_dimensions`. No
//!    pre-existing test used 0 dimensions.
//! 2. **Cover must be a member** — ADOPTED for PATCH (album
//!    update): a cover that exists but is not a member now
//!    answers 400 `cover_not_member` (a foreign/absent cover
//!    still answers 404 first, as before). SERVICE WINS at
//!    album CREATE: a new album has no members yet, so the
//!    create-time cover keeps the service's original rule —
//!    any of the owner's own photos, member or not (404 if
//!    not the owner's) — otherwise create-with-cover could
//!    never succeed at all.
//! 3. **Duplicate blob ids** — SERVICE WINS. The core rejects
//!    a duplicate `blob_id` (`DuplicateBlobId`); the service
//!    mints a fresh surrogate id per record and has always
//!    allowed two records to reference the same Drive blob.
//!    The identity mapping above makes duplicates a non-event
//!    for the graph, and create still answers 201 for a
//!    repeated `drive_blob_id` (pinned by a rewire test).
//! 4. **Album remove of a non-member** — SERVICE WINS. The
//!    core answers `NotAlbumMember`; the service's DELETE
//!    member endpoint has always been an idempotent 200
//!    no-op for a non-member, and stays so (the core error
//!    is mapped back to the unchanged album).
//! 5. **Timeline tie-break** — ADOPTED from the core:
//!    `bucket_by_month` orders exact ties (equal effective
//!    and imported times) by photo id ascending; the old
//!    inline sort left such ties in insertion order. List
//!    (`GET /photos`) ordering is unchanged.
//! 6. **Empty `drive_blob_id` on PATCH** — ADOPTED from the
//!    core (`EmptyBlobId`): the old PATCH silently stored an
//!    empty reference; it now answers 400 `bad_request`.
//!    Create already rejected it, with the same code/message
//!    as before.
//!
//! ## Persistence compatibility
//!
//! The `Store` record types and their serde shapes are
//! untouched by this rewire: the `JsonStore` file format is
//! byte-compatible, old store files load with no migration,
//! and a rewire test proves it with a pre-rewire-format
//! fixture.
//!
//! # Explicit non-goals (not implemented, not claimed)
//!
//! - No image bytes stored or served; no upload pipeline.
//! - No thumbnails or previews (D-10): no image pipeline exists
//!   in this crate.
//! - No EXIF parsing: `taken_at` / dimensions are caller-supplied
//!   metadata, retained as given. D-9's "EXIF metadata retained"
//!   is therefore only partially met — the fields that would
//!   carry EXIF values exist and persist, but no EXIF is read
//!   from any blob in this slice.
//! - No face / object / content recognition of any kind.
//! - No dedupe by content hash (no content is ever seen here);
//!   filename / metadata only.
//! - No E2EE blob serving: that is Drive's D-11 / G-D5 domain.
//! - Original-quality storage (D-9) is Drive's blob layer, not
//!   this service; this service neither stores nor degrades any
//!   image.
//!
//! # Per-row accounting (spec §2.2, Drive group)
//!
//! - D-9 (Photos: timeline, albums incl. shared, favorites, EXIF
//!   retained): PARTIAL — REAL at service level: timeline with
//!   month bucketing, albums (ordered, with covers), view-only
//!   shared albums, favorites (+ archive), filename search.
//!   REMAINS: upload pipeline and original-quality blob storage
//!   (Drive / G-D1 + G-D3), thumbnail/preview pipeline (D-10),
//!   EXIF parsing (fields retained, values caller-supplied),
//!   face/object recognition (not in D-9's text; not built),
//!   and E2EE blob serving (D-11 / G-D5).
//! - Neighbouring D rows are context, not this lane: D-1..D-8
//!   and D-12..D-15 belong to the Drive service (G-D1) and its
//!   clients; D-10 (previews) and D-11 (E2EE) remain open as
//!   stated above. This service references Drive blobs by id
//!   only and implements none of those rows.
//!
//! Auth: Bearer tokens, the suite pattern — validated against
//! the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service
//! tokens injected via configuration (`IL_PHOTOS_SERVICE_TOKENS`,
//! comma-separated; tests inject theirs directly).
//! Missing/invalid token -> 401 on every API route. The caller
//! identity is named on `?owner=` for reads and in the body
//! `owner` for writes (the house convention); another owner's
//! record is 404, not 403.

use il_photos_core::{Album as CoreAlbum, Library as CoreLibrary, MediaMeta, PhotosError};
use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Owner used when a request does not name one.
pub const DEFAULT_OWNER: &str = "user-enmanuel";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, same as il-writer-service)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<String>,
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(tokens: &[&str], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth { token_hashes: tokens.iter().map(|t| session_hash(t)).collect(), introspect_url }
    }

    pub fn from_env() -> ServiceAuth {
        let tokens: Vec<String> = std::env::var("IL_PHOTOS_SERVICE_TOKENS")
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
// Config
// ---------------------------------------------------------------------------

pub struct PhotosConfig {
    pub auth: ServiceAuth,
}

impl PhotosConfig {
    pub fn from_env() -> PhotosConfig {
        PhotosConfig { auth: ServiceAuth::from_env() }
    }

    pub fn new(auth: ServiceAuth) -> PhotosConfig {
        PhotosConfig { auth }
    }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// One photo-library record. Stores NO image bytes: `drive_blob_id`
/// is an opaque reference into Drive (existence is Drive's domain
/// and is not checked here — see lib docs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Photo {
    pub id: String,
    pub owner: String,
    pub drive_blob_id: String,
    pub filename: String,
    pub mime: String,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    /// Caller-supplied capture time (Unix seconds). This service
    /// does not parse EXIF; a caller that read EXIF from the blob
    /// supplies the value here and it is retained as given.
    #[serde(default)]
    pub taken_at: Option<i64>,
    pub imported_at: i64,
    pub favorite: bool,
    pub archived: bool,
}

impl Photo {
    /// This record as a core `MediaMeta` for graph / timeline /
    /// search operations (Lane L-44 identity mapping): the
    /// core's `blob_id` — its photo identity — is the service
    /// surrogate `id`, NOT `drive_blob_id` (a non-unique Drive
    /// reference; duplicate references must not collide in the
    /// graph — divergence 3 in the lib docs). `content_hash`
    /// is `None`: this service never sees content and the core
    /// field is caller-carried data it does not have.
    fn core_meta(&self) -> MediaMeta {
        MediaMeta {
            blob_id: self.id.clone(),
            filename: self.filename.clone(),
            mime: self.mime.clone(),
            width: self.width,
            height: self.height,
            taken_at: self.taken_at,
            imported_at: self.imported_at,
            content_hash: None,
            favorite: self.favorite,
            archived: self.archived,
        }
    }

    /// This record as a core `MediaMeta` for VALIDATION: here
    /// the core's `blob_id` is the caller's `drive_blob_id`, so
    /// `MediaMeta::validate`'s `EmptyBlobId` check tests the
    /// reference the caller actually supplied.
    fn validation_meta(&self) -> MediaMeta {
        let mut meta = self.core_meta();
        meta.blob_id = self.drive_blob_id.clone();
        meta
    }

    /// Effective timeline time: `taken_at`, falling back to
    /// `imported_at` (the core's rule, delegated).
    pub fn effective_at(&self) -> i64 {
        self.core_meta().effective_at()
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "owner": self.owner,
            "drive_blob_id": self.drive_blob_id,
            "filename": self.filename,
            "mime": self.mime,
            "width": self.width,
            "height": self.height,
            "taken_at": self.taken_at,
            "imported_at": self.imported_at,
            "favorite": self.favorite,
            "archived": self.archived,
        })
    }
}

/// An ordered album. `photo_ids` order is data: add appends,
/// remove splices, reorder replaces it with a permutation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Album {
    pub id: String,
    pub owner: String,
    pub name: String,
    #[serde(default)]
    pub photo_ids: Vec<String>,
    #[serde(default)]
    pub cover_photo_id: Option<String>,
}

/// The only sharing role in this slice: view-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareRole {
    Viewer,
}

impl ShareRole {
    pub fn parse(s: &str) -> Option<ShareRole> {
        match s {
            "Viewer" | "viewer" => Some(ShareRole::Viewer),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        "Viewer"
    }
}

/// One album-level sharing grant: `{album_id, grantee, role}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlbumGrant {
    pub album_id: String,
    pub grantee: String,
    pub role: ShareRole,
}

impl AlbumGrant {
    fn json(&self) -> Value {
        json!({ "album_id": self.album_id, "grantee": self.grantee, "role": self.role.as_str() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Owner,
    Viewer,
}

impl Access {
    fn as_str(&self) -> &'static str {
        match self {
            Access::Owner => "Owner",
            Access::Viewer => "Viewer",
        }
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct Store {
    #[serde(default)]
    photos: Vec<Photo>,
    #[serde(default)]
    albums: Vec<Album>,
    #[serde(default)]
    grants: Vec<AlbumGrant>,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Helpers: typed errors, query params, validation, dates
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn photo_not_found() -> Response {
    typed_response(404, "photo_not_found", "photo not found")
}

fn album_not_found() -> Response {
    typed_response(404, "album_not_found", "album not found")
}

fn forbidden() -> Response {
    typed_response(403, "forbidden", "shared albums are view-only for grantees")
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

fn bool_param(request: &Request, key: &str) -> Option<bool> {
    match query_param(&request.query, key).as_deref() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    }
}

/// Shape validation for an `image/*` MIME string — delegated
/// to `il-photos-core` (Lane L-44), whose implementation is the
/// extracted copy of this service's original rule. Kept as a
/// service-level wrapper for API compatibility. This validates
/// the shape of the caller's claim only — no image content is
/// ever inspected (there is none in this service).
pub fn valid_image_mime(mime: &str) -> bool {
    il_photos_core::valid_image_mime(mime)
}

/// `YYYY-MM` bucket key for a Unix timestamp, in UTC — delegated
/// to `il-photos-core` (Lane L-44), which carries the extracted
/// copy of this service's civil-from-days algorithm. Kept as a
/// service-level wrapper for API compatibility.
pub fn month_key(unix: i64) -> String {
    il_photos_core::month_key(unix)
}

/// Build the owner-scoped core `Library` view of the store
/// (Lane L-44): the owner's photos (as `core_meta`, keyed by
/// service id) and the owner's albums (same ids, names,
/// membership order and covers). Built by direct field
/// insertion, deliberately NOT via `Library::add_photo` /
/// `create_album`: stored records may predate the core's
/// stricter rules (duplicate Drive references, a 0 dimension
/// stored before divergence 1 was adopted, a create-time
/// non-member cover under divergence 2), and a view build must
/// never fail or drop a stored record. Mutations performed on
/// the view by the handlers are written back to the store
/// records by the calling handler.
fn owner_library(store: &Store, owner: &str) -> CoreLibrary {
    let mut lib = CoreLibrary::new();
    for p in store.photos.iter().filter(|p| p.owner == owner) {
        lib.photos.insert(p.id.clone(), p.core_meta());
    }
    for a in store.albums.iter().filter(|a| a.owner == owner) {
        lib.albums.insert(
            a.id.clone(),
            CoreAlbum {
                id: a.id.clone(),
                name: a.name.clone(),
                photo_ids: a.photo_ids.clone(),
                cover_photo_id: a.cover_photo_id.clone(),
            },
        );
    }
    lib
}

/// Write a core album view's membership + cover back onto the
/// matching store album (the persistence half of every graph
/// delegation). Returns the updated store album, if present.
fn writeback_album(store: &mut Store, lib: &CoreLibrary, album_id: &str, owner: &str) -> Option<Album> {
    let core_album = lib.album(album_id)?;
    let album = store.albums.iter_mut().find(|a| a.id == album_id && a.owner == owner)?;
    album.photo_ids = core_album.photo_ids.clone();
    album.cover_photo_id = core_album.cover_photo_id.clone();
    Some(album.clone())
}

fn find_photo(store: &Store, id: &str, owner: &str) -> Option<Photo> {
    store.photos.iter().find(|p| p.id == id && p.owner == owner).cloned()
}

fn album_access(store: &Store, album: &Album, caller: &str) -> Option<Access> {
    if album.owner == caller {
        return Some(Access::Owner);
    }
    if store.grants.iter().any(|g| g.album_id == album.id && g.grantee == caller) {
        return Some(Access::Viewer);
    }
    None
}

fn album_json(store: &Store, album: &Album, access: Access) -> Value {
    let photos: Vec<Value> = album
        .photo_ids
        .iter()
        .filter_map(|pid| store.photos.iter().find(|p| p.id == *pid).map(|p| p.json()))
        .collect();
    json!({
        "id": album.id,
        "owner": album.owner,
        "name": album.name,
        "photo_ids": album.photo_ids,
        "cover_photo_id": album.cover_photo_id,
        "photos": photos,
        "access": access.as_str(),
    })
}

fn photo_matches(p: &Photo, favorite: Option<bool>, archived: Option<bool>, q: Option<&str>) -> bool {
    if let Some(f) = favorite {
        if p.favorite != f {
            return false;
        }
    }
    if let Some(a) = archived {
        if p.archived != a {
            return false;
        }
    }
    if let Some(q) = q {
        // Filename search delegates to the core (Lane L-44):
        // `filename_matches` is the predicate `Library::search`
        // is built on — case-insensitive substring, both sides
        // lowercased, exactly the service's original rule.
        if !il_photos_core::filename_matches(&p.core_meta(), q) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Handlers: photos
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Photos</title></head>
<body>
<h1>Interstitium Photos</h1>
<p>Photo library metadata over Drive blob references: timeline with
month bucketing, ordered albums, favorites, filename search and
view-only shared albums. An Interstitium Labs product. This service
stores and serves no image bytes, generates no thumbnails, parses no
EXIF and performs no image recognition; blobs and their end-to-end
encryption stay with Drive.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct CreatePhotoRequest {
    #[serde(default)]
    owner: Option<String>,
    drive_blob_id: String,
    filename: String,
    mime: String,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    taken_at: Option<i64>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    archived: Option<bool>,
}

fn create_photo(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreatePhotoRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| DEFAULT_OWNER.to_string());
    let photo = Photo {
        id: Uuid::new_v4().to_string(),
        owner,
        drive_blob_id: req.drive_blob_id.clone(),
        filename: req.filename.clone(),
        mime: req.mime.clone(),
        width: req.width,
        height: req.height,
        taken_at: req.taken_at,
        imported_at: now_unix(),
        favorite: req.favorite.unwrap_or(false),
        archived: req.archived.unwrap_or(false),
    };
    // Validation delegates to the core (Lane L-44):
    // `MediaMeta::validate` over the validation view (whose
    // blob_id is the caller's drive_blob_id). Error mapping
    // preserves the pre-rewire codes/messages for the three
    // original checks, in the original order (blob, filename,
    // mime); the core's stricter positive-dimension rule is
    // ADOPTED (divergence 1) with its own typed code.
    if let Err(e) = photo.validation_meta().validate() {
        return match e {
            PhotosError::EmptyBlobId => {
                typed_response(400, "bad_request", "a drive_blob_id reference is required")
            }
            PhotosError::EmptyFilename => typed_response(400, "bad_request", "a filename is required"),
            PhotosError::BadMime(_) => typed_response(400, "bad_mime", "mime must have the image/* shape"),
            PhotosError::InvalidDimensions { .. } => {
                typed_response(400, "invalid_dimensions", "dimensions must be positive when present")
            }
            _ => typed_response(400, "bad_request", "invalid photo metadata"),
        };
    }
    let body = photo.json();
    let stored = photo.clone();
    match store.mutate(|s| {
        s.photos.push(stored);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_photos(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let favorite = bool_param(request, "favorite");
    let archived = bool_param(request, "archived");
    let q = query_param(&request.query, "q");
    store.read(|s| {
        let mut photos: Vec<&Photo> = s
            .photos
            .iter()
            .filter(|p| p.owner == owner && photo_matches(p, favorite, archived, q.as_deref()))
            .collect();
        // List ordering is the service's historical order
        // (effective desc, imported desc, stable for ties) —
        // deliberately NOT the timeline's core order: only
        // the timeline adopted the core tie-break
        // (divergence 5).
        photos.sort_by(|a, b| b.effective_at().cmp(&a.effective_at()).then(b.imported_at.cmp(&a.imported_at)));
        Response::json(200, json!(photos.iter().map(|p| p.json()).collect::<Vec<_>>()))
    })
}

fn get_photo(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| match find_photo(s, id, &owner) {
        Some(p) => Response::json(200, p.json()),
        None => photo_not_found(),
    })
}

#[derive(Deserialize)]
struct UpdatePhotoRequest {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    drive_blob_id: Option<String>,
    #[serde(default)]
    mime: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    taken_at: Option<i64>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    archived: Option<bool>,
}

fn update_photo(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: UpdatePhotoRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| owner_param(request));
    if let Some(mime) = &req.mime {
        if !valid_image_mime(mime) {
            return typed_response(400, "bad_mime", "mime must have the image/* shape");
        }
    }
    if let Some(name) = &req.filename {
        if name.trim().is_empty() {
            return typed_response(400, "bad_request", "filename must not be empty");
        }
    }
    // Core validation for the fields PATCH can newly set
    // (Lane L-44): a probe `MediaMeta` carries the request's
    // drive_blob_id / dimensions (valid stand-ins for the
    // untouched fields) through `MediaMeta::validate`. This
    // ADOPTS two core rules the old PATCH did not check
    // (divergences 1 and 6): a present-but-empty drive_blob_id
    // is 400 `bad_request`, a present 0 dimension is 400
    // `invalid_dimensions`. Untouched fields are not
    // re-validated, so a legacy record stays patchable.
    {
        let probe = MediaMeta {
            blob_id: req.drive_blob_id.clone().unwrap_or_else(|| "probe".to_string()),
            filename: "probe".to_string(),
            mime: "image/jpeg".to_string(),
            width: req.width,
            height: req.height,
            taken_at: None,
            imported_at: 0,
            content_hash: None,
            favorite: false,
            archived: false,
        };
        if let Err(e) = probe.validate() {
            return match e {
                PhotosError::EmptyBlobId => {
                    typed_response(400, "bad_request", "drive_blob_id must not be empty")
                }
                PhotosError::InvalidDimensions { .. } => {
                    typed_response(400, "invalid_dimensions", "dimensions must be positive when present")
                }
                _ => typed_response(400, "bad_request", "invalid photo metadata"),
            };
        }
    }
    let mut updated: Option<Value> = None;
    let result = store.mutate(|s| {
        let Some(p) = s.photos.iter_mut().find(|p| p.id == id && p.owner == owner) else {
            return Ok(());
        };
        if let Some(v) = req.filename.clone() {
            p.filename = v;
        }
        if let Some(v) = req.drive_blob_id.clone() {
            p.drive_blob_id = v;
        }
        if let Some(v) = req.mime.clone() {
            p.mime = v;
        }
        if req.width.is_some() {
            p.width = req.width;
        }
        if req.height.is_some() {
            p.height = req.height;
        }
        if req.taken_at.is_some() {
            p.taken_at = req.taken_at;
        }
        if let Some(v) = req.favorite {
            p.favorite = v;
        }
        if let Some(v) = req.archived {
            p.archived = v;
        }
        updated = Some(p.json());
        Ok(())
    });
    match result {
        Ok(()) => match updated {
            Some(body) => Response::json(200, body),
            None => photo_not_found(),
        },
        Err(e) => Response::from_error(&e),
    }
}

fn delete_photo(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let mut found = false;
    let result = store.mutate(|s| {
        found = s.photos.iter().any(|p| p.id == id && p.owner == owner);
        if found {
            // Album hygiene delegates to the core (Lane L-44):
            // `Library::remove_photo` cascades the photo out of
            // every album in the owner-scoped library view and
            // clears a dangling cover; the resulting album
            // states are written back before the record itself
            // is removed. (The old inline cascade filtered to
            // the owner's albums — the owner-scoped view is the
            // same set: no other owner's album can reference
            // this photo, since album-add requires ownership.)
            let mut lib = owner_library(s, &owner);
            let _ = lib.remove_photo(id);
            let album_ids: Vec<String> = s.albums.iter().filter(|a| a.owner == owner).map(|a| a.id.clone()).collect();
            for album_id in &album_ids {
                let _ = writeback_album(s, &lib, album_id, &owner);
            }
            s.photos.retain(|p| !(p.id == id && p.owner == owner));
        }
        Ok(())
    });
    match result {
        Ok(()) if found => Response::json(200, json!({ "deleted": id })),
        Ok(()) => photo_not_found(),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: timeline
// ---------------------------------------------------------------------------

fn timeline(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let favorite = bool_param(request, "favorite");
    let archived = bool_param(request, "archived");
    let q = query_param(&request.query, "q");
    store.read(|s| {
        // Bucketing delegates to the core (Lane L-44):
        // `bucket_by_month` sorts the filtered photos into
        // newest-first `YYYY-MM` buckets by effective time and
        // returns service ids (the core identity mapping);
        // the service maps each id back to its record for
        // response shaping, preserving bucket + in-bucket
        // order exactly as the core returned them.
        let metas: Vec<MediaMeta> = s
            .photos
            .iter()
            .filter(|p| p.owner == owner && photo_matches(p, favorite, archived, q.as_deref()))
            .map(|p| p.core_meta())
            .collect();
        let buckets: Vec<Value> = il_photos_core::bucket_by_month(&metas)
            .into_iter()
            .map(|(month, ids)| {
                let photos: Vec<Value> = ids
                    .iter()
                    .filter_map(|pid| s.photos.iter().find(|p| p.id == *pid).map(|p| p.json()))
                    .collect();
                json!({ "month": month, "photos": photos })
            })
            .collect();
        Response::json(200, json!({ "owner": owner, "buckets": buckets }))
    })
}

// ---------------------------------------------------------------------------
// Handlers: albums + sharing
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateAlbumRequest {
    #[serde(default)]
    owner: Option<String>,
    name: String,
    #[serde(default)]
    cover_photo_id: Option<String>,
}

fn create_album(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateAlbumRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| DEFAULT_OWNER.to_string());
    // Album construction delegates to the core graph
    // (Lane L-44): `Library::create_album` enforces the
    // non-empty name (`EmptyAlbumName` -> the same 400 the
    // service always answered) and builds the empty album.
    // The service mints the id at the edge (a UUID), per the
    // core's contract that callers supply ids.
    let album_id = Uuid::new_v4().to_string();
    let mut lib = CoreLibrary::new();
    if let Err(e) = lib.create_album(album_id.clone(), req.name.clone()) {
        return match e {
            PhotosError::EmptyAlbumName => typed_response(400, "bad_request", "an album name is required"),
            _ => typed_response(400, "bad_request", "invalid album"),
        };
    }
    let core_album = lib.album(&album_id).expect("album just created in core library").clone();
    let mut album = Album {
        id: core_album.id,
        owner: owner.clone(),
        name: core_album.name,
        photo_ids: core_album.photo_ids,
        cover_photo_id: None,
    };
    // DIVERGENCE 2 (service wins at create): the core's
    // `set_cover` requires the cover to be a MEMBER, but a
    // new album has no members yet — applying it here would
    // make create-with-cover impossible. The create-time
    // cover therefore keeps the service's original rule: a
    // named cover must be one of the owner's own photos
    // (404 otherwise), member or not. PATCH adopts the core
    // member rule (see `update_album`).
    if let Some(cover) = &req.cover_photo_id {
        let exists = store.read(|s| find_photo(s, cover, &owner).is_some());
        if !exists {
            return photo_not_found();
        }
    }
    album.cover_photo_id = req.cover_photo_id.clone();
    let stored = album.clone();
    match store.mutate(|s| {
        s.albums.push(stored);
        Ok(())
    }) {
        Ok(()) => {
            let body = store.read(|s| album_json(s, &album, Access::Owner));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_albums(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        let albums: Vec<Value> = s
            .albums
            .iter()
            .filter_map(|a| album_access(s, a, &owner).map(|acc| album_json(s, a, acc)))
            .collect();
        Response::json(200, json!(albums))
    })
}

fn get_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        let Some(album) = s.albums.iter().find(|a| a.id == id) else { return album_not_found() };
        match album_access(s, album, &owner) {
            Some(acc) => Response::json(200, album_json(s, album, acc)),
            None => album_not_found(),
        }
    })
}

/// Resolve an album for a MUTATING handler: owner -> proceed,
/// grantee -> 403 (view-only), anyone else -> 404.
fn owner_gate(store: &Store, id: &str, caller: &str) -> Result<Album, Response> {
    let Some(album) = store.albums.iter().find(|a| a.id == id).cloned() else {
        return Err(album_not_found());
    };
    match album_access(store, &album, caller) {
        Some(Access::Owner) => Ok(album),
        Some(Access::Viewer) => Err(forbidden()),
        None => Err(album_not_found()),
    }
}

#[derive(Deserialize)]
struct UpdateAlbumRequest {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    cover_photo_id: Option<String>,
}

fn update_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: UpdateAlbumRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| owner_param(request));
    // Gate + name/cover validation before mutating. Name and
    // cover validation delegate to the core graph (Lane L-44):
    // `rename_album` supplies the empty-name rule
    // (`EmptyAlbumName` -> the same 400 message as before;
    // note it now runs after the owner gate, so a missing
    // album answers 404 before an empty name answers 400 —
    // no pre-existing test pins that ordering), and
    // `set_cover` supplies the member rule for covers.
    let gate = store.read(|s| -> Result<(), Response> {
        owner_gate(s, id, &owner)?;
        let mut lib = owner_library(s, &owner);
        if let Some(name) = &req.name {
            if let Err(e) = lib.rename_album(id, name.clone()) {
                return Err(match e {
                    PhotosError::EmptyAlbumName => {
                        typed_response(400, "bad_request", "album name must not be empty")
                    }
                    _ => album_not_found(),
                });
            }
        }
        if let Some(cover) = &req.cover_photo_id {
            // The service's original rule runs first and is
            // unchanged: the cover must be one of the owner's
            // own photos, else 404.
            if find_photo(s, cover, &owner).is_none() {
                return Err(photo_not_found());
            }
            // DIVERGENCE 2 (adopted for PATCH): the core
            // additionally requires the cover to be a MEMBER
            // of the album (`CoverNotMember`). An owned but
            // non-member cover now answers 400
            // `cover_not_member` where the old service
            // answered 200.
            if let Err(e) = lib.set_cover(id, cover) {
                return Err(match e {
                    PhotosError::CoverNotMember { .. } => {
                        typed_response(400, "cover_not_member", "cover photo must be a member of the album")
                    }
                    _ => album_not_found(),
                });
            }
        }
        Ok(())
    });
    if let Err(resp) = gate {
        return resp;
    }
    let mut updated: Option<Album> = None;
    let result = store.mutate(|s| {
        if let Some(a) = s.albums.iter_mut().find(|a| a.id == id && a.owner == owner) {
            if let Some(name) = req.name.clone() {
                a.name = name;
            }
            if req.cover_photo_id.is_some() {
                a.cover_photo_id = req.cover_photo_id.clone();
            }
            updated = Some(a.clone());
        }
        Ok(())
    });
    match result {
        Ok(()) => match updated {
            Some(album) => {
                let body = store.read(|s| album_json(s, &album, Access::Owner));
                Response::json(200, body)
            }
            None => album_not_found(),
        },
        Err(e) => Response::from_error(&e),
    }
}

fn delete_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let gate = store.read(|s| owner_gate(s, id, &owner).map(|_| ()));
    if let Err(resp) = gate {
        return resp;
    }
    // Album delete does NOT delete photos — the core's
    // `Library::delete_album` carries exactly that rule (only
    // the album record goes away; photos are untouched), and
    // the store mutation mirrors it: only the album record
    // and its sharing grants go away (Lane L-44).
    let result = store.mutate(|s| {
        let mut lib = owner_library(s, &owner);
        let _ = lib.delete_album(id);
        s.albums.retain(|a| !(a.id == id && a.owner == owner));
        s.grants.retain(|g| g.album_id != id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AddPhotoRequest {
    #[serde(default)]
    owner: Option<String>,
    photo_id: String,
}

fn add_photo(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AddPhotoRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| owner_param(request));
    let gate = store.read(|s| -> Result<(), Response> {
        owner_gate(s, id, &owner)?;
        // The photo must belong to the album's owner, else 404 —
        // another owner's photo is indistinguishable from absent.
        if find_photo(s, &req.photo_id, &owner).is_none() {
            return Err(photo_not_found());
        }
        Ok(())
    });
    if let Err(resp) = gate {
        return resp;
    }
    let mut updated: Option<Album> = None;
    let result = store.mutate(|s| {
        // Membership delegates to the core graph (Lane L-44):
        // `album_add_photo` appends, and adding an existing
        // member is a no-op — the service's idempotent re-add.
        // (The gate already proved the photo is the owner's,
        // so the core's PhotoNotFound cannot fire here.)
        let mut lib = owner_library(s, &owner);
        if lib.album_add_photo(id, &req.photo_id).is_ok() {
            updated = writeback_album(s, &lib, id, &owner);
        }
        Ok(())
    });
    match result {
        Ok(()) => match updated {
            Some(album) => {
                let body = store.read(|s| album_json(s, &album, Access::Owner));
                Response::json(200, body)
            }
            None => album_not_found(),
        },
        Err(e) => Response::from_error(&e),
    }
}

fn remove_photo(store: &Shared, config: &PhotosConfig, request: &Request, id: &str, photo_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let gate = store.read(|s| owner_gate(s, id, &owner).map(|_| ()));
    if let Err(resp) = gate {
        return resp;
    }
    let mut updated: Option<Album> = None;
    let result = store.mutate(|s| {
        // Removal delegates to the core graph (Lane L-44):
        // `album_remove_photo` splices the member out and
        // clears a dangling cover. DIVERGENCE 4 (service
        // wins): the core's `NotAlbumMember` error is mapped
        // back to the service's historical idempotent 200 —
        // removing a non-member (or a photo that does not
        // exist) leaves the album unchanged and still
        // answers 200 with it.
        let mut lib = owner_library(s, &owner);
        match lib.album_remove_photo(id, photo_id) {
            Ok(()) => {
                updated = writeback_album(s, &lib, id, &owner);
            }
            Err(PhotosError::NotAlbumMember { .. }) => {
                updated = s.albums.iter().find(|a| a.id == id && a.owner == owner).cloned();
            }
            Err(_) => {}
        }
        Ok(())
    });
    match result {
        Ok(()) => match updated {
            Some(album) => {
                let body = store.read(|s| album_json(s, &album, Access::Owner));
                Response::json(200, body)
            }
            None => album_not_found(),
        },
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct ReorderRequest {
    #[serde(default)]
    owner: Option<String>,
    photo_ids: Vec<String>,
}

fn reorder_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ReorderRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| owner_param(request));
    let gate = store.read(|s| owner_gate(s, id, &owner).map(|_| ()));
    if let Err(resp) = gate {
        return resp;
    }
    // Reorder is data only: the new order must be an exact
    // permutation of the current membership — no adds or drops
    // smuggled in through a reorder. The check and the
    // replacement delegate to the core graph (Lane L-44):
    // `album_reorder` answers `ReorderNotPermutation`, mapped
    // to the service's historical 400 `bad_reorder` below.
    let mut updated: Option<Album> = None;
    let mut is_permutation = false;
    let result = store.mutate(|s| {
        let mut lib = owner_library(s, &owner);
        match lib.album_reorder(id, req.photo_ids.clone()) {
            Ok(()) => {
                is_permutation = true;
                updated = writeback_album(s, &lib, id, &owner);
            }
            Err(PhotosError::ReorderNotPermutation { .. }) => {}
            Err(_) => {}
        }
        Ok(())
    });
    match result {
        Ok(()) => match updated {
            Some(album) => {
                let body = store.read(|s| album_json(s, &album, Access::Owner));
                Response::json(200, body)
            }
            None if !is_permutation => {
                typed_response(400, "bad_reorder", "photo_ids must be an exact permutation of the album's photos")
            }
            None => album_not_found(),
        },
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct ShareRequest {
    #[serde(default)]
    owner: Option<String>,
    grantee: String,
    #[serde(default)]
    role: Option<String>,
}

fn share_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ShareRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.grantee.trim().is_empty() {
        return typed_response(400, "bad_request", "a grantee is required");
    }
    // View-only in this slice: any role other than Viewer is a
    // typed refusal, never a silent downgrade.
    if let Some(role) = &req.role {
        if ShareRole::parse(role).is_none() {
            return typed_response(400, "unsupported_role", "album sharing is view-only (role Viewer) in this slice");
        }
    }
    let owner = req.owner.filter(|o| !o.trim().is_empty()).unwrap_or_else(|| owner_param(request));
    let gate = store.read(|s| owner_gate(s, id, &owner).map(|_| ()));
    if let Err(resp) = gate {
        return resp;
    }
    let grant = AlbumGrant { album_id: id.to_string(), grantee: req.grantee.clone(), role: ShareRole::Viewer };
    let body = grant.json();
    let result = store.mutate(|s| {
        s.grants.retain(|g| !(g.album_id == id && g.grantee == req.grantee));
        s.grants.push(grant);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_shares(store: &Shared, config: &PhotosConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        if owner_gate(s, id, &owner).is_err() {
            // owner_gate distinguishes 403/404; collapse through
            // the same responses by re-deriving:
            let Some(album) = s.albums.iter().find(|a| a.id == id) else { return album_not_found() };
            return match album_access(s, album, &owner) {
                Some(Access::Viewer) => forbidden(),
                _ => album_not_found(),
            };
        }
        let grants: Vec<Value> = s.grants.iter().filter(|g| g.album_id == id).map(|g| g.json()).collect();
        Response::json(200, json!(grants))
    })
}

fn unshare_album(store: &Shared, config: &PhotosConfig, request: &Request, id: &str, grantee: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let gate = store.read(|s| owner_gate(s, id, &owner).map(|_| ()));
    if let Err(resp) = gate {
        return resp;
    }
    let result = store.mutate(|s| {
        s.grants.retain(|g| !(g.album_id == id && g.grantee == grantee));
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "album_id": id, "grantee": grantee, "revoked": true })),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &PhotosConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-photos-service", "Interstitium Photos", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "photos"]) => create_photo(store, config, request),
        ("GET", ["api", "v1", "photos"]) => list_photos(store, config, request),
        ("GET", ["api", "v1", "photos", id]) => get_photo(store, config, request, id),
        ("PATCH", ["api", "v1", "photos", id]) => update_photo(store, config, request, id),
        ("DELETE", ["api", "v1", "photos", id]) => delete_photo(store, config, request, id),
        ("GET", ["api", "v1", "timeline"]) => timeline(store, config, request),
        ("POST", ["api", "v1", "albums"]) => create_album(store, config, request),
        ("GET", ["api", "v1", "albums"]) => list_albums(store, config, request),
        ("GET", ["api", "v1", "albums", id]) => get_album(store, config, request, id),
        ("PATCH", ["api", "v1", "albums", id]) => update_album(store, config, request, id),
        ("DELETE", ["api", "v1", "albums", id]) => delete_album(store, config, request, id),
        ("POST", ["api", "v1", "albums", id, "photos"]) => add_photo(store, config, request, id),
        ("DELETE", ["api", "v1", "albums", id, "photos", photo_id]) => {
            remove_photo(store, config, request, id, photo_id)
        }
        ("POST", ["api", "v1", "albums", id, "reorder"]) => reorder_album(store, config, request, id),
        ("POST", ["api", "v1", "albums", id, "shares"]) => share_album(store, config, request, id),
        ("GET", ["api", "v1", "albums", id, "shares"]) => list_shares(store, config, request, id),
        ("DELETE", ["api", "v1", "albums", id, "shares", grantee]) => {
            unshare_album(store, config, request, id, grantee)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: PhotosConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Photos", "il-photos-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_key_buckets_known_timestamps() {
        assert_eq!(month_key(0), "1970-01");
        assert_eq!(month_key(1_709_251_200), "2024-03"); // 2024-03-01T00:00:00Z
        assert_eq!(month_key(1_711_929_600), "2024-04"); // 2024-04-01T00:00:00Z
        assert_eq!(month_key(1_735_689_600), "2025-01"); // 2025-01-01T00:00:00Z
        assert_eq!(month_key(-1), "1969-12"); // 1969-12-31T23:59:59Z
        // Last second of a month stays in that month.
        assert_eq!(month_key(1_711_929_599), "2024-03");
    }

    #[test]
    fn image_mime_shape_validation() {
        assert!(valid_image_mime("image/jpeg"));
        assert!(valid_image_mime("image/png"));
        assert!(valid_image_mime("image/svg+xml"));
        assert!(!valid_image_mime("image/"));
        assert!(!valid_image_mime("image"));
        assert!(!valid_image_mime("video/mp4"));
        assert!(!valid_image_mime("image/jpeg; charset=binary"));
        assert!(!valid_image_mime("image/jpe g"));
        assert!(!valid_image_mime("application/octet-stream"));
    }
}
