//! `il-photos-core` — the Interstitium Photos metadata / library-graph
//! core (spec §2.2, register G-D4, row D-9): the pure model under
//! `il-photos-service`. Lane L-43, 2026-11-17.
//!
//! # Spec row D-9, verbatim (VISIONARY-EQUIVALENT-STACK-SPEC §2.2)
//!
//! "D-9 | **Photos**: timeline view, **albums** (incl. shared albums
//! with invited members), favorites, original-quality storage, EXIF
//! metadata retained | **CUSTOM — Photos module (G-D4, L)**:
//! thumbnail/preview pipeline (Rust `image` pipeline), EXIF parse,
//! album model in Drive metadata DB, shared-album ACLs reuse D-6 |
//! CUSTOM"
//!
//! # What this core is
//!
//! The service (`servers/il-photos-service`, lane L-35) implements
//! the D-9 slice today with this logic inline. This crate extracts
//! that logic into a pure, I/O-free core the service can consume:
//!
//! - [`MediaMeta`] — one photo's metadata over a Drive blob
//!   reference (the service's `drive_blob_id`; this core stores NO
//!   image bytes, computes NO hashes and parses NO EXIF —
//!   `content_hash` is an opaque hash VALUE carried as data for a
//!   caller that computed it elsewhere).
//! - [`Library`] — the photo/album graph with the invariants the
//!   service enforces: duplicate blob ids conflict, album covers
//!   must be members, photo removal cascades out of albums, album
//!   deletion keeps photos, reorder is an exact permutation.
//! - Timeline bucketing, smart-album rules and filename search as
//!   pure functions over metadata only. No content analysis exists
//!   here and none is claimed.
//!
//! # Alignment with the service (verified against its source)
//!
//! - MIME: the service accepts `image/*` ONLY (`valid_image_mime`:
//!   the literal `image/` prefix plus a non-empty token subtype).
//!   `video/*` is rejected there, so it is rejected here.
//! - Effective time is `taken_at`, falling back to `imported_at`
//!   (the service's `Photo::effective_at`); month buckets are
//!   `YYYY-MM` in UTC via the service's civil-from-days algorithm,
//!   newest first.
//! - Search is a case-insensitive filename substring match (the
//!   service lowercases both sides).
//! - Album add of an existing member is a no-op (the service's
//!   behaviour); album reorder must be an exact permutation of the
//!   current membership (the service's `bad_reorder` rule).
//!
//! Stricter than the service, by this lane's charter: a cover must
//! be a MEMBER of its album (the service only checks the cover
//! photo exists), dimensions must be positive when present, and a
//! duplicate `blob_id` is a typed conflict (the service mints a
//! fresh surrogate id per record and never sees a duplicate).
//!
//! # Remains (not in this core)
//!
//! Service rewiring to consume this core, shared-album grants/ACLs
//! (D-6), thumbnails/previews (D-10), EXIF parsing, the upload
//! pipeline and original-quality blob storage (Drive, G-D1/G-D3),
//! and E2EE blob serving (D-11/G-D5).

use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Ids
// ---------------------------------------------------------------------------

/// A photo's identity in the library: its Drive blob id (the
/// service's `drive_blob_id`). The service's separate surrogate
/// record `id` stays a service-layer concern.
pub type PhotoId = String;

/// An album's identity, supplied by the caller (services mint ids
/// at the edge; this core stays deterministic and I/O-free).
pub type AlbumId = String;

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhotosError {
    /// A photo's `blob_id` (Drive reference) was empty.
    EmptyBlobId,
    /// A filename was empty.
    EmptyFilename,
    /// MIME did not have the service's accepted `image/*` shape.
    BadMime(String),
    /// A present dimension was zero (dimensions must be positive).
    InvalidDimensions { width: Option<u32>, height: Option<u32> },
    /// A photo with this blob id already exists in the library.
    DuplicateBlobId(PhotoId),
    /// No photo with this id exists in the library.
    PhotoNotFound(PhotoId),
    /// No album with this id exists in the library.
    AlbumNotFound(AlbumId),
    /// An album with this id already exists in the library.
    DuplicateAlbumId(AlbumId),
    /// An album name was empty.
    EmptyAlbumName,
    /// The named photo is not a member of the album.
    NotAlbumMember { album: AlbumId, photo: PhotoId },
    /// A cover must be a member of its album.
    CoverNotMember { album: AlbumId, photo: PhotoId },
    /// A reorder list was not an exact permutation of membership.
    ReorderNotPermutation { album: AlbumId },
    /// An index was outside the album's membership bounds.
    IndexOutOfBounds { album: AlbumId, index: usize, len: usize },
}

impl fmt::Display for PhotosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhotosError::EmptyBlobId => write!(f, "a blob_id (Drive reference) is required"),
            PhotosError::EmptyFilename => write!(f, "a filename is required"),
            PhotosError::BadMime(m) => write!(f, "mime must have the image/* shape: {m}"),
            PhotosError::InvalidDimensions { width, height } => {
                write!(f, "dimensions must be positive when present (width={width:?}, height={height:?})")
            }
            PhotosError::DuplicateBlobId(id) => write!(f, "duplicate blob_id in library: {id}"),
            PhotosError::PhotoNotFound(id) => write!(f, "photo not found: {id}"),
            PhotosError::AlbumNotFound(id) => write!(f, "album not found: {id}"),
            PhotosError::DuplicateAlbumId(id) => write!(f, "album id already exists: {id}"),
            PhotosError::EmptyAlbumName => write!(f, "an album name is required"),
            PhotosError::NotAlbumMember { album, photo } => {
                write!(f, "photo {photo} is not a member of album {album}")
            }
            PhotosError::CoverNotMember { album, photo } => {
                write!(f, "cover photo {photo} is not a member of album {album}")
            }
            PhotosError::ReorderNotPermutation { album } => {
                write!(f, "reorder for album {album} must be an exact permutation of its photos")
            }
            PhotosError::IndexOutOfBounds { album, index, len } => {
                write!(f, "index {index} out of bounds for album {album} with {len} photos")
            }
        }
    }
}

impl std::error::Error for PhotosError {}

pub type Result<T> = std::result::Result<T, PhotosError>;

// ---------------------------------------------------------------------------
// Media metadata
// ---------------------------------------------------------------------------

/// Shape validation for an `image/*` MIME string, copied from the
/// service's `valid_image_mime`: the literal `image/` prefix plus a
/// non-empty subtype of token characters. This validates the shape
/// of the caller's claim only — no image content is ever inspected.
pub fn valid_image_mime(mime: &str) -> bool {
    let Some(sub) = mime.strip_prefix("image/") else { return false };
    !sub.is_empty()
        && sub.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-'))
}

/// One photo's metadata. Stores NO image bytes: `blob_id` is an
/// opaque reference into Drive (the service's `drive_blob_id`;
/// existence is Drive's domain and is not checked here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaMeta {
    pub blob_id: PhotoId,
    pub filename: String,
    pub mime: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Caller-supplied capture time (Unix seconds). EXIF is not
    /// parsed here; a caller that read EXIF from the blob supplies
    /// the value and it is retained as given.
    pub taken_at: Option<i64>,
    pub imported_at: i64,
    /// An opaque content-hash VALUE carried as data. This core
    /// computes no hashes and never sees content bytes.
    pub content_hash: Option<String>,
    pub favorite: bool,
    pub archived: bool,
}

impl MediaMeta {
    /// A minimal valid record: not a favorite, not archived, no
    /// dimensions, no capture time, no content hash.
    pub fn new(blob_id: impl Into<String>, filename: impl Into<String>, mime: impl Into<String>, imported_at: i64) -> Result<MediaMeta> {
        let meta = MediaMeta {
            blob_id: blob_id.into(),
            filename: filename.into(),
            mime: mime.into(),
            width: None,
            height: None,
            taken_at: None,
            imported_at,
            content_hash: None,
            favorite: false,
            archived: false,
        };
        meta.validate()?;
        Ok(meta)
    }

    /// The invariants the service enforces on create/update,
    /// extracted: non-empty blob reference, non-empty filename,
    /// `image/*` mime shape, positive dimensions when present.
    pub fn validate(&self) -> Result<()> {
        if self.blob_id.trim().is_empty() {
            return Err(PhotosError::EmptyBlobId);
        }
        if self.filename.trim().is_empty() {
            return Err(PhotosError::EmptyFilename);
        }
        if !valid_image_mime(&self.mime) {
            return Err(PhotosError::BadMime(self.mime.clone()));
        }
        if self.width == Some(0) || self.height == Some(0) {
            return Err(PhotosError::InvalidDimensions { width: self.width, height: self.height });
        }
        Ok(())
    }

    /// Effective timeline time: `taken_at`, falling back to
    /// `imported_at` (the service's rule).
    pub fn effective_at(&self) -> i64 {
        self.taken_at.unwrap_or(self.imported_at)
    }
}

// ---------------------------------------------------------------------------
// Timeline bucketing
// ---------------------------------------------------------------------------

/// `YYYY-MM` bucket key for a Unix timestamp, in UTC. The service's
/// civil-from-days algorithm (Howard Hinnant's), so no date crate
/// is needed and pre-1970 timestamps still bucket correctly.
pub fn month_key(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}")
}

/// Newest-first ordering, the service's timeline order: effective
/// time descending, then `imported_at` descending, then blob id
/// ascending as a deterministic tie-break.
fn timeline_order(a: &MediaMeta, b: &MediaMeta) -> std::cmp::Ordering {
    b.effective_at()
        .cmp(&a.effective_at())
        .then(b.imported_at.cmp(&a.imported_at))
        .then(a.blob_id.cmp(&b.blob_id))
}

/// Group photos into `YYYY-MM` buckets by effective time
/// (`taken_at` else `imported_at`). Buckets are newest first and
/// ids inside a bucket follow the timeline order — the service's
/// timeline shape, as a pure function.
pub fn bucket_by_month(photos: &[MediaMeta]) -> Vec<(String, Vec<PhotoId>)> {
    let mut sorted: Vec<&MediaMeta> = photos.iter().collect();
    sorted.sort_by(|a, b| timeline_order(a, b));
    let mut buckets: Vec<(String, Vec<PhotoId>)> = Vec::new();
    for p in sorted {
        let key = month_key(p.effective_at());
        match buckets.last_mut() {
            Some((k, ids)) if *k == key => ids.push(p.blob_id.clone()),
            _ => buckets.push((key, vec![p.blob_id.clone()])),
        }
    }
    buckets
}

// ---------------------------------------------------------------------------
// Search (metadata only)
// ---------------------------------------------------------------------------

/// Filename substring search, case-insensitive — the service's
/// rule (both sides lowercased). Metadata only: no content or
/// image recognition exists here.
pub fn filename_matches(meta: &MediaMeta, query: &str) -> bool {
    meta.filename.to_lowercase().contains(&query.to_lowercase())
}

// ---------------------------------------------------------------------------
// Smart-album rules (predicates over metadata only)
// ---------------------------------------------------------------------------

/// The metadata field a smart-album [`Rule`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleField {
    Mime,
    Favorite,
    TakenBefore,
    TakenAfter,
    FilenameContains,
}

/// A rule's comparison value. The variant must suit the field
/// (`Text` for Mime/FilenameContains, `Bool` for Favorite,
/// `Timestamp` for TakenBefore/TakenAfter); a mismatched value
/// simply never matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleValue {
    Text(String),
    Bool(bool),
    Timestamp(i64),
}

/// One smart-album rule: a predicate over metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub field: RuleField,
    pub value: RuleValue,
}

impl Rule {
    pub fn mime(value: impl Into<String>) -> Rule {
        Rule { field: RuleField::Mime, value: RuleValue::Text(value.into()) }
    }

    pub fn favorite(value: bool) -> Rule {
        Rule { field: RuleField::Favorite, value: RuleValue::Bool(value) }
    }

    pub fn taken_before(unix: i64) -> Rule {
        Rule { field: RuleField::TakenBefore, value: RuleValue::Timestamp(unix) }
    }

    pub fn taken_after(unix: i64) -> Rule {
        Rule { field: RuleField::TakenAfter, value: RuleValue::Timestamp(unix) }
    }

    pub fn filename_contains(value: impl Into<String>) -> Rule {
        Rule { field: RuleField::FilenameContains, value: RuleValue::Text(value.into()) }
    }

    /// Evaluate this rule against one photo's metadata.
    ///
    /// - Mime: exact match, or a `type/*` value matches by prefix
    ///   (`image/*` matches every image).
    /// - TakenBefore / TakenAfter: strict comparison against the
    ///   photo's effective time (`taken_at` else `imported_at`).
    /// - FilenameContains: the search rule (case-insensitive).
    pub fn eval(&self, meta: &MediaMeta) -> bool {
        match (&self.field, &self.value) {
            (RuleField::Mime, RuleValue::Text(v)) => match v.strip_suffix("/*") {
                Some(prefix) => meta.mime.starts_with(prefix) && meta.mime.as_bytes().get(prefix.len()) == Some(&b'/'),
                None => meta.mime == *v,
            },
            (RuleField::Favorite, RuleValue::Bool(v)) => meta.favorite == *v,
            (RuleField::TakenBefore, RuleValue::Timestamp(v)) => meta.effective_at() < *v,
            (RuleField::TakenAfter, RuleValue::Timestamp(v)) => meta.effective_at() > *v,
            (RuleField::FilenameContains, RuleValue::Text(v)) => filename_matches(meta, v),
            _ => false,
        }
    }
}

/// How a rule set combines: every rule (`All`) or any rule (`Any`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMode {
    All,
    Any,
}

// ---------------------------------------------------------------------------
// Albums + the library graph
// ---------------------------------------------------------------------------

/// An ordered album. `photo_ids` order is data: add appends,
/// remove splices, reorder replaces it with a permutation. The
/// cover, when set, is always a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Album {
    pub id: AlbumId,
    pub name: String,
    pub photo_ids: Vec<PhotoId>,
    pub cover_photo_id: Option<PhotoId>,
}

/// The photo library: photos keyed by blob id, albums keyed by id,
/// with the service's graph invariants enforced by every mutation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Library {
    pub photos: BTreeMap<PhotoId, MediaMeta>,
    pub albums: BTreeMap<AlbumId, Album>,
}

impl Library {
    pub fn new() -> Library {
        Library::default()
    }

    // -- photos ------------------------------------------------------

    /// Add a photo. Validates the metadata and rejects a duplicate
    /// `blob_id` as a typed conflict.
    pub fn add_photo(&mut self, meta: MediaMeta) -> Result<PhotoId> {
        meta.validate()?;
        if self.photos.contains_key(&meta.blob_id) {
            return Err(PhotosError::DuplicateBlobId(meta.blob_id.clone()));
        }
        let id = meta.blob_id.clone();
        self.photos.insert(id.clone(), meta);
        Ok(id)
    }

    pub fn photo(&self, id: &str) -> Option<&MediaMeta> {
        self.photos.get(id)
    }

    /// Remove a photo and cascade: it leaves every album that
    /// referenced it, and a dangling cover is cleared (the
    /// service's album hygiene on photo delete).
    pub fn remove_photo(&mut self, id: &str) -> Result<MediaMeta> {
        let meta = self.photos.remove(id).ok_or_else(|| PhotosError::PhotoNotFound(id.to_string()))?;
        for album in self.albums.values_mut() {
            album.photo_ids.retain(|pid| pid != id);
            if album.cover_photo_id.as_deref() == Some(id) {
                album.cover_photo_id = None;
            }
        }
        Ok(meta)
    }

    // -- albums ------------------------------------------------------

    /// Create an empty album. The name must be non-empty and the
    /// id unused.
    pub fn create_album(&mut self, id: impl Into<String>, name: impl Into<String>) -> Result<AlbumId> {
        let id = id.into();
        let name = name.into();
        if name.trim().is_empty() {
            return Err(PhotosError::EmptyAlbumName);
        }
        if self.albums.contains_key(&id) {
            return Err(PhotosError::DuplicateAlbumId(id));
        }
        self.albums.insert(id.clone(), Album { id: id.clone(), name, photo_ids: Vec::new(), cover_photo_id: None });
        Ok(id)
    }

    pub fn album(&self, id: &str) -> Option<&Album> {
        self.albums.get(id)
    }

    fn album_mut(&mut self, id: &str) -> Result<&mut Album> {
        self.albums.get_mut(id).ok_or_else(|| PhotosError::AlbumNotFound(id.to_string()))
    }

    /// Rename an album; the new name must be non-empty.
    pub fn rename_album(&mut self, id: &str, name: impl Into<String>) -> Result<()> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(PhotosError::EmptyAlbumName);
        }
        self.album_mut(id)?.name = name;
        Ok(())
    }

    /// Delete an album. Photos are NOT deleted (the service's
    /// rule) — only the album record goes away.
    pub fn delete_album(&mut self, id: &str) -> Result<Album> {
        self.albums.remove(id).ok_or_else(|| PhotosError::AlbumNotFound(id.to_string()))
    }

    /// Add a photo to an album (appended). The photo must exist in
    /// the library. Adding an existing member is a no-op, matching
    /// the service.
    pub fn album_add_photo(&mut self, album_id: &str, photo_id: &str) -> Result<()> {
        if !self.photos.contains_key(photo_id) {
            return Err(PhotosError::PhotoNotFound(photo_id.to_string()));
        }
        let album = self.album_mut(album_id)?;
        if !album.photo_ids.iter().any(|p| p == photo_id) {
            album.photo_ids.push(photo_id.to_string());
        }
        Ok(())
    }

    /// Remove a photo from an album. A non-member removal is a
    /// typed error. Removing the cover clears it (the service's
    /// behaviour).
    pub fn album_remove_photo(&mut self, album_id: &str, photo_id: &str) -> Result<()> {
        let album = self.album_mut(album_id)?;
        if !album.photo_ids.iter().any(|p| p == photo_id) {
            return Err(PhotosError::NotAlbumMember { album: album_id.to_string(), photo: photo_id.to_string() });
        }
        album.photo_ids.retain(|pid| pid != photo_id);
        if album.cover_photo_id.as_deref() == Some(photo_id) {
            album.cover_photo_id = None;
        }
        Ok(())
    }

    /// Replace an album's order. The new order must be an exact
    /// permutation of the current membership — no adds or drops
    /// smuggled in through a reorder (the service's rule).
    pub fn album_reorder(&mut self, album_id: &str, new_order: Vec<PhotoId>) -> Result<()> {
        let album = self.album_mut(album_id)?;
        let mut want = new_order.clone();
        let mut have = album.photo_ids.clone();
        want.sort();
        have.sort();
        if want != have || new_order.len() != album.photo_ids.len() {
            return Err(PhotosError::ReorderNotPermutation { album: album_id.to_string() });
        }
        album.photo_ids = new_order;
        Ok(())
    }

    /// Move one member from index `from` to index `to`, with both
    /// indices bounds-checked as typed errors.
    pub fn album_move_photo(&mut self, album_id: &str, from: usize, to: usize) -> Result<()> {
        let album = self.album_mut(album_id)?;
        let len = album.photo_ids.len();
        if from >= len {
            return Err(PhotosError::IndexOutOfBounds { album: album_id.to_string(), index: from, len });
        }
        if to >= len {
            return Err(PhotosError::IndexOutOfBounds { album: album_id.to_string(), index: to, len });
        }
        let item = album.photo_ids.remove(from);
        album.photo_ids.insert(to, item);
        Ok(())
    }

    /// Set an album's cover. The cover must be a MEMBER of the
    /// album — anything else is a typed error.
    pub fn set_cover(&mut self, album_id: &str, photo_id: &str) -> Result<()> {
        let album = self.album_mut(album_id)?;
        if !album.photo_ids.iter().any(|p| p == photo_id) {
            return Err(PhotosError::CoverNotMember { album: album_id.to_string(), photo: photo_id.to_string() });
        }
        album.cover_photo_id = Some(photo_id.to_string());
        Ok(())
    }

    /// Clear an album's cover.
    pub fn clear_cover(&mut self, album_id: &str) -> Result<()> {
        self.album_mut(album_id)?.cover_photo_id = None;
        Ok(())
    }

    // -- queries -----------------------------------------------------

    /// This library's timeline buckets (see [`bucket_by_month`]).
    pub fn timeline_buckets(&self) -> Vec<(String, Vec<PhotoId>)> {
        let all: Vec<MediaMeta> = self.photos.values().cloned().collect();
        bucket_by_month(&all)
    }

    /// Filename substring search, case-insensitive, in timeline
    /// order (the service's list order).
    pub fn search(&self, query: &str) -> Vec<PhotoId> {
        let mut hits: Vec<&MediaMeta> = self.photos.values().filter(|m| filename_matches(m, query)).collect();
        hits.sort_by(|a, b| timeline_order(a, b));
        hits.iter().map(|m| m.blob_id.clone()).collect()
    }

    /// Evaluate a smart-album rule set over the whole library.
    /// `All`: every rule must match (an empty set matches every
    /// photo). `Any`: at least one rule must match (an empty set
    /// matches none). Ids are returned in blob-id order.
    pub fn eval_all(&self, rules: &[Rule], mode: RuleMode) -> Vec<PhotoId> {
        self.photos
            .values()
            .filter(|m| match mode {
                RuleMode::All => rules.iter().all(|r| r.eval(m)),
                RuleMode::Any => rules.iter().any(|r| r.eval(m)),
            })
            .map(|m| m.blob_id.clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MAR_2024: i64 = 1_709_251_200; // 2024-03-01T00:00:00Z
    const APR_2024: i64 = 1_711_929_600; // 2024-04-01T00:00:00Z

    fn meta(blob: &str, filename: &str, imported_at: i64) -> MediaMeta {
        MediaMeta::new(blob, filename, "image/jpeg", imported_at).unwrap()
    }

    fn library_with(photos: Vec<MediaMeta>) -> Library {
        let mut lib = Library::new();
        for p in photos {
            lib.add_photo(p).unwrap();
        }
        lib
    }

    #[test]
    fn meta_validation_rejects_bad_mime_and_dims() {
        // The service's accepted set is image/* only: video/* and
        // every other shape are rejected.
        assert!(matches!(
            MediaMeta::new("b1", "a.mp4", "video/mp4", 0),
            Err(PhotosError::BadMime(_))
        ));
        assert!(matches!(
            MediaMeta::new("b1", "a.jpg", "image/", 0),
            Err(PhotosError::BadMime(_))
        ));
        assert!(matches!(
            MediaMeta::new("b1", "a.jpg", "application/octet-stream", 0),
            Err(PhotosError::BadMime(_))
        ));
        assert!(MediaMeta::new("b1", "a.jpg", "image/svg+xml", 0).is_ok());
        // Empty filename / blob reference.
        assert_eq!(MediaMeta::new("b1", "  ", "image/png", 0), Err(PhotosError::EmptyFilename));
        assert_eq!(MediaMeta::new("", "a.png", "image/png", 0), Err(PhotosError::EmptyBlobId));
        // Dimensions must be positive when present.
        let mut zero_w = meta("b1", "a.jpg", 0);
        zero_w.width = Some(0);
        zero_w.height = Some(600);
        assert!(matches!(zero_w.validate(), Err(PhotosError::InvalidDimensions { .. })));
        let mut ok = meta("b1", "a.jpg", 0);
        ok.width = Some(800);
        ok.height = Some(600);
        assert!(ok.validate().is_ok());
        // Adding an invalid record to a library fails the same way.
        let mut lib = Library::new();
        assert!(lib.add_photo(zero_w).is_err());
    }

    #[test]
    fn duplicate_blob_conflict() {
        let mut lib = library_with(vec![meta("blob-1", "a.jpg", 10)]);
        let err = lib.add_photo(meta("blob-1", "other.jpg", 20)).unwrap_err();
        assert_eq!(err, PhotosError::DuplicateBlobId("blob-1".to_string()));
        // The original record is untouched by the rejected add.
        assert_eq!(lib.photo("blob-1").unwrap().filename, "a.jpg");
        // A different blob id is fine.
        assert!(lib.add_photo(meta("blob-2", "b.jpg", 30)).is_ok());
    }

    #[test]
    fn album_cover_must_be_member() {
        let mut lib = library_with(vec![meta("p1", "a.jpg", 1), meta("p2", "b.jpg", 2)]);
        lib.create_album("alb", "Trip").unwrap();
        // p1 exists in the library but is not a member yet.
        assert_eq!(
            lib.set_cover("alb", "p1"),
            Err(PhotosError::CoverNotMember { album: "alb".to_string(), photo: "p1".to_string() })
        );
        lib.album_add_photo("alb", "p1").unwrap();
        assert!(lib.set_cover("alb", "p1").is_ok());
        assert_eq!(lib.album("alb").unwrap().cover_photo_id.as_deref(), Some("p1"));
        // A photo that does not exist at all is also not a member.
        assert!(matches!(
            lib.set_cover("alb", "ghost"),
            Err(PhotosError::CoverNotMember { .. })
        ));
    }

    #[test]
    fn photo_removal_cascades_from_albums() {
        let mut lib = library_with(vec![meta("p1", "a.jpg", 1), meta("p2", "b.jpg", 2)]);
        lib.create_album("alb", "Trip").unwrap();
        lib.album_add_photo("alb", "p1").unwrap();
        lib.album_add_photo("alb", "p2").unwrap();
        lib.set_cover("alb", "p1").unwrap();
        lib.remove_photo("p1").unwrap();
        let album = lib.album("alb").unwrap();
        assert_eq!(album.photo_ids, vec!["p2".to_string()]);
        assert_eq!(album.cover_photo_id, None);
        assert!(lib.photo("p1").is_none());
        // Removing it again is a typed not-found.
        assert_eq!(lib.remove_photo("p1"), Err(PhotosError::PhotoNotFound("p1".to_string())));
        // Album deletion keeps the remaining photo.
        lib.delete_album("alb").unwrap();
        assert!(lib.photo("p2").is_some());
    }

    #[test]
    fn reorder_bounds_checked() {
        let mut lib = library_with(vec![meta("p1", "a.jpg", 1), meta("p2", "b.jpg", 2), meta("p3", "c.jpg", 3)]);
        lib.create_album("alb", "Trip").unwrap();
        for p in ["p1", "p2", "p3"] {
            lib.album_add_photo("alb", p).unwrap();
        }
        // An exact permutation succeeds.
        lib.album_reorder("alb", vec!["p3".into(), "p1".into(), "p2".into()]).unwrap();
        assert_eq!(lib.album("alb").unwrap().photo_ids, vec!["p3".to_string(), "p1".to_string(), "p2".to_string()]);
        // A dropped or added id is not a permutation.
        assert_eq!(
            lib.album_reorder("alb", vec!["p3".into(), "p1".into()]),
            Err(PhotosError::ReorderNotPermutation { album: "alb".to_string() })
        );
        assert!(matches!(
            lib.album_reorder("alb", vec!["p3".into(), "p1".into(), "ghost".into()]),
            Err(PhotosError::ReorderNotPermutation { .. })
        ));
        // Index moves are bounds-checked on both ends.
        assert_eq!(
            lib.album_move_photo("alb", 0, 3),
            Err(PhotosError::IndexOutOfBounds { album: "alb".to_string(), index: 3, len: 3 })
        );
        assert!(matches!(
            lib.album_move_photo("alb", 9, 0),
            Err(PhotosError::IndexOutOfBounds { index: 9, .. })
        ));
        lib.album_move_photo("alb", 0, 2).unwrap();
        assert_eq!(lib.album("alb").unwrap().photo_ids, vec!["p1".to_string(), "p2".to_string(), "p3".to_string()]);
    }

    #[test]
    fn timeline_buckets_with_fallback() {
        // taken_at wins when present; imported_at is the fallback.
        let mut with_taken = meta("march", "m.jpg", APR_2024);
        with_taken.taken_at = Some(MAR_2024);
        let fallback = meta("april", "a.jpg", APR_2024); // no taken_at
        let buckets = bucket_by_month(&[fallback, with_taken]);
        assert_eq!(
            buckets,
            vec![
                ("2024-04".to_string(), vec!["april".to_string()]),
                ("2024-03".to_string(), vec!["march".to_string()]),
            ]
        );
        // The library wrapper agrees, and month_key matches the
        // service's known values.
        let lib = library_with(vec![meta("x", "x.jpg", MAR_2024)]);
        assert_eq!(lib.timeline_buckets()[0].0, "2024-03");
        assert_eq!(month_key(0), "1970-01");
        assert_eq!(month_key(-1), "1969-12");
    }

    #[test]
    fn smart_rules_all_any_modes() {
        let mut fav = meta("fav", "Beach Day.jpg", MAR_2024);
        fav.favorite = true;
        let plain = meta("plain", "beach night.png", APR_2024);
        let mut plain = plain;
        plain.mime = "image/png".to_string();
        let lib = library_with(vec![fav, plain]);
        // ALL: favorite AND filename contains "beach" -> only fav.
        let rules = vec![Rule::favorite(true), Rule::filename_contains("beach")];
        assert_eq!(lib.eval_all(&rules, RuleMode::All), vec!["fav".to_string()]);
        // ANY: favorite OR png mime -> both, in blob-id order.
        let rules = vec![Rule::favorite(true), Rule::mime("image/png")];
        assert_eq!(lib.eval_all(&rules, RuleMode::Any), vec!["fav".to_string(), "plain".to_string()]);
        // Time rules use effective time; image/* matches by prefix.
        assert_eq!(lib.eval_all(&[Rule::taken_before(APR_2024)], RuleMode::All), vec!["fav".to_string()]);
        assert_eq!(lib.eval_all(&[Rule::taken_after(MAR_2024)], RuleMode::All), vec!["plain".to_string()]);
        assert_eq!(lib.eval_all(&[Rule::mime("image/*")], RuleMode::All).len(), 2);
        // A mismatched value type never matches.
        let bad = Rule { field: RuleField::Favorite, value: RuleValue::Text("yes".into()) };
        assert!(lib.eval_all(&[bad], RuleMode::Any).is_empty());
    }

    #[test]
    fn search_case_insensitive() {
        let lib = library_with(vec![
            meta("1", "Beach Day.JPG", 3),
            meta("2", "mountain.png", 2),
            meta("3", "BEACH night.jpg", 1),
        ]);
        let hits = lib.search("beach");
        assert_eq!(hits.len(), 2);
        assert!(hits.contains(&"1".to_string()) && hits.contains(&"3".to_string()));
        assert_eq!(lib.search("BEACH"), hits);
        assert_eq!(lib.search("Mount"), vec!["2".to_string()]);
        assert!(lib.search("zzz").is_empty());
    }
}
