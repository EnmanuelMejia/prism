//! `il-drive-service` — Interstitium Drive: the service layer over
//! `il-drive-core` (spec §2.2, register G-D1), exposing the core's node /
//! ACL / share-link / trash / quota semantics over authenticated HTTP.
//!
//! Implemented in this slice (Prism acceleration lane L-13, 2026-11-17):
//!
//! - **Nodes** — create folder / register file (`blob_ref` + declared
//!   size), rename, move, get, list children. The core's tree invariants
//!   (cycle rejection, case-insensitive sibling uniqueness, trashed-node
//!   rules) surface as typed errors: JSON `{error, code}` with a 4xx
//!   status (409 for conflicts/cycles/trash-state, 400 for bad names,
//!   403 for permission/owner violations, 404 for unknown or
//!   not-visible-to-you nodes — a node the caller holds no role on is a
//!   404, never a 403, so existence is not leaked).
//! - **Blobs** — `PUT /api/v1/blobs/{ref}` (raw request body) and
//!   `GET /api/v1/blobs/{ref}` store and return **opaque bytes**. The
//!   service NEVER inspects, transforms or decrypts blob content: Drive
//!   encryption is client-side (`il-drive-e2ee`, G-D5) and this crate
//!   deliberately does not depend on it. The one check performed is
//!   length: a PUT is accepted only when its byte count equals the
//!   registered file's declared `size_bytes` for that `blob_ref`
//!   (otherwise a typed 422 `blob_size_mismatch`). Because the shared
//!   `il-platform` HTTP core carries response bodies as text, GET
//!   returns a JSON envelope `{blob_ref, size_bytes, data_base64}` —
//!   the bytes round-trip byte-identically through base64. Blob refs
//!   are single URL path segments (URL-safe tokens chosen by clients).
//! - **Trash** — trash / restore / permanent-delete with the core's
//!   trash-group semantics; permanent delete also drops the blob once
//!   no live registration references it, and returns the bytes freed.
//! - **ACL** — grant / revoke / list, delegated to the core (including
//!   its rule that only an effective Owner may grant Owner). Service
//!   role gates on top: rename/move/trash/restore and blob PUT require
//!   Editor+; permanent delete requires Owner; reads require Viewer+.
//! - **Share links (D-5/D-13)** — create returns the raw token exactly
//!   ONCE; only the core's SHA-256 hash is stored. Resolve is
//!   UNAUTHENTICATED (`POST /api/v1/share-links/resolve`, the token is
//!   the capability) and returns the node metadata plus a blob access
//!   grant (`GET /api/v1/share-links/{token}/blob`, password via the
//!   `X-Share-Password` header; an Editor link may also PUT that path,
//!   size-checked — the D-13 file-request/upload-via-link slice).
//!   Resolve error choices, documented: unknown token, revoked link and
//!   expired link are ALL 404 (indistinguishable, no oracle); a missing
//!   password is 401 `password_required`; a wrong password is 401
//!   `password_mismatch`.
//! - **Quota (D-14)** — `GET /api/v1/usage`: the caller's usage and
//!   trashed bytes, plus the core's pooled view (`by_owner` totals and
//!   the pool sum, Q-15/Q-17: pooled storage, separate files). Usage is
//!   computed by the core from each live file node's declared size —
//!   current content only. Version history (below) is stored outside
//!   the core's node model and is NEVER summed into usage: version
//!   history does not count against storage quota (Q-16, first
//!   sentence), pinned by test.
//! - **File versioning (D-7, service slice)** — every content write
//!   (the authenticated blob PUT and the Editor share-link PUT, the
//!   only two content-writing paths in this service) appends a new
//!   version instead of discarding the prior content. Versions are
//!   keyed internally by `blob_ref` — the service's content key, which
//!   (unlike core node ids) is stable across the restart rebuild — and
//!   exposed per node: `GET /api/v1/nodes/{id}/versions` lists version
//!   metadata newest-first, `GET /api/v1/nodes/{id}/versions/{n}`
//!   fetches one version's content, and
//!   `POST /api/v1/nodes/{id}/versions/{n}/restore` restores one.
//!   Each version records a per-file monotonic number (1-based, never
//!   reused, even after pruning), its byte length, the hex SHA-256 of
//!   its content, the write timestamp and the writer. Restore APPENDS
//!   a new version whose content equals the restored one and whose
//!   `restored_from` names the source version — history is never
//!   rewritten. Version reads enforce exactly the authorization of the
//!   current-content read (Viewer+ on the node, invisible = 404), and
//!   restore requires Editor+, so versions are never a back door
//!   around ACL/share permissions. Share links still serve the CURRENT
//!   version only: no link route pins or exposes a version. Retention
//!   is a combined count-plus-age policy (Q-16 time-based tiers,
//!   landed after the count-only slice): a non-current version is
//!   pruned when it falls outside EITHER limit — beyond the per-file
//!   count cap OR older than the retention window — because the spec
//!   grants "up to 200 versions/file FOR UP TO 10 years", i.e. both
//!   bounds hold at once and a version must satisfy both to be kept.
//!   The CURRENT version is never pruned. The count cap is configured
//!   by `IL_DRIVE_MAX_VERSIONS_PER_NODE` (default 200, the spec's D-7
//!   floor) and the window by `IL_DRIVE_RETENTION_WINDOW`, whose
//!   vocabulary is exactly the spec's presets `7d` / `30d` / `180d` /
//!   `365d` / `10y` / `off`; `off` disables AGE pruning only (the
//!   spec's "adjustable (…, or off)" attaches to the retention-window
//!   setting) — the count cap still applies, and versioning itself is
//!   turned off by a count cap of 0 or 1, as before. Three named
//!   profiles express the spec's tiers as config presets (this
//!   service has no plan/tenancy concept, so the profiles are
//!   operator-selected presets, not per-tenant enforcement):
//!   `IL_DRIVE_RETENTION_PROFILE` = `free` (10 versions, 7d window,
//!   not adjustable — explicit count/window settings are ignored
//!   while the free profile is selected), `paid` (200 versions,
//!   adjustable window, default 10y) and `business` (200 versions,
//!   365d window — E-13 quotes only the 365-day figure for Drive
//!   Professional, so its count stays at the paid default). The
//!   default profile is `paid`. Invalid profile, count or window
//!   values fall back to the profile defaults, matching the count
//!   cap's existing invalid-value behaviour. Pruning is evaluated on
//!   every write, lazily on version list/fetch/restore (an expired
//!   version is never served: it answers the same typed 410
//!   `version_pruned` as a count-pruned one, distinct from a
//!   never-existing version's 404 `version_not_found`), and once at
//!   startup over the loaded snapshot, so expired versions cannot
//!   resurrect after a restart. Trashing a node keeps its versions
//!   with it; permanent delete removes them with the node. This slice
//!   implements versioning over the service's existing JSON-store
//!   blobs only — Garage S3 native versioning is NOT wired in this
//!   tree and is not claimed.
//!
//! Auth: Bearer tokens, the suite pattern — validated against the auth
//! service's introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured (the identity id it returns IS the Drive owner id), and/or
//! against configured token→identity pairs (`IL_DRIVE_SERVICE_TOKENS`,
//! comma-separated `token=identity` entries; a bare token maps to the
//! identity `service-token`). The Bearer identity scopes everything:
//! it is the `owner_id` for created nodes and the actor for ACL checks.
//! Missing/invalid token → 401 on every API route except share resolve.
//!
//! Persistence: `il-platform`'s JSON document store (the pass-service
//! approach) — a snapshot of the core's nodes/ACLs plus blob bytes,
//! blob version history, trash groups and share-link records,
//! atomically rewritten per mutation. Version records ride the same
//! snapshot keyed by `blob_ref`, so the full history (numbers, hashes
//! and restore markers included) survives the restart rebuild
//! unchanged; snapshots written before versioning existed carry no
//! version sections and load intact under serde defaults, gaining a
//! backfilled first version for their existing content on the next
//! write to that file. One honest limit of this wave: node ids are core-minted
//! UUIDs, so a restart rebuilds the tree by replaying
//! structure/trash/ACL from the snapshot under fresh ids (blob refs,
//! names, sizes, trash groups and ACLs are preserved; clients
//! re-resolve ids by listing). Share links DO survive a restart: their
//! records ride the same snapshot (only the core's token/password
//! hashes are ever stored — raw tokens are never persisted), the
//! rebuild imports each hashed record through the core's hash-import
//! with its target remapped onto the re-minted node id, and validation
//! still happens in the core at access time — so a link whose expiry
//! passed while the service was down resolves as expired, and a link
//! revoked before the restart stays revoked.
//!
//! NOT claimed here: Garage S3 itself (blobs ride the JSON store in
//! this wave, behind the same API — so D-7's Garage-native S3
//! versioning and its lifecycle policies remain open; Q-16's
//! time-based tiers are implemented at this service layer only),
//! sync (D-2),
//! mobile backup (D-3), the web UI / resumable multipart / archive
//! download / search (D-4), Photos (D-9), previews (D-10), computer
//! backup (D-12), and the malware-scan hook on link access (D-15 —
//! the resolve path is the documented hook point; no scanner is
//! wired).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_drive_core::{AclEntry, Drive, DriveError, Node, NodeId, NodeKind, Role, ShareLink};
use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the Drive
/// identity it acts as. Only SHA-256 hashes of tokens are held.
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
        for entry in std::env::var("IL_DRIVE_SERVICE_TOKENS")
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

    fn authenticate(&self, request: &Request) -> Result<String, PlatformError> {
        let token = request
            .bearer_token()
            .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
        let hash = session_hash(token);
        if let Some((_, identity)) = self.token_hashes.iter().find(|(h, _)| h == &hash) {
            return Ok(identity.clone());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(PlatformError::unauthorized("invalid or expired session"))
    }
}

/// Ask the suite auth service whether `token` is a live suite session
/// (same mechanism as `il-pass-service`'s suite-session check).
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

pub struct DriveConfig {
    pub auth: ServiceAuth,
}

impl DriveConfig {
    pub fn from_env() -> DriveConfig {
        DriveConfig {
            auth: ServiceAuth::from_env(),
        }
    }
}

/// Default retention cap for file versioning (D-7): the spec requires
/// the Drive service default to keep at least as many versions as
/// Proton's paid tiers — 200 versions per file.
pub const DEFAULT_MAX_VERSIONS_PER_NODE: u64 = 200;

/// A version-retention time window (Q-16). The vocabulary is exactly
/// the spec's preset list; `Off` disables age-based pruning only —
/// the spec's "adjustable (7d/30d/180d/365d/10y, or off)" attaches
/// `off` to the retention-window setting, so the count cap still
/// applies while the window is off (versioning itself is disabled by
/// a count cap of 0 or 1, not by the window).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionWindow {
    Off,
    Days(u64),
}

impl RetentionWindow {
    /// Window length in seconds (`Off` has none). Ten years is
    /// 3,650 days — the spec's `10y` preset counted at 365 days/year.
    pub fn seconds(&self) -> Option<i64> {
        match self {
            RetentionWindow::Off => None,
            RetentionWindow::Days(days) => Some((*days as i64) * 86_400),
        }
    }

    /// The spec preset label for this window.
    pub fn label(&self) -> String {
        match self {
            RetentionWindow::Off => "off".to_string(),
            RetentionWindow::Days(3_650) => "10y".to_string(),
            RetentionWindow::Days(days) => format!("{days}d"),
        }
    }

    /// Parse one spec preset (`7d` / `30d` / `180d` / `365d` / `10y` /
    /// `off`, case-insensitive). Anything else is not a preset.
    pub fn parse_preset(value: &str) -> Option<RetentionWindow> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Some(RetentionWindow::Off),
            "7d" => Some(RetentionWindow::Days(7)),
            "30d" => Some(RetentionWindow::Days(30)),
            "180d" => Some(RetentionWindow::Days(180)),
            "365d" => Some(RetentionWindow::Days(365)),
            "10y" => Some(RetentionWindow::Days(3_650)),
            _ => None,
        }
    }
}

/// The combined version-retention policy (Q-16): a per-file count cap
/// AND a time window. A non-current version is pruned when it falls
/// outside EITHER limit — beyond the count cap OR older than the
/// window — because the spec grants "up to 200 versions/file FOR UP
/// TO 10 years": both bounds hold at once, so a version must satisfy
/// both to be kept. The current version is never pruned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub max_versions: u64,
    pub window: RetentionWindow,
}

/// The spec's Free profile (Q-16): up to 10 versions/file, max 7
/// days, not adjustable.
pub const RETENTION_PROFILE_FREE: RetentionPolicy = RetentionPolicy {
    max_versions: 10,
    window: RetentionWindow::Days(7),
};

/// The spec's Paid profile (Q-16): up to 200 versions/file for up to
/// 10 years, adjustable; 10y is the default window.
pub const RETENTION_PROFILE_PAID: RetentionPolicy = RetentionPolicy {
    max_versions: DEFAULT_MAX_VERSIONS_PER_NODE,
    window: RetentionWindow::Days(3_650),
};

/// The Business Drive Professional profile (Q-16/E-13): 365-day
/// retention. E-13 quotes only the 365-day figure, so the version
/// count stays at the paid default of 200.
pub const RETENTION_PROFILE_BUSINESS: RetentionPolicy = RetentionPolicy {
    max_versions: DEFAULT_MAX_VERSIONS_PER_NODE,
    window: RetentionWindow::Days(365),
};

/// A named retention profile (`free` / `paid` / `business`,
/// case-insensitive). These are documented config presets: this
/// service has no plan or tenancy concept, so a profile is selected
/// by the operator for the whole service, never per tenant.
pub fn retention_profile(name: &str) -> Option<RetentionPolicy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "free" => Some(RETENTION_PROFILE_FREE),
        "paid" => Some(RETENTION_PROFILE_PAID),
        "business" => Some(RETENTION_PROFILE_BUSINESS),
        _ => None,
    }
}

/// Resolve a retention policy from raw (possibly absent or invalid)
/// profile / count / window settings — the pure core of the env
/// configuration, following the count cap's existing pattern: unset
/// or unparsable values fall back to the defaults rather than failing
/// startup. The default profile is `paid`. Explicit count and window
/// settings adjust the `paid` and `business` profiles; the `free`
/// profile is not adjustable (Q-16), so explicit settings are ignored
/// while it is selected.
pub fn resolve_retention_policy(
    profile: Option<&str>,
    max_versions: Option<&str>,
    window: Option<&str>,
) -> RetentionPolicy {
    let (name, mut policy) = match profile.and_then(retention_profile) {
        Some(policy) => (
            profile
                .unwrap_or("paid")
                .trim()
                .to_ascii_lowercase(),
            policy,
        ),
        None => ("paid".to_string(), RETENTION_PROFILE_PAID),
    };
    if name == "free" {
        return policy;
    }
    if let Some(count) = max_versions.and_then(|v| v.trim().parse::<u64>().ok()) {
        policy.max_versions = count;
    }
    if let Some(parsed) = window.and_then(RetentionWindow::parse_preset) {
        policy.window = parsed;
    }
    policy
}

/// The configured retention policy, read from the environment (the
/// service's env-config pattern): `IL_DRIVE_RETENTION_PROFILE`,
/// `IL_DRIVE_MAX_VERSIONS_PER_NODE` and `IL_DRIVE_RETENTION_WINDOW`.
/// See [`resolve_retention_policy`] for the fallback rules.
pub fn configured_retention_policy() -> RetentionPolicy {
    resolve_retention_policy(
        std::env::var("IL_DRIVE_RETENTION_PROFILE").ok().as_deref(),
        std::env::var("IL_DRIVE_MAX_VERSIONS_PER_NODE")
            .ok()
            .as_deref(),
        std::env::var("IL_DRIVE_RETENTION_WINDOW").ok().as_deref(),
    )
}

/// The configured per-file version-retention cap, read from the
/// `IL_DRIVE_MAX_VERSIONS_PER_NODE` environment variable (the
/// service's env-config pattern). Unset or unparsable values fall back
/// to [`DEFAULT_MAX_VERSIONS_PER_NODE`]. A value of 0 or 1 is valid
/// and keeps only the current version.
pub fn configured_max_versions_per_node() -> u64 {
    configured_retention_policy().max_versions
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobRow {
    blob_ref: String,
    uploaded_by: String,
    size_bytes: u64,
    data_b64: String,
}

/// One retained version of a blob's content (D-7). Versions are keyed
/// by `blob_ref` — the service's content key, stable across the
/// restart rebuild — and exposed to callers per file node (a node
/// resolves to its `blob_ref`). Two file nodes registered on the same
/// `blob_ref` therefore share one history, exactly as they already
/// share one current blob in this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobVersion {
    blob_ref: String,
    /// Per-`blob_ref` monotonic version number, 1-based. Numbers are
    /// never reused: pruning removes records but never rewinds the
    /// counter (see [`VersionCounter`]).
    version: u64,
    size_bytes: u64,
    /// Hex SHA-256 of the version's content bytes.
    sha256: String,
    /// Write timestamp (unix seconds, the service's `now_unix`).
    created_at: i64,
    uploaded_by: String,
    /// Set when this version was created by restoring an older one:
    /// the source version's number. History is append-only, so a
    /// restore is itself a version event, never a rewrite.
    #[serde(default)]
    restored_from: Option<u64>,
    data_b64: String,
}

/// The next version number to assign for one `blob_ref`. Persisted
/// alongside the versions so numbers are never reused across restarts
/// or after pruning: a requested number below `next_version` that has
/// no retained record was pruned; a number at or above it never
/// existed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VersionCounter {
    blob_ref: String,
    next_version: u64,
}

/// Hex SHA-256 of `data` — the workspace's hashing pattern (`sha2`,
/// hex-encoded, as in `il-drive-core`).
fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// One trash call's group, as recorded by this service (the core keeps
/// its own copy in memory; this one makes groups survive restarts).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrashGroup {
    root: String,
    members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    #[serde(default)]
    nodes: Vec<Node>,
    #[serde(default)]
    acl: Vec<AclEntry>,
    /// Share-link records as persisted by the current version. Older
    /// snapshots written before links were persisted have no `links`
    /// (or `link_ids`) section at all; the serde defaults let those
    /// stores load cleanly, and their links section is written on the
    /// next save in the normal persist flow.
    #[serde(default)]
    links: Vec<ShareLink>,
    #[serde(default)]
    blobs: Vec<BlobRow>,
    /// Version history (D-7). Snapshots written before versioning
    /// existed have no version sections at all; the serde defaults
    /// load them intact, and their existing blob content is
    /// backfilled as version 1 on the next write to that file.
    #[serde(default)]
    versions: Vec<BlobVersion>,
    #[serde(default)]
    version_counters: Vec<VersionCounter>,
    #[serde(default)]
    trash_groups: Vec<TrashGroup>,
    #[serde(default)]
    link_ids: Vec<String>,
}

#[derive(Default)]
struct Meta {
    blobs: Vec<BlobRow>,
    versions: Vec<BlobVersion>,
    version_counters: Vec<VersionCounter>,
    trash_groups: Vec<TrashGroup>,
    link_ids: Vec<String>,
}

struct Shared {
    drive: Mutex<Drive>,
    meta: Mutex<Meta>,
    store: JsonStore<StoreData>,
    /// Per-file version-retention policy (D-7 count cap + Q-16 time
    /// window); see [`configured_retention_policy`].
    retention: RetentionPolicy,
}

impl Shared {
    /// Snapshot the in-memory core + meta into the JSON store. Callers
    /// hold the drive lock; lock order is drive -> meta -> store.
    fn persist(&self, drive: &Drive) {
        let (nodes, acl) = collect_nodes_acl(drive);
        let meta = self.meta.lock().unwrap();
        let links: Vec<ShareLink> = meta
            .link_ids
            .iter()
            .filter_map(|id| drive.get_share_link(&il_drive_core::ShareLinkId(id.clone())))
            .cloned()
            .collect();
        let data = StoreData {
            nodes,
            acl,
            links,
            blobs: meta.blobs.clone(),
            versions: meta.versions.clone(),
            version_counters: meta.version_counters.clone(),
            trash_groups: meta.trash_groups.clone(),
            link_ids: meta.link_ids.clone(),
        };
        let _ = self.store.mutate(|d| {
            *d = data;
            Ok(())
        });
    }
}

fn collect_nodes_acl(drive: &Drive) -> (Vec<Node>, Vec<AclEntry>) {
    let mut nodes = Vec::new();
    let mut stack: Vec<NodeId> = drive.children(None).iter().map(|n| n.id.clone()).collect();
    while let Some(id) = stack.pop() {
        if let Some(node) = drive.get(&id) {
            nodes.push(node.clone());
            for child in drive.children(Some(&id)) {
                stack.push(child.id.clone());
            }
        }
    }
    let mut acl = Vec::new();
    for node in &nodes {
        for entry in drive.acl_entries(&node.id) {
            acl.push(entry.clone());
        }
    }
    (nodes, acl)
}

/// Rebuild a `Drive` from a persisted snapshot by replaying structure,
/// ACLs and trash groups through the core's own API, then importing the
/// persisted share-link records through the core's hash-import with
/// each target remapped onto its re-minted node id (see the crate
/// docs). Returns the rebuilt core plus the old-id -> new-id map (ids
/// are re-minted by the core on replay).
fn rebuild(data: &StoreData) -> (Drive, HashMap<String, NodeId>) {
    let mut drive = Drive::new();
    if data.nodes.is_empty() {
        return (drive, HashMap::new());
    }
    let by_id: HashMap<String, &Node> = data
        .nodes
        .iter()
        .map(|n| (n.id.as_str().to_string(), n))
        .collect();
    let mut mapped: HashMap<String, NodeId> = HashMap::new();
    // Create nodes parent-first under temporary unique names (real names
    // may collide between a live node and a not-yet-trashed sibling).
    let mut remaining: Vec<&Node> = data.nodes.iter().collect();
    let mut guard = 0;
    while !remaining.is_empty() {
        guard += 1;
        if guard > data.nodes.len() + 2 {
            break; // corrupt snapshot (cycle): keep what was built
        }
        let mut progressed = false;
        remaining.retain(|node| {
            let parent_ready = match &node.parent {
                None => true,
                Some(p) => mapped.contains_key(p.as_str()),
            };
            if !parent_ready {
                return true;
            }
            progressed = true;
            let parent = node
                .parent
                .as_ref()
                .and_then(|p| mapped.get(p.as_str()).cloned());
            let temp = format!("rebuild-{}", uuid::Uuid::new_v4().simple());
            let created = match &node.kind {
                NodeKind::Folder => {
                    drive.create_folder(&node.owner_id, parent, &temp, node.created_at)
                }
                NodeKind::File {
                    size_bytes,
                    blob_ref,
                } => drive.create_file(
                    &node.owner_id,
                    parent,
                    &temp,
                    *size_bytes,
                    blob_ref,
                    node.created_at,
                ),
            };
            if let Ok(new_id) = created {
                mapped.insert(node.id.as_str().to_string(), new_id);
            }
            false
        });
        if !progressed {
            break;
        }
    }
    // ACLs while every node is still live (core grant requires live).
    for entry in &data.acl {
        if let (Some(node_new), Some(owner)) = (
            mapped.get(entry.node.as_str()),
            by_id.get(entry.node.as_str()).map(|n| n.owner_id.clone()),
        ) {
            let _ = drive.grant(&owner, node_new, &entry.principal, entry.role);
        }
    }
    // Trash groups in chronological order: name the group's members,
    // then trash its root (the core records the same group in memory).
    let member_set: HashSet<String> = data
        .trash_groups
        .iter()
        .flat_map(|g| g.members.iter().cloned())
        .collect();
    for group in &data.trash_groups {
        for member in &group.members {
            if let (Some(new_id), Some(old)) = (mapped.get(member), by_id.get(member)) {
                let _ = drive.rename(new_id, &old.name, old.modified_at);
            }
        }
        if let Some(root_new) = mapped.get(&group.root) {
            let _ = drive.trash(root_new, 0);
        }
    }
    // Finally name every live node (and any trashed node that belonged
    // to no recorded group keeps its rebuild name — defensive only).
    for node in &data.nodes {
        if member_set.contains(node.id.as_str()) {
            continue;
        }
        if let Some(new_id) = mapped.get(node.id.as_str()) {
            let _ = drive.rename(new_id, &node.name, node.modified_at);
        }
    }
    // Share links last, once every target node exists under its new id
    // (live or trashed — the core's validation governs link lifetime,
    // not trash state): import each persisted record verbatim apart
    // from the node remap, hashes, expiry and revocation included.
    // Records whose target did not rebuild are dropped, exactly as a
    // permanent delete drops a node's links in the live core.
    for link in &data.links {
        if let Some(new_node) = mapped.get(link.node.as_str()) {
            let mut imported = link.clone();
            imported.node = new_node.clone();
            let _ = drive.import_share_link(imported);
        }
    }
    (drive, mapped)
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn drive_error_response(err: &DriveError) -> Response {
    let (status, code) = match err {
        DriveError::NotFound => (404, "node_not_found"),
        DriveError::NotAFolder => (400, "not_a_folder"),
        DriveError::InvalidName => (400, "invalid_name"),
        DriveError::NameConflict => (409, "name_conflict"),
        DriveError::Trashed => (409, "node_trashed"),
        DriveError::NotTrashed => (409, "not_trashed"),
        DriveError::NotTrashRoot => (409, "not_trash_root"),
        DriveError::ParentTrashed => (409, "parent_trashed"),
        DriveError::Cycle => (409, "cycle"),
        DriveError::WrongOwner => (403, "wrong_owner"),
        DriveError::MustBeTrashed => (409, "must_be_trashed"),
        DriveError::PermissionDenied => (403, "permission_denied"),
        DriveError::OwnerGrantDenied => (403, "owner_grant_denied"),
        DriveError::InvalidShareRole => (400, "invalid_share_role"),
        DriveError::LinkNotFound => (404, "link_not_found"),
        DriveError::InvalidToken => (404, "invalid_token"),
        DriveError::LinkRevoked => (404, "link_revoked"),
        DriveError::LinkExpired => (404, "link_expired"),
        DriveError::PasswordRequired => (401, "password_required"),
        DriveError::PasswordMismatch => (401, "password_mismatch"),
    };
    typed(status, code, err.to_string())
}

fn forbidden() -> Response {
    typed(
        403,
        "permission_denied",
        "the actor lacks the role this operation requires",
    )
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

// ---------------------------------------------------------------------------
// JSON views + role helpers
// ---------------------------------------------------------------------------

fn role_str(role: Option<Role>) -> Value {
    match role {
        Some(r) => serde_json::to_value(r).unwrap(),
        None => Value::Null,
    }
}

fn node_json(drive: &Drive, node: &Node, viewer: &str) -> Value {
    node_json_with_role(node, drive.effective_role(viewer, &node.id))
}

fn node_json_with_role(node: &Node, role: Option<Role>) -> Value {
    let mut value = serde_json::to_value(node).unwrap();
    value["effective_role"] = role_str(role);
    value
}

fn has_role(drive: &Drive, user: &str, id: &NodeId, min: Role) -> bool {
    matches!(drive.effective_role(user, id), Some(r) if r >= min)
}

/// Fetch a node the caller may at least view; invisible = 404.
fn visible_node(drive: &Drive, caller: &str, id: &NodeId) -> Result<Node, Response> {
    match drive.get(id) {
        Some(node) if drive.effective_role(caller, id).is_some() => Ok(node.clone()),
        _ => Err(not_found("node")),
    }
}

fn parse_role(s: &str) -> Option<Role> {
    match s {
        "viewer" => Some(Role::Viewer),
        "editor" => Some(Role::Editor),
        "owner" => Some(Role::Owner),
        _ => None,
    }
}

fn query_param(request: &Request, key: &str) -> Option<String> {
    request
        .query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_string())
}

// ---------------------------------------------------------------------------
// Handlers: nodes
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateFolderRequest {
    name: String,
    #[serde(default)]
    parent_id: Option<String>,
}

#[derive(Deserialize)]
struct CreateFileRequest {
    name: String,
    #[serde(default)]
    parent_id: Option<String>,
    size_bytes: u64,
    blob_ref: String,
}

fn create_folder(shared: &Shared, config: &DriveConfig, request: &Request) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: CreateFolderRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let mut drive = shared.drive.lock().unwrap();
    let parent = req.parent_id.map(NodeId);
    match drive.create_folder(&caller, parent, &req.name, now_unix()) {
        Ok(id) => {
            let node = drive.get(&id).unwrap().clone();
            shared.persist(&drive);
            Response::json(201, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

fn create_file(shared: &Shared, config: &DriveConfig, request: &Request) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: CreateFileRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.blob_ref.trim().is_empty() || req.blob_ref.contains('/') {
        return typed(
            400,
            "invalid_blob_ref",
            "blob_ref must be a non-empty single path segment",
        );
    }
    let mut drive = shared.drive.lock().unwrap();
    let parent = req.parent_id.map(NodeId);
    match drive.create_file(
        &caller,
        parent,
        &req.name,
        req.size_bytes,
        &req.blob_ref,
        now_unix(),
    ) {
        Ok(id) => {
            let node = drive.get(&id).unwrap().clone();
            shared.persist(&drive);
            Response::json(201, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

fn get_node(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    match visible_node(&drive, &caller, &NodeId(id.to_string())) {
        Ok(node) => Response::json(200, node_json(&drive, &node, &caller)),
        Err(resp) => resp,
    }
}

fn list_children(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    parent: Option<NodeId>,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let include_trashed = query_param(request, "include_trashed").as_deref() == Some("true");
    let drive = shared.drive.lock().unwrap();
    if let Some(pid) = &parent {
        // Listing a folder requires at least Viewer on it.
        if drive.effective_role(&caller, pid).is_none() {
            return not_found("node");
        }
    }
    let children: Vec<Value> = drive
        .children(parent.as_ref())
        .iter()
        .filter(|n| include_trashed || !n.trashed)
        // Root listing is scoped to what the caller holds a role on;
        // inside a folder the parent's role already gates visibility.
        .filter(|n| parent.is_some() || drive.effective_role(&caller, &n.id).is_some())
        .map(|n| node_json(&drive, n, &caller))
        .collect();
    Response::json(200, json!(children))
}

#[derive(Deserialize)]
struct RenameRequest {
    name: String,
}

fn rename_node(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: RenameRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    if !has_role(&drive, &caller, &nid, Role::Editor) {
        return forbidden();
    }
    match drive.rename(&nid, &req.name, now_unix()) {
        Ok(()) => {
            let node = drive.get(&nid).unwrap().clone();
            shared.persist(&drive);
            Response::json(200, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

#[derive(Deserialize)]
struct MoveRequest {
    /// New parent id; null/absent = root level.
    #[serde(default)]
    parent_id: Option<String>,
}

fn move_node(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: MoveRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    if !has_role(&drive, &caller, &nid, Role::Editor) {
        return forbidden();
    }
    match drive.move_node(&nid, req.parent_id.map(NodeId), now_unix()) {
        Ok(()) => {
            let node = drive.get(&nid).unwrap().clone();
            shared.persist(&drive);
            Response::json(200, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Handlers: trash
// ---------------------------------------------------------------------------

fn trash_node(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    if !has_role(&drive, &caller, &nid, Role::Editor) {
        return forbidden();
    }
    let before: HashSet<String> = collect_nodes_acl(&drive)
        .0
        .iter()
        .filter(|n| n.trashed)
        .map(|n| n.id.as_str().to_string())
        .collect();
    match drive.trash(&nid, now_unix()) {
        Ok(()) => {
            let after = collect_nodes_acl(&drive).0;
            let members: Vec<String> = after
                .iter()
                .filter(|n| n.trashed && !before.contains(n.id.as_str()))
                .map(|n| n.id.as_str().to_string())
                .collect();
            {
                let mut meta = shared.meta.lock().unwrap();
                meta.trash_groups.push(TrashGroup {
                    root: id.to_string(),
                    members,
                });
            }
            let node = drive.get(&nid).unwrap().clone();
            shared.persist(&drive);
            Response::json(200, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

fn restore_node(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    if !has_role(&drive, &caller, &nid, Role::Editor) {
        return forbidden();
    }
    match drive.restore(&nid, now_unix()) {
        Ok(()) => {
            {
                let mut meta = shared.meta.lock().unwrap();
                meta.trash_groups.retain(|g| g.root != id);
            }
            let node = drive.get(&nid).unwrap().clone();
            shared.persist(&drive);
            Response::json(200, node_json(&drive, &node, &caller))
        }
        Err(e) => drive_error_response(&e),
    }
}

fn permanent_delete(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    id: &str,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    let Some(node) = drive.get(&nid).cloned() else {
        return not_found("node");
    };
    // Permanent delete is destructive: Owner only (core owner or grant).
    if !has_role(&drive, &caller, &nid, Role::Owner) {
        return forbidden();
    }
    // Blob refs in the doomed subtree, to garbage-collect afterwards.
    let doomed_refs: Vec<String> = collect_nodes_acl(&drive)
        .0
        .iter()
        .filter(|n| {
            let mut cursor = Some(n.id.clone());
            let mut hit = false;
            while let Some(cur) = cursor {
                if cur == nid {
                    hit = true;
                    break;
                }
                cursor = drive.get(&cur).and_then(|x| x.parent.clone());
            }
            hit
        })
        .filter_map(|n| match &n.kind {
            NodeKind::File { blob_ref, .. } => Some(blob_ref.clone()),
            NodeKind::Folder => None,
        })
        .collect();
    match drive.permanent_delete(&nid) {
        Ok(freed) => {
            {
                let mut meta = shared.meta.lock().unwrap();
                meta.trash_groups.retain(|g| g.root != id);
                for group in meta.trash_groups.iter_mut() {
                    group.members.retain(|m| m != id);
                }
                // Drop blobs no surviving file registration references.
                let (survivors, _) = collect_nodes_acl(&drive);
                let live_refs: HashSet<&str> = survivors
                    .iter()
                    .filter_map(|n| match &n.kind {
                        NodeKind::File { blob_ref, .. } => Some(blob_ref.as_str()),
                        NodeKind::Folder => None,
                    })
                    .collect();
                meta.blobs.retain(|b| {
                    !doomed_refs.contains(&b.blob_ref) || live_refs.contains(b.blob_ref.as_str())
                });
                // Version history dies with the node (D-7): no orphaned
                // version content survives a permanent delete, under
                // exactly the blob rule above (a ref another live file
                // still registers keeps its shared history).
                meta.versions.retain(|v| {
                    !doomed_refs.contains(&v.blob_ref) || live_refs.contains(v.blob_ref.as_str())
                });
                meta.version_counters.retain(|c| {
                    !doomed_refs.contains(&c.blob_ref) || live_refs.contains(c.blob_ref.as_str())
                });
                meta.link_ids.retain(|lid| {
                    drive
                        .get_share_link(&il_drive_core::ShareLinkId(lid.clone()))
                        .is_some()
                });
            }
            shared.persist(&drive);
            let _ = node;
            Response::json(200, json!({ "deleted": id, "freed_bytes": freed }))
        }
        Err(e) => drive_error_response(&e),
    }
}

fn list_trash(shared: &Shared, config: &DriveConfig, request: &Request) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    let meta = shared.meta.lock().unwrap();
    let roots: HashSet<&str> = meta.trash_groups.iter().map(|g| g.root.as_str()).collect();
    let (nodes, _) = collect_nodes_acl(&drive);
    let trashed: Vec<Value> = nodes
        .iter()
        .filter(|n| n.trashed && n.owner_id == caller)
        .map(|n| {
            let mut v = node_json(&drive, n, &caller);
            v["is_trash_root"] = json!(roots.contains(n.id.as_str()));
            v
        })
        .collect();
    Response::json(200, json!(trashed))
}

// ---------------------------------------------------------------------------
// Versioning (D-7): append-only history over the blob store
// ---------------------------------------------------------------------------

/// Outcome of looking up one version number for a `blob_ref`.
enum VersionLookup {
    Found(BlobVersion),
    /// The version existed but retention pruned it.
    Pruned,
    /// The version number was never assigned for this file.
    NotFound,
}

fn version_lookup(meta: &Meta, blob_ref: &str, version: u64) -> VersionLookup {
    if let Some(found) = meta
        .versions
        .iter()
        .find(|v| v.blob_ref == blob_ref && v.version == version)
    {
        return VersionLookup::Found(found.clone());
    }
    // Numbers are assigned contiguously from 1 and never reused, so a
    // missing record below the counter was pruned; anything at or
    // above the counter (or 0) never existed.
    match meta
        .version_counters
        .iter()
        .find(|c| c.blob_ref == blob_ref)
    {
        Some(counter) if version >= 1 && version < counter.next_version => VersionLookup::Pruned,
        _ => VersionLookup::NotFound,
    }
}

/// Whether a non-current version is past the policy's time window
/// at `now`: its age exceeds the window length. A version exactly as
/// old as the window is still inside it ("up to" the window). The
/// `Off` window expires nothing.
fn version_expired(version: &BlobVersion, policy: &RetentionPolicy, now: i64) -> bool {
    match policy.window.seconds() {
        Some(window_secs) => now.saturating_sub(version.created_at) > window_secs,
        None => false,
    }
}

/// The highest retained version number for `blob_ref` — that version
/// is the file's current content.
fn current_version_number(meta: &Meta, blob_ref: &str) -> Option<u64> {
    meta.versions
        .iter()
        .filter(|v| v.blob_ref == blob_ref)
        .map(|v| v.version)
        .max()
}

/// Prune retained versions of `blob_ref` under the combined policy
/// (Q-16): first every non-current version older than the retention
/// window, then the oldest remaining versions until at most
/// `max_versions` (floored at 1) remain. A version is therefore kept
/// only when it satisfies BOTH limits. The latest version — the
/// node's current content — is never pruned, however old it is.
/// Returns whether any record was removed.
fn prune_versions(meta: &mut Meta, policy: &RetentionPolicy, blob_ref: &str, now: i64) -> bool {
    let Some(current) = current_version_number(meta, blob_ref) else {
        return false;
    };
    let before = meta.versions.len();
    // Age limit (Q-16 time window): expired non-current versions go
    // regardless of how few versions the file has.
    meta.versions.retain(|v| {
        v.blob_ref != blob_ref || v.version == current || !version_expired(v, policy, now)
    });
    // Count limit (D-7): oldest first, current never pruned.
    let cap = policy.max_versions.max(1);
    loop {
        let mut retained: Vec<u64> = meta
            .versions
            .iter()
            .filter(|v| v.blob_ref == blob_ref)
            .map(|v| v.version)
            .collect();
        if (retained.len() as u64) <= cap {
            break;
        }
        retained.sort_unstable();
        let oldest = retained[0];
        if oldest == current {
            break; // defensive: never prune the current version
        }
        meta.versions
            .retain(|v| !(v.blob_ref == blob_ref && v.version == oldest));
    }
    meta.versions.len() != before
}

/// Lazily evaluate retention for one `blob_ref` on a read path, so an
/// expired-but-unpruned version is never served: after this call it
/// is gone from the retained set and the version lookup reports it
/// with the same typed 410 `version_pruned` as a write-time prune.
/// Returns whether anything was pruned (callers persist then).
fn prune_on_read(meta: &mut Meta, policy: &RetentionPolicy, blob_ref: &str, now: i64) -> bool {
    prune_versions(meta, policy, blob_ref, now)
}

/// Record a content write to `blob_ref` as a new version and make it
/// the current blob, applying retention. Returns the new version
/// number. Every content-writing path in the service funnels through
/// here, so no write can discard prior content unrecorded.
///
/// Legacy backfill: a blob that exists with no version counter (a
/// store written before versioning, or one whose version sections
/// were absent) first gains a version record for its existing
/// content, so that content is retained rather than overwritten.
fn append_version(
    meta: &mut Meta,
    policy: &RetentionPolicy,
    blob_ref: &str,
    data: &[u8],
    uploaded_by: &str,
    restored_from: Option<u64>,
    now: i64,
) -> u64 {
    if !meta.version_counters.iter().any(|c| c.blob_ref == blob_ref) {
        let mut next_version = 1u64;
        if let Some(current) = meta.blobs.iter().find(|b| b.blob_ref == blob_ref).cloned() {
            let current_bytes = B64.decode(&current.data_b64).unwrap_or_default();
            meta.versions.push(BlobVersion {
                blob_ref: blob_ref.to_string(),
                version: next_version,
                size_bytes: current.size_bytes,
                sha256: sha256_hex(&current_bytes),
                created_at: now,
                uploaded_by: current.uploaded_by.clone(),
                restored_from: None,
                data_b64: current.data_b64.clone(),
            });
            next_version += 1;
        }
        meta.version_counters.push(VersionCounter {
            blob_ref: blob_ref.to_string(),
            next_version,
        });
    }
    let counter = meta
        .version_counters
        .iter_mut()
        .find(|c| c.blob_ref == blob_ref)
        .unwrap();
    let assigned = counter.next_version;
    counter.next_version += 1;
    meta.versions.push(BlobVersion {
        blob_ref: blob_ref.to_string(),
        version: assigned,
        size_bytes: data.len() as u64,
        sha256: sha256_hex(data),
        created_at: now,
        uploaded_by: uploaded_by.to_string(),
        restored_from,
        data_b64: B64.encode(data),
    });
    // The new version is the current content.
    meta.blobs.retain(|b| b.blob_ref != blob_ref);
    meta.blobs.push(BlobRow {
        blob_ref: blob_ref.to_string(),
        uploaded_by: uploaded_by.to_string(),
        size_bytes: data.len() as u64,
        data_b64: B64.encode(data),
    });
    prune_versions(meta, policy, blob_ref, now);
    assigned
}

fn version_meta_json(v: &BlobVersion, current_version: Option<u64>) -> Value {
    json!({
        "version": v.version,
        "size_bytes": v.size_bytes,
        "sha256": v.sha256,
        "created_at": v.created_at,
        "uploaded_by": v.uploaded_by,
        "restored_from": v.restored_from,
        "is_current": current_version == Some(v.version),
    })
}

/// The typed outcome for a version that cannot be served: pruned
/// versions are a 410 (they DID exist), never-existing ones a 404.
fn version_lookup_error(lookup: &VersionLookup) -> Response {
    match lookup {
        VersionLookup::Pruned => typed(
            410,
            "version_pruned",
            "this version existed but was pruned by the retention policy",
        ),
        _ => typed(404, "version_not_found", "version not found"),
    }
}

// ---------------------------------------------------------------------------
// Handlers: blobs (opaque bytes; content is never inspected or decrypted)
// ---------------------------------------------------------------------------

/// Find the file registrations for `blob_ref` the caller holds at least
/// `min` on, returning (node, declared size) pairs.
fn blob_candidates(drive: &Drive, caller: &str, blob_ref: &str, min: Role) -> Vec<(Node, u64)> {
    let (nodes, _) = collect_nodes_acl(drive);
    nodes
        .into_iter()
        .filter(|n| !n.trashed)
        .filter_map(|n| {
            let (size_bytes, r) = match &n.kind {
                NodeKind::File {
                    size_bytes,
                    blob_ref,
                } => (*size_bytes, blob_ref),
                NodeKind::Folder => return None,
            };
            if r == blob_ref && has_role(drive, caller, &n.id, min) {
                Some((n, size_bytes))
            } else {
                None
            }
        })
        .collect()
}

fn put_blob(shared: &Shared, config: &DriveConfig, request: &Request, blob_ref: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    let candidates = blob_candidates(&drive, &caller, blob_ref, Role::Editor);
    let Some((_, declared)) = candidates.first() else {
        // Visible-but-not-writable (e.g. a Viewer grant) is a 403; a ref
        // no visible file registers is a 404.
        if !blob_candidates(&drive, &caller, blob_ref, Role::Viewer).is_empty() {
            return forbidden();
        }
        return typed(
            404,
            "blob_not_registered",
            "no file you may write registers this blob_ref",
        );
    };
    let actual = request.body.len() as u64;
    if actual != *declared {
        return Response::json(
            422,
            json!({
                "error": "blob size does not match the registered file size",
                "code": "blob_size_mismatch",
                "expected_bytes": declared,
                "actual_bytes": actual,
            }),
        );
    }
    // The write is recorded as a new version (D-7): prior content is
    // retained in the version history, never discarded.
    let assigned = {
        let mut meta = shared.meta.lock().unwrap();
        append_version(
            &mut meta,
            &shared.retention,
            blob_ref,
            &request.body,
            &caller,
            None,
            now_unix(),
        )
    };
    shared.persist(&drive);
    Response::json(
        201,
        json!({
            "blob_ref": blob_ref,
            "size_bytes": actual,
            "complete": true,
            "version": assigned,
        }),
    )
}

fn blob_envelope(row: &BlobRow) -> Value {
    json!({
        "blob_ref": row.blob_ref,
        "size_bytes": row.size_bytes,
        "data_base64": row.data_b64,
    })
}

fn get_blob(shared: &Shared, config: &DriveConfig, request: &Request, blob_ref: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    if blob_candidates(&drive, &caller, blob_ref, Role::Viewer).is_empty() {
        return not_found("blob");
    }
    let meta = shared.meta.lock().unwrap();
    match meta.blobs.iter().find(|b| b.blob_ref == blob_ref) {
        Some(row) => Response::json(200, blob_envelope(row)),
        None => not_found("blob"),
    }
}

// ---------------------------------------------------------------------------
// Handlers: file versions (D-7)
//
// Authorization is deliberately identical to the current-content
// paths: listing and fetching a version require the same Viewer+ role
// on the node as reading its current content (a node the caller holds
// no role on is a 404, exactly as for the node itself), and restoring
// requires Editor+, exactly as a content write does. Versions are
// never a back door around ACL or share permissions — share links
// expose no version route at all and serve current content only.
// ---------------------------------------------------------------------------

/// Resolve a file node's `blob_ref` for the version handlers, or the
/// typed error for a folder.
fn file_blob_ref(node: &Node) -> Result<String, Response> {
    match &node.kind {
        NodeKind::File { blob_ref, .. } => Ok(blob_ref.clone()),
        NodeKind::Folder => Err(typed(400, "not_a_file", "the node is not a file")),
    }
}

fn list_versions(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    let node = match visible_node(&drive, &caller, &NodeId(id.to_string())) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let blob_ref = match file_blob_ref(&node) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Lazy retention: expired versions are pruned before listing, so
    // the list never shows a version the policy no longer keeps. The
    // meta lock is dropped before persisting (persist re-locks it).
    let pruned = {
        let mut meta = shared.meta.lock().unwrap();
        prune_on_read(&mut meta, &shared.retention, &blob_ref, now_unix())
    };
    if pruned {
        shared.persist(&drive);
    }
    let meta = shared.meta.lock().unwrap();
    let mut retained: Vec<&BlobVersion> = meta
        .versions
        .iter()
        .filter(|v| v.blob_ref == blob_ref)
        .collect();
    // Newest first.
    retained.sort_by_key(|v| std::cmp::Reverse(v.version));
    let current_version = retained.first().map(|v| v.version);
    let versions: Vec<Value> = retained
        .iter()
        .map(|v| version_meta_json(v, current_version))
        .collect();
    Response::json(
        200,
        json!({
            "node_id": id,
            "blob_ref": blob_ref,
            "retention_max_versions": shared.retention.max_versions.max(1),
            "retention_window": shared.retention.window.label(),
            "retention_window_days": match shared.retention.window {
                RetentionWindow::Days(days) => json!(days),
                RetentionWindow::Off => Value::Null,
            },
            "current_version": current_version,
            "versions": versions,
        }),
    )
}

fn get_version(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    id: &str,
    version: &str,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let Ok(version_num) = version.parse::<u64>() else {
        return typed(404, "version_not_found", "version not found");
    };
    let drive = shared.drive.lock().unwrap();
    // Same denial as the current-content read: no role on the node is
    // a 404, so neither the node nor its history leaks.
    let node = match visible_node(&drive, &caller, &NodeId(id.to_string())) {
        Ok(n) => n,
        Err(resp) => return resp,
    };
    let blob_ref = match file_blob_ref(&node) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Lazy retention: an expired version answers 410 version_pruned
    // here, never its content. The meta lock is dropped before
    // persisting (persist re-locks it).
    let pruned = {
        let mut meta = shared.meta.lock().unwrap();
        prune_on_read(&mut meta, &shared.retention, &blob_ref, now_unix())
    };
    if pruned {
        shared.persist(&drive);
    }
    let meta = shared.meta.lock().unwrap();
    match version_lookup(&meta, &blob_ref, version_num) {
        VersionLookup::Found(found) => Response::json(
            200,
            json!({
                "blob_ref": found.blob_ref,
                "version": found.version,
                "size_bytes": found.size_bytes,
                "sha256": found.sha256,
                "created_at": found.created_at,
                "restored_from": found.restored_from,
                "data_base64": found.data_b64,
            }),
        ),
        lookup => version_lookup_error(&lookup),
    }
}

fn restore_version(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    id: &str,
    version: &str,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let Ok(version_num) = version.parse::<u64>() else {
        return typed(404, "version_not_found", "version not found");
    };
    let nid = NodeId(id.to_string());
    let drive = shared.drive.lock().unwrap();
    let Some(node) = drive.get(&nid).cloned() else {
        return not_found("node");
    };
    // Restore is a content write: Editor+, as for a blob PUT.
    if !has_role(&drive, &caller, &nid, Role::Editor) {
        return forbidden();
    }
    let blob_ref = match file_blob_ref(&node) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Lazy retention, as on the fetch path: restoring an expired
    // version is the same typed 410 as fetching one. The meta lock
    // is dropped before persisting (persist re-locks it).
    let pruned = {
        let mut meta = shared.meta.lock().unwrap();
        prune_on_read(&mut meta, &shared.retention, &blob_ref, now_unix())
    };
    if pruned {
        shared.persist(&drive);
    }
    let source_bytes = {
        let meta = shared.meta.lock().unwrap();
        match version_lookup(&meta, &blob_ref, version_num) {
            VersionLookup::Found(found) => B64.decode(&found.data_b64).unwrap_or_default(),
            lookup => return version_lookup_error(&lookup),
        }
    };
    // Append semantics: the restore creates a NEW version carrying the
    // restored content and recording its source; the restored version
    // itself is left untouched and history is never rewritten.
    let assigned = {
        let mut meta = shared.meta.lock().unwrap();
        append_version(
            &mut meta,
            &shared.retention,
            &blob_ref,
            &source_bytes,
            &caller,
            Some(version_num),
            now_unix(),
        )
    };
    shared.persist(&drive);
    Response::json(
        201,
        json!({
            "node_id": id,
            "blob_ref": blob_ref,
            "version": assigned,
            "restored_from": version_num,
            "size_bytes": source_bytes.len(),
            "sha256": sha256_hex(&source_bytes),
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: ACL
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GrantRequest {
    principal: String,
    role: String,
}

fn grant_acl(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: GrantRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let Some(role) = parse_role(&req.role) else {
        return typed(400, "invalid_role", "role must be viewer, editor or owner");
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    match drive.grant(&caller, &nid, &req.principal, role) {
        Ok(()) => {
            shared.persist(&drive);
            Response::json(
                200,
                json!({ "node": id, "principal": req.principal, "role": req.role }),
            )
        }
        Err(e) => drive_error_response(&e),
    }
}

fn revoke_acl(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    id: &str,
    principal: &str,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    match drive.revoke(&caller, &nid, principal) {
        Ok(()) => {
            shared.persist(&drive);
            Response::json(
                200,
                json!({ "node": id, "principal": principal, "revoked": true }),
            )
        }
        Err(e) => drive_error_response(&e),
    }
}

fn list_acl(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let nid = NodeId(id.to_string());
    let drive = shared.drive.lock().unwrap();
    let Some(node) = drive.get(&nid).cloned() else {
        return not_found("node");
    };
    if drive.effective_role(&caller, &nid).is_none() {
        return not_found("node");
    }
    let entries: Vec<Value> = drive
        .acl_entries(&nid)
        .iter()
        .map(|e| json!({ "principal": e.principal, "role": role_str(Some(e.role)) }))
        .collect();
    Response::json(
        200,
        json!({
            "node": id,
            "owner_id": node.owner_id,
            "effective_role": role_str(drive.effective_role(&caller, &nid)),
            "entries": entries,
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: share links
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateLinkRequest {
    role: String,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    password: Option<String>,
}

fn create_link(shared: &Shared, config: &DriveConfig, request: &Request, id: &str) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let req: CreateLinkRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let Some(role) = parse_role(&req.role) else {
        return typed(400, "invalid_role", "role must be viewer or editor");
    };
    let nid = NodeId(id.to_string());
    let mut drive = shared.drive.lock().unwrap();
    if drive.get(&nid).is_none() {
        return not_found("node");
    }
    match drive.create_share_link(
        &caller,
        &nid,
        role,
        req.expires_at,
        req.password.as_deref(),
        now_unix(),
    ) {
        Ok((link, token)) => {
            {
                let mut meta = shared.meta.lock().unwrap();
                meta.link_ids.push(link.id.as_str().to_string());
            }
            shared.persist(&drive);
            // The raw token is returned exactly here, exactly once; the
            // service stores only the core's hash of it.
            Response::json(
                201,
                json!({
                    "link": serde_json::to_value(&link).unwrap(),
                    "token": token,
                }),
            )
        }
        Err(e) => drive_error_response(&e),
    }
}

fn revoke_link(
    shared: &Shared,
    config: &DriveConfig,
    request: &Request,
    link_id: &str,
) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let mut drive = shared.drive.lock().unwrap();
    match drive.revoke_share_link(&caller, &il_drive_core::ShareLinkId(link_id.to_string())) {
        Ok(()) => {
            shared.persist(&drive);
            Response::json(200, json!({ "link": link_id, "revoked": true }))
        }
        Err(e) => drive_error_response(&e),
    }
}

#[derive(Deserialize)]
struct ResolveRequest {
    token: String,
    #[serde(default)]
    password: Option<String>,
}

/// Validate a share token against the core; shared by resolve + blob
/// access. Error mapping is the documented one (404 unknown/revoked/
/// expired, 401 password problems).
fn validate_link(
    drive: &Drive,
    token: &str,
    password: Option<&str>,
) -> Result<(Node, Role), Response> {
    match drive.validate_share_link(token, now_unix(), password) {
        Ok((node_id, role)) => {
            let node = drive
                .get(&node_id)
                .cloned()
                .ok_or_else(|| not_found("node"))?;
            Ok((node, role))
        }
        Err(e) => Err(drive_error_response(&e)),
    }
}

fn resolve_link(shared: &Shared, request: &Request) -> Response {
    // Unauthenticated by design: the token is the capability.
    let req: ResolveRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    let (node, role) = match validate_link(&drive, &req.token, req.password.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let blob_ref = match &node.kind {
        NodeKind::File { blob_ref, .. } => Some(blob_ref.clone()),
        NodeKind::Folder => None,
    };
    Response::json(
        200,
        json!({
            "node": node_json_with_role(&node, Some(role)),
            "role": role_str(Some(role)),
            "blob_access": blob_ref.map(|r| json!({
                "blob_ref": r,
                "method": "GET",
                "path": format!("/api/v1/share-links/{}/blob", req.token),
                "password_header": "X-Share-Password",
            })),
        }),
    )
}

fn share_blob_get(shared: &Shared, request: &Request, token: &str) -> Response {
    let drive = shared.drive.lock().unwrap();
    let password = request.header("x-share-password");
    let (node, _role) = match validate_link(&drive, token, password) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let NodeKind::File { blob_ref, .. } = &node.kind else {
        return typed(400, "not_a_file", "the linked node is not a file");
    };
    let meta = shared.meta.lock().unwrap();
    match meta.blobs.iter().find(|b| &b.blob_ref == blob_ref) {
        Some(row) => Response::json(200, blob_envelope(row)),
        None => not_found("blob"),
    }
}

fn share_blob_put(shared: &Shared, request: &Request, token: &str) -> Response {
    // Editor-role link upload (D-13 file requests): the link's role must
    // be Editor and the bytes must match the registered size, exactly as
    // for an authenticated blob PUT.
    let drive = shared.drive.lock().unwrap();
    let password = request.header("x-share-password");
    let (node, role) = match validate_link(&drive, token, password) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if role < Role::Editor {
        return forbidden();
    }
    let NodeKind::File {
        blob_ref,
        size_bytes,
    } = &node.kind
    else {
        return typed(400, "not_a_file", "the linked node is not a file");
    };
    if request.body.len() as u64 != *size_bytes {
        return Response::json(
            422,
            json!({
                "error": "blob size does not match the registered file size",
                "code": "blob_size_mismatch",
                "expected_bytes": size_bytes,
                "actual_bytes": request.body.len(),
            }),
        );
    }
    // Editor-link uploads are content writes too (D-7): they append a
    // version exactly like an authenticated blob PUT.
    let assigned = {
        let mut meta = shared.meta.lock().unwrap();
        append_version(
            &mut meta,
            &shared.retention,
            blob_ref,
            &request.body,
            "share-link",
            None,
            now_unix(),
        )
    };
    shared.persist(&drive);
    Response::json(
        201,
        json!({
            "blob_ref": blob_ref,
            "size_bytes": size_bytes,
            "complete": true,
            "version": assigned,
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: usage / quota
// ---------------------------------------------------------------------------

fn usage(shared: &Shared, config: &DriveConfig, request: &Request) -> Response {
    let caller = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(e) => return Response::from_error(&e),
    };
    let drive = shared.drive.lock().unwrap();
    let by_owner: Vec<Value> = drive
        .usage_by_owner()
        .iter()
        .map(|(owner, bytes)| json!({ "owner_id": owner, "usage_bytes": bytes }))
        .collect();
    Response::json(
        200,
        json!({
            "owner_id": caller,
            "usage_bytes": drive.usage(&caller),
            "trashed_bytes": drive.trashed_bytes(&caller),
            "pooled_usage_bytes": drive.pooled_usage(),
            "by_owner": by_owner,
        }),
    )
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Drive</title></head>
<body>
<h1>Interstitium Drive</h1>
<p>End-to-end encrypted file storage. An Interstitium Labs product.</p>
<p>Files are encrypted on your device (il-drive-e2ee). This server stores
only opaque ciphertext blobs and metadata it cannot decrypt.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &DriveConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-drive-service",
                "Interstitium Drive",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("POST", ["api", "v1", "folders"]) => create_folder(shared, config, request),
        ("POST", ["api", "v1", "files"]) => create_file(shared, config, request),
        ("GET", ["api", "v1", "children"]) => {
            let parent = query_param(request, "parent_id").map(NodeId);
            list_children(shared, config, request, parent)
        }
        ("GET", ["api", "v1", "nodes", id]) => get_node(shared, config, request, id),
        ("GET", ["api", "v1", "nodes", id, "children"]) => {
            list_children(shared, config, request, Some(NodeId(id.to_string())))
        }
        ("POST", ["api", "v1", "nodes", id, "rename"]) => rename_node(shared, config, request, id),
        ("POST", ["api", "v1", "nodes", id, "move"]) => move_node(shared, config, request, id),
        ("POST", ["api", "v1", "nodes", id, "trash"]) => trash_node(shared, config, request, id),
        ("POST", ["api", "v1", "nodes", id, "restore"]) => {
            restore_node(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "nodes", id]) => permanent_delete(shared, config, request, id),
        ("GET", ["api", "v1", "trash"]) => list_trash(shared, config, request),
        ("PUT", ["api", "v1", "blobs", blob_ref]) => put_blob(shared, config, request, blob_ref),
        ("GET", ["api", "v1", "blobs", blob_ref]) => get_blob(shared, config, request, blob_ref),
        ("GET", ["api", "v1", "nodes", id, "versions"]) => {
            list_versions(shared, config, request, id)
        }
        ("GET", ["api", "v1", "nodes", id, "versions", version]) => {
            get_version(shared, config, request, id, version)
        }
        ("POST", ["api", "v1", "nodes", id, "versions", version, "restore"]) => {
            restore_version(shared, config, request, id, version)
        }
        ("POST", ["api", "v1", "nodes", id, "acl"]) => grant_acl(shared, config, request, id),
        ("DELETE", ["api", "v1", "nodes", id, "acl", principal]) => {
            revoke_acl(shared, config, request, id, principal)
        }
        ("GET", ["api", "v1", "nodes", id, "acl"]) => list_acl(shared, config, request, id),
        ("POST", ["api", "v1", "nodes", id, "share-links"]) => {
            create_link(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "share-links", link_id]) => {
            revoke_link(shared, config, request, link_id)
        }
        ("POST", ["api", "v1", "share-links", "resolve"]) => resolve_link(shared, request),
        ("GET", ["api", "v1", "share-links", token, "blob"]) => {
            share_blob_get(shared, request, token)
        }
        ("PUT", ["api", "v1", "share-links", token, "blob"]) => {
            share_blob_put(shared, request, token)
        }
        ("GET", ["api", "v1", "usage"]) => usage(shared, config, request),
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`, with
/// the version-retention policy taken from the environment (see
/// [`configured_retention_policy`]).
pub fn serve(listener: TcpListener, store_path: &Path, config: DriveConfig) {
    serve_with_retention(
        listener,
        store_path,
        config,
        configured_retention_policy(),
    );
}

/// Serve forever with an explicit per-file version-retention cap
/// (D-7) instead of the environment-configured policy, and no time
/// window (age pruning off — the pre-Q-16 behaviour). A cap of 0 or 1
/// keeps only the current version of each file.
pub fn serve_with_max_versions(
    listener: TcpListener,
    store_path: &Path,
    config: DriveConfig,
    max_versions_per_node: u64,
) {
    serve_with_retention(
        listener,
        store_path,
        config,
        RetentionPolicy {
            max_versions: max_versions_per_node,
            window: RetentionWindow::Off,
        },
    );
}

/// Serve forever with an explicit version-retention policy (D-7
/// count cap + Q-16 time window) instead of the
/// environment-configured one.
pub fn serve_with_retention(
    listener: TcpListener,
    store_path: &Path,
    config: DriveConfig,
    retention: RetentionPolicy,
) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let (drive, id_map) = rebuild(&loaded);
    // Remap the service-side trash groups onto the re-minted node ids.
    let remap = |s: &String| -> String {
        id_map
            .get(s)
            .map(|n| n.as_str().to_string())
            .unwrap_or_else(|| s.clone())
    };
    let trash_groups: Vec<TrashGroup> = loaded
        .trash_groups
        .iter()
        .map(|g| TrashGroup {
            root: remap(&g.root),
            members: g.members.iter().map(&remap).collect(),
        })
        .collect();
    // Share links survive the restart: `rebuild` imported the
    // persisted records into the core, so track exactly the ids that
    // made it (a record whose target did not rebuild is gone, and the
    // startup persist below drops it from the snapshot too).
    let link_ids: Vec<String> = loaded
        .links
        .iter()
        .filter(|link| drive.get_share_link(&link.id).is_some())
        .map(|link| link.id.as_str().to_string())
        .collect();
    // Version history needs no remap on rebuild: versions and their
    // counters are keyed by `blob_ref`, which the rebuild preserves
    // verbatim on each re-minted file node, so the loaded history
    // attaches to the rebuilt tree as-is. Retention IS re-evaluated
    // over the loaded history before anything is served, so versions
    // that expired while the service was down (or under a tightened
    // policy) are pruned at startup and cannot resurrect; the
    // startup persist below writes the pruned snapshot back.
    let mut startup_meta = Meta {
        blobs: loaded.blobs.clone(),
        versions: loaded.versions.clone(),
        version_counters: loaded.version_counters.clone(),
        trash_groups,
        link_ids,
    };
    {
        let blob_refs: Vec<String> = startup_meta
            .version_counters
            .iter()
            .map(|c| c.blob_ref.clone())
            .collect();
        let now = now_unix();
        for blob_ref in &blob_refs {
            prune_versions(&mut startup_meta, &retention, blob_ref, now);
        }
    }
    let shared = Arc::new(Shared {
        drive: Mutex::new(drive),
        meta: Mutex::new(startup_meta),
        store,
        retention,
    });
    {
        // Persist the rebuilt snapshot so stored ids match live ones.
        let drive = shared.drive.lock().unwrap();
        shared.persist(&drive);
    }
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Drive", "il-drive-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn version(blob_ref: &str, number: u64, created_at: i64) -> BlobVersion {
        BlobVersion {
            blob_ref: blob_ref.to_string(),
            version: number,
            size_bytes: 8,
            sha256: "00".to_string(),
            created_at,
            uploaded_by: "owner-1".to_string(),
            restored_from: None,
            data_b64: String::new(),
        }
    }

    fn meta_with(versions: Vec<BlobVersion>) -> Meta {
        Meta {
            versions,
            ..Meta::default()
        }
    }

    fn retained_numbers(meta: &Meta, blob_ref: &str) -> Vec<u64> {
        let mut numbers: Vec<u64> = meta
            .versions
            .iter()
            .filter(|v| v.blob_ref == blob_ref)
            .map(|v| v.version)
            .collect();
        numbers.sort_unstable();
        numbers
    }

    #[test]
    fn retention_window_vocabulary_is_exactly_the_spec_presets() {
        assert_eq!(
            RetentionWindow::parse_preset("7d"),
            Some(RetentionWindow::Days(7))
        );
        assert_eq!(
            RetentionWindow::parse_preset("30d"),
            Some(RetentionWindow::Days(30))
        );
        assert_eq!(
            RetentionWindow::parse_preset("180d"),
            Some(RetentionWindow::Days(180))
        );
        assert_eq!(
            RetentionWindow::parse_preset("365d"),
            Some(RetentionWindow::Days(365))
        );
        assert_eq!(
            RetentionWindow::parse_preset("10y"),
            Some(RetentionWindow::Days(3_650))
        );
        assert_eq!(
            RetentionWindow::parse_preset("off"),
            Some(RetentionWindow::Off)
        );
        // Case-insensitive, surrounding space tolerated.
        assert_eq!(
            RetentionWindow::parse_preset(" 10Y "),
            Some(RetentionWindow::Days(3_650))
        );
        // Nothing outside the preset vocabulary parses.
        for bad in ["", "7", "1d", "90d", "2y", "never", "365"] {
            assert_eq!(RetentionWindow::parse_preset(bad), None, "{bad}");
        }
        // Labels round-trip the presets.
        for preset in ["7d", "30d", "180d", "365d", "10y", "off"] {
            assert_eq!(RetentionWindow::parse_preset(preset).unwrap().label(), preset);
        }
        assert_eq!(RetentionWindow::Days(7).seconds(), Some(7 * DAY));
        assert_eq!(RetentionWindow::Off.seconds(), None);
    }

    #[test]
    fn retention_profiles_match_the_spec_tiers() {
        // Q-16 Free: up to 10 versions/file, max 7 days.
        assert_eq!(RETENTION_PROFILE_FREE.max_versions, 10);
        assert_eq!(RETENTION_PROFILE_FREE.window, RetentionWindow::Days(7));
        // Q-16 Paid: up to 200 versions/file for up to 10 years.
        assert_eq!(RETENTION_PROFILE_PAID.max_versions, 200);
        assert_eq!(RETENTION_PROFILE_PAID.window, RetentionWindow::Days(3_650));
        // E-13 Business Drive Professional: 365-day retention; the
        // count is not quoted there, so it stays at the paid default.
        assert_eq!(RETENTION_PROFILE_BUSINESS.max_versions, 200);
        assert_eq!(RETENTION_PROFILE_BUSINESS.window, RetentionWindow::Days(365));
        assert_eq!(retention_profile("free"), Some(RETENTION_PROFILE_FREE));
        assert_eq!(retention_profile("Paid"), Some(RETENTION_PROFILE_PAID));
        assert_eq!(
            retention_profile("business"),
            Some(RETENTION_PROFILE_BUSINESS)
        );
        assert_eq!(retention_profile("enterprise"), None);
    }

    #[test]
    fn resolve_retention_policy_defaults_fallbacks_and_adjustability() {
        // No settings at all: the paid profile, 200 versions / 10y.
        assert_eq!(
            resolve_retention_policy(None, None, None),
            RETENTION_PROFILE_PAID
        );
        // Paid is adjustable in both dimensions.
        assert_eq!(
            resolve_retention_policy(Some("paid"), Some("50"), Some("30d")),
            RetentionPolicy {
                max_versions: 50,
                window: RetentionWindow::Days(30),
            }
        );
        // Business keeps the paid count default but takes an adjusted
        // window when one is set.
        assert_eq!(
            resolve_retention_policy(Some("business"), None, None),
            RETENTION_PROFILE_BUSINESS
        );
        assert_eq!(
            resolve_retention_policy(Some("business"), None, Some("off")),
            RetentionPolicy {
                max_versions: 200,
                window: RetentionWindow::Off,
            }
        );
        // Free is NOT adjustable (Q-16): explicit settings are ignored.
        assert_eq!(
            resolve_retention_policy(Some("free"), Some("200"), Some("10y")),
            RETENTION_PROFILE_FREE
        );
        // Invalid values fall back per component, like the count cap
        // always did — an invalid window keeps the profile window, an
        // invalid profile means the paid defaults.
        assert_eq!(
            resolve_retention_policy(Some("paid"), Some("abc"), Some("90d")),
            RETENTION_PROFILE_PAID
        );
        assert_eq!(
            resolve_retention_policy(Some("bogus"), None, None),
            RETENTION_PROFILE_PAID
        );
    }

    #[test]
    fn prune_removes_version_inside_count_but_past_window() {
        // Two versions only — far inside a count cap of 200 — but
        // version 1 is 8 days old under a 7-day window.
        let now = 100 * DAY;
        let mut meta = meta_with(vec![
            version("blob-a", 1, now - 8 * DAY),
            version("blob-a", 2, now),
        ]);
        let policy = RetentionPolicy {
            max_versions: 200,
            window: RetentionWindow::Days(7),
        };
        assert!(prune_versions(&mut meta, &policy, "blob-a", now));
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![2]);
    }

    #[test]
    fn prune_removes_version_inside_window_but_beyond_count() {
        // All three versions are a day old — well inside a 365-day
        // window — but the count cap is 2.
        let now = 100 * DAY;
        let mut meta = meta_with(vec![
            version("blob-a", 1, now - DAY),
            version("blob-a", 2, now - DAY),
            version("blob-a", 3, now - DAY),
        ]);
        let policy = RetentionPolicy {
            max_versions: 2,
            window: RetentionWindow::Days(365),
        };
        assert!(prune_versions(&mut meta, &policy, "blob-a", now));
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![2, 3]);
    }

    #[test]
    fn prune_never_removes_current_and_off_window_keeps_ancient_versions() {
        let now = 10_000 * DAY;
        // A lone current version far past the window is kept.
        let mut meta = meta_with(vec![version("blob-a", 1, now - 9_999 * DAY)]);
        let policy = RetentionPolicy {
            max_versions: 200,
            window: RetentionWindow::Days(7),
        };
        assert!(!prune_versions(&mut meta, &policy, "blob-a", now));
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![1]);

        // With the window off, age alone prunes nothing: an ancient
        // non-current version inside the count cap is kept.
        let mut meta = meta_with(vec![
            version("blob-a", 1, now - 9_999 * DAY),
            version("blob-a", 2, now),
        ]);
        let off = RetentionPolicy {
            max_versions: 200,
            window: RetentionWindow::Off,
        };
        assert!(!prune_versions(&mut meta, &off, "blob-a", now));
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![1, 2]);
    }

    #[test]
    fn append_version_applies_age_pruning_on_write() {
        // A write at `now` prunes a prior version that the window has
        // expired, even when the count cap is nowhere near reached —
        // the write path itself evaluates both limits.
        let now = 100 * DAY;
        let mut meta = meta_with(vec![version("blob-a", 1, now - 8 * DAY)]);
        meta.version_counters.push(VersionCounter {
            blob_ref: "blob-a".to_string(),
            next_version: 2,
        });
        let policy = RetentionPolicy {
            max_versions: 200,
            window: RetentionWindow::Days(7),
        };
        let assigned = append_version(
            &mut meta,
            &policy,
            "blob-a",
            b"new-data",
            "owner-1",
            None,
            now,
        );
        assert_eq!(assigned, 2);
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![2]);
        // The pruned number is reported pruned, not never-existed.
        assert!(matches!(
            version_lookup(&meta, "blob-a", 1),
            VersionLookup::Pruned
        ));
    }

    #[test]
    fn prune_window_boundary_is_inclusive() {
        // Exactly as old as the window: kept ("up to" the window).
        // One second older: pruned.
        let now = 100 * DAY;
        let mut meta = meta_with(vec![
            version("blob-a", 1, now - 7 * DAY - 1),
            version("blob-a", 2, now - 7 * DAY),
            version("blob-a", 3, now),
        ]);
        let policy = RetentionPolicy {
            max_versions: 200,
            window: RetentionWindow::Days(7),
        };
        assert!(prune_versions(&mut meta, &policy, "blob-a", now));
        assert_eq!(retained_numbers(&meta, "blob-a"), vec![2, 3]);
    }
}
