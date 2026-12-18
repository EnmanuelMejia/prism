//! `il-sync-core` — the Interstitium sync-engine core (spec §2.2 rows
//! D-2 / D-3, registers G-D2 / G-D3).
//!
//! Implemented (Prism acceleration lane L-41, 2026-11-17): the pure,
//! I/O-free core both consumers share —
//!
//! - **D-2 (desktop sync, G-D2)** — the local change journal, the
//!   version-vector causality model, the deterministic conflict model,
//!   the sync-session delta / ingest math, and the placeholder / pin
//!   state machine the Windows Cloud Files / macOS File Provider
//!   placeholder layer will drive.
//! - **D-3 (mobile backup, G-D3)** — the same journal and session math
//!   are the shared sync/backup core the mobile app reaches via UniFFI;
//!   an original-quality camera upload queue is a sequence of journaled
//!   `Create` / content `Update` ops in this model, not a second engine.
//!
//! Vocabulary alignment: node identifiers are `il-drive-core`'s
//! [`NodeId`] — this crate does not fork the Drive metadata model
//! (G-D1). Journal ops mirror that model's mutations (`parent` for
//! moves, `name` for renames, `trashed` for trash/restore, permanent
//! delete), and update field names use its field vocabulary
//! (`"content"` / `"blob_ref"`, `"size_bytes"`, `"name"`, …).
//! [`JournalEntry::payload_hash`] is an opaque caller-supplied hash
//! string: the engine journals metadata ops, never blob bytes. Where
//! D-11 / G-D5 applies, the payload a consumer transfers is the
//! `il-drive-e2ee` sealed blob and this hash is taken over that
//! ciphertext — this crate neither seals nor opens payloads.
//!
//! No transport, no storage, no network and no clock live here: a
//! consumer (desktop client, mobile core, service) owns Garage S3 /
//! HTTP transfer, persists the journal and the conflict records this
//! crate produces, and stamps `at` (unix seconds) at its edge.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use il_drive_core::NodeId;

/// A sync participant: one device / client install of one account.
pub type DeviceId = String;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    #[error("duplicate journal seq {seq} for device {device_id}")]
    DuplicateSeq { device_id: DeviceId, seq: u64 },
    #[error("journal seq gap for device {device_id}: expected {expected}, got {got}")]
    SeqGap {
        device_id: DeviceId,
        expected: u64,
        got: u64,
    },
    #[error("illegal sync-state transition: {from:?} -> {to:?}")]
    IllegalTransition {
        from: FileSyncState,
        to: FileSyncState,
    },
    #[error("pinned node {node_id:?} cannot be evicted; unpin it first")]
    PinnedCannotBeEvicted { node_id: NodeId },
}

pub type Result<T> = std::result::Result<T, SyncError>;

// ---------------------------------------------------------------------------
// Version vectors + causality
// ---------------------------------------------------------------------------

/// How one version vector stands relative to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorRelation {
    /// Componentwise equal.
    Equal,
    /// `self` is componentwise `<=` the other and not equal: everything
    /// `self` knows happened-before the other.
    Before,
    /// The other happens-before `self`.
    After,
    /// Neither dominates: the two histories have diverged.
    Concurrent,
}

/// A version vector: device id -> highest journal seq known from that
/// device. The causality currency of the whole engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionVector {
    map: BTreeMap<DeviceId, u64>,
}

impl VersionVector {
    pub fn new() -> VersionVector {
        VersionVector::default()
    }

    pub fn from_pairs(pairs: &[(&str, u64)]) -> VersionVector {
        let mut v = VersionVector::new();
        for (device, seq) in pairs {
            v.observe(device, *seq);
        }
        v
    }

    /// Highest seq known from `device` (0 = nothing known).
    pub fn get(&self, device: &str) -> u64 {
        self.map.get(device).copied().unwrap_or(0)
    }

    /// Record that `device` has reached at least `seq`. Monotonic: a
    /// lower observation never moves the vector backwards.
    pub fn observe(&mut self, device: &str, seq: u64) {
        let slot = self.map.entry(device.to_string()).or_insert(0);
        *slot = (*slot).max(seq);
    }

    /// Componentwise maximum of two vectors — the vector of a replica
    /// that has ingested both histories.
    pub fn merge(&self, other: &VersionVector) -> VersionVector {
        let mut out = self.clone();
        for (device, seq) in &other.map {
            out.observe(device, *seq);
        }
        out
    }

    /// Componentwise `<=`.
    pub fn le(&self, other: &VersionVector) -> bool {
        self.map
            .iter()
            .all(|(device, seq)| *seq <= other.get(device))
    }

    pub fn compare(&self, other: &VersionVector) -> VectorRelation {
        match (self.le(other), other.le(self)) {
            (true, true) => VectorRelation::Equal,
            (true, false) => VectorRelation::Before,
            (false, true) => VectorRelation::After,
            (false, false) => VectorRelation::Concurrent,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.map.values().all(|seq| *seq == 0)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&DeviceId, &u64)> {
        self.map.iter()
    }
}

// ---------------------------------------------------------------------------
// Change journal
// ---------------------------------------------------------------------------

/// One journaled metadata operation. Field names inside
/// [`SyncOp::Update`] use the `il-drive-core` node vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SyncOp {
    Create,
    Update { fields: BTreeSet<String> },
    Move { to_parent: Option<NodeId> },
    Rename { to: String },
    Trash,
    Restore,
    Delete,
}

impl SyncOp {
    /// The node fields this op touches, for conflict overlap. Names
    /// mirror `il-drive-core::Node`'s fields plus the synthetic
    /// `"existence"` / `"content"` axes.
    pub fn touched_fields(&self) -> BTreeSet<String> {
        let names: &[&str] = match self {
            SyncOp::Create => &["existence", "name", "parent", "content"],
            SyncOp::Update { .. } => &[],
            SyncOp::Move { .. } => &["parent"],
            SyncOp::Rename { .. } => &["name"],
            SyncOp::Trash => &["trashed"],
            SyncOp::Restore => &["trashed"],
            SyncOp::Delete => &["existence", "trashed"],
        };
        if let SyncOp::Update { fields } = self {
            return fields.clone();
        }
        names.iter().map(|s| s.to_string()).collect()
    }

    /// Delete-like ops: permanent `Delete`, and `Trash` (Drive's
    /// soft-delete, D-14). Either racing an edit is a manual conflict.
    pub fn is_delete_like(&self) -> bool {
        matches!(self, SyncOp::Delete | SyncOp::Trash)
    }

    pub fn is_edit_like(&self) -> bool {
        matches!(
            self,
            SyncOp::Update { .. } | SyncOp::Rename { .. } | SyncOp::Move { .. }
        )
    }
}

/// One entry in a device's change journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Per-device monotonic sequence, starting at 1, no gaps.
    pub seq: u64,
    pub device_id: DeviceId,
    /// Lamport clock value at authoring time. The deterministic
    /// tiebreak currency for last-writer-wins (see [`resolve_conflict`]).
    pub lamport: u64,
    /// The author's version vector *after* applying this entry: it
    /// contains `(device_id, seq)` for this entry itself, so entry A
    /// happens-before entry B iff B's stamp records A's seq under A's
    /// device.
    pub vector: VersionVector,
    pub node_id: NodeId,
    pub op: SyncOp,
    /// Opaque hash of the payload this op refers to (over the sealed
    /// blob where E2EE applies). The journal carries no blob bytes.
    pub payload_hash: String,
    /// Unix seconds, stamped by the authoring consumer.
    pub at: i64,
}

impl JournalEntry {
    /// True iff this entry causally precedes `other`: `other`'s stamp
    /// records this entry, and they are not the same entry.
    pub fn happens_before(&self, other: &JournalEntry) -> bool {
        !(self.device_id == other.device_id && self.seq == other.seq)
            && other.vector.get(&self.device_id) >= self.seq
            && self.seq > 0
    }

    pub fn concurrent_with(&self, other: &JournalEntry) -> bool {
        !(self.device_id == other.device_id && self.seq == other.seq)
            && !self.happens_before(other)
            && !other.happens_before(self)
    }
}

/// A replica's change journal: entries from every device it has
/// ingested, keyed by `(device_id, seq)`, with per-device contiguity
/// enforced on both local append and peer ingest — a duplicate seq is
/// [`SyncError::DuplicateSeq`] and a skipped seq is
/// [`SyncError::SeqGap`], never a silent hole a later delta would hide.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    entries: BTreeMap<(DeviceId, u64), JournalEntry>,
    vector: VersionVector,
}

impl Journal {
    pub fn new() -> Journal {
        Journal::default()
    }

    pub fn vector(&self) -> VersionVector {
        self.vector.clone()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn check_next(&self, entry: &JournalEntry) -> Result<()> {
        let known = self.vector.get(&entry.device_id);
        if entry.seq <= known {
            return Err(SyncError::DuplicateSeq {
                device_id: entry.device_id.clone(),
                seq: entry.seq,
            });
        }
        if entry.seq != known + 1 {
            return Err(SyncError::SeqGap {
                device_id: entry.device_id.clone(),
                expected: known + 1,
                got: entry.seq,
            });
        }
        Ok(())
    }

    fn insert_checked(&mut self, entry: JournalEntry) -> Result<()> {
        self.check_next(&entry)?;
        // The journal vector is derived from *stored* entries only:
        // an entry's stamp may name other devices' seqs this replica
        // has not ingested yet, and claiming them would make their
        // later arrival look like a duplicate.
        self.vector.observe(&entry.device_id, entry.seq);
        self.entries
            .insert((entry.device_id.clone(), entry.seq), entry);
        Ok(())
    }

    /// Append an entry authored by the local device. The caller authors
    /// `seq = journal.vector().get(device) + 1`; anything else is the
    /// typed duplicate / gap error.
    pub fn append_local(&mut self, entry: JournalEntry) -> Result<()> {
        self.insert_checked(entry)
    }

    /// Ingest one entry received from a peer, under the same
    /// contiguity rules as a local append.
    pub fn ingest(&mut self, entry: JournalEntry) -> Result<()> {
        self.insert_checked(entry)
    }

    /// Ingest a batch atomically: entries are ordered by
    /// `(device_id, seq)` and the whole batch is validated against the
    /// current vector before any of it lands, so a gapped or duplicate
    /// batch changes nothing.
    pub fn ingest_batch(&mut self, batch: &[JournalEntry]) -> Result<()> {
        let mut ordered: Vec<&JournalEntry> = batch.iter().collect();
        ordered.sort_by(|a, b| (&a.device_id, a.seq).cmp(&(&b.device_id, b.seq)));
        let mut simulated = self.vector.clone();
        for entry in &ordered {
            let known = simulated.get(&entry.device_id);
            if entry.seq <= known {
                return Err(SyncError::DuplicateSeq {
                    device_id: entry.device_id.clone(),
                    seq: entry.seq,
                });
            }
            if entry.seq != known + 1 {
                return Err(SyncError::SeqGap {
                    device_id: entry.device_id.clone(),
                    expected: known + 1,
                    got: entry.seq,
                });
            }
            simulated.observe(&entry.device_id, entry.seq);
        }
        for entry in ordered {
            // Validated above against the simulated vector.
            self.vector.observe(&entry.device_id, entry.seq);
            self.entries
                .insert((entry.device_id.clone(), entry.seq), entry.clone());
        }
        Ok(())
    }

    /// All entries in deterministic causal display order:
    /// `(lamport, device_id, seq)`.
    pub fn entries(&self) -> Vec<&JournalEntry> {
        let mut out: Vec<&JournalEntry> = self.entries.values().collect();
        out.sort_by(|a, b| (a.lamport, &a.device_id, a.seq).cmp(&(b.lamport, &b.device_id, b.seq)));
        out
    }

    pub fn entries_for(&self, node_id: &NodeId) -> Vec<&JournalEntry> {
        self.entries()
            .into_iter()
            .filter(|e| &e.node_id == node_id)
            .collect()
    }

    /// The entries a peer holding `peer_vector` lacks from this journal.
    pub fn delta_for(&self, peer_vector: &VersionVector) -> Vec<JournalEntry> {
        let all: Vec<JournalEntry> = self.entries.values().cloned().collect();
        delta_entries(&all, peer_vector)
    }
}

// ---------------------------------------------------------------------------
// Sync-session math (pure functions over journal slices + vectors)
// ---------------------------------------------------------------------------

/// An inclusive seq range to request from a peer for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRange {
    pub device_id: DeviceId,
    pub from_seq: u64,
    pub to_seq: u64,
}

/// The exact entries in `entries` that a holder of `peer_vector`
/// lacks: every entry whose seq exceeds the peer's known seq for its
/// device. Sorted by `(device_id, seq)` so the result is an exact,
/// comparable value, not an iteration-order accident.
pub fn delta_entries(entries: &[JournalEntry], peer_vector: &VersionVector) -> Vec<JournalEntry> {
    let mut out: Vec<JournalEntry> = entries
        .iter()
        .filter(|e| e.seq > peer_vector.get(&e.device_id))
        .cloned()
        .collect();
    out.sort_by(|a, b| (&a.device_id, a.seq).cmp(&(&b.device_id, b.seq)));
    out
}

/// The exact ingest plan for a replica at `local_vector` facing a peer
/// at `remote_vector`: one inclusive range per device the peer is
/// ahead on. Devices the peer is behind or level on produce no range.
pub fn ingest_plan(
    local_vector: &VersionVector,
    remote_vector: &VersionVector,
) -> Vec<RequestRange> {
    let mut out = Vec::new();
    for (device, remote_seq) in remote_vector.iter() {
        let local_seq = local_vector.get(device);
        if *remote_seq > local_seq {
            out.push(RequestRange {
                device_id: device.clone(),
                from_seq: local_seq + 1,
                to_seq: *remote_seq,
            });
        }
    }
    out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    out
}

/// Both directions of one sync session, computed together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSessionPlan {
    /// Entries to send to the peer (what it lacks from us).
    pub send: Vec<JournalEntry>,
    /// Ranges to request from the peer (what we lack from it).
    pub request: Vec<RequestRange>,
}

pub fn session_plan(
    local_entries: &[JournalEntry],
    local_vector: &VersionVector,
    remote_vector: &VersionVector,
) -> SyncSessionPlan {
    SyncSessionPlan {
        send: delta_entries(local_entries, remote_vector),
        request: ingest_plan(local_vector, remote_vector),
    }
}

// ---------------------------------------------------------------------------
// Conflicts: detection + resolution policy as data
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    Rename,
    Move,
    ContentUpdate,
    OverlappingUpdate,
    CreateCreate,
    DeleteVsEdit,
}

/// Resolution policy, carried as data on every [`Conflict`] so a
/// service surfaces *which* rule fired instead of hiding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionPolicy {
    /// Higher `(lamport, device_id, seq)` wins — deterministic on every
    /// replica, with `device_id` the named tiebreak at equal lamport.
    LastWriterWins,
    /// Both versions survive: the local entry keeps the node id and the
    /// remote entry is re-homed to a derived conflict-copy node id.
    KeepBoth,
    /// No automatic winner. A human (or a service policy above this
    /// core) decides; the conflict record is the deliverable.
    Manual,
}

/// A detected conflict. This is DATA: consumers persist it and surface
/// it (a conflict list, a conflict-copy file, a manual queue). It is
/// never silently dropped by detection or by resolution — see
/// [`ConflictLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub node_id: NodeId,
    pub local: JournalEntry,
    pub remote: JournalEntry,
    pub kind: ConflictKind,
    pub policy: ResolutionPolicy,
}

/// Detect a conflict between two entries for the same node. Returns
/// `None` when the nodes differ, the entries are the same entry, one
/// happens-before the other (an ordinary fast-forward), or the
/// concurrent entries touch disjoint fields (both can apply).
pub fn detect_conflict(local: &JournalEntry, remote: &JournalEntry) -> Option<Conflict> {
    if local.node_id != remote.node_id {
        return None;
    }
    if !local.concurrent_with(remote) {
        return None;
    }
    let (kind, policy) = classify(local, remote)?;
    Some(Conflict {
        node_id: local.node_id.clone(),
        local: local.clone(),
        remote: remote.clone(),
        kind,
        policy,
    })
}

fn classify(
    local: &JournalEntry,
    remote: &JournalEntry,
) -> Option<(ConflictKind, ResolutionPolicy)> {
    // Deletes racing edits are manual regardless of field overlap:
    // resurrecting or discarding content is never an automatic call.
    let delete_vs_edit = (local.op.is_delete_like() && remote.op.is_edit_like())
        || (remote.op.is_delete_like() && local.op.is_edit_like())
        || (local.op.is_delete_like() != remote.op.is_delete_like()
            && (matches!(local.op, SyncOp::Delete) || matches!(remote.op, SyncOp::Delete)));
    if delete_vs_edit {
        return Some((ConflictKind::DeleteVsEdit, ResolutionPolicy::Manual));
    }
    if matches!(local.op, SyncOp::Create) && matches!(remote.op, SyncOp::Create) {
        return Some((ConflictKind::CreateCreate, ResolutionPolicy::KeepBoth));
    }
    let overlap: BTreeSet<String> = local
        .op
        .touched_fields()
        .intersection(&remote.op.touched_fields())
        .cloned()
        .collect();
    if overlap.is_empty() {
        return None;
    }
    match (&local.op, &remote.op) {
        (SyncOp::Rename { .. }, SyncOp::Rename { .. }) => {
            Some((ConflictKind::Rename, ResolutionPolicy::LastWriterWins))
        }
        (SyncOp::Move { .. }, SyncOp::Move { .. }) => {
            Some((ConflictKind::Move, ResolutionPolicy::LastWriterWins))
        }
        (SyncOp::Update { .. }, SyncOp::Update { .. }) => {
            if overlap.contains("content") || overlap.contains("blob_ref") {
                Some((ConflictKind::ContentUpdate, ResolutionPolicy::KeepBoth))
            } else {
                Some((
                    ConflictKind::OverlappingUpdate,
                    ResolutionPolicy::LastWriterWins,
                ))
            }
        }
        _ => {
            if overlap.contains("content") || overlap.contains("blob_ref") {
                Some((ConflictKind::ContentUpdate, ResolutionPolicy::KeepBoth))
            } else {
                Some((
                    ConflictKind::OverlappingUpdate,
                    ResolutionPolicy::LastWriterWins,
                ))
            }
        }
    }
}

/// The outcome of resolving one conflict. `conflict` is carried
/// through verbatim so the caller persists the record alongside the
/// outcome — resolution never consumes the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub conflict: Conflict,
    /// The winning entry under the policy; `None` under `Manual`
    /// (nothing auto-applies) — under `KeepBoth` this is the local
    /// entry, which keeps the original node id.
    pub winner: Option<JournalEntry>,
    /// Set only under `KeepBoth`: the deterministic node id the losing
    /// (remote) version is re-homed to as a conflict copy.
    pub conflict_copy_id: Option<NodeId>,
    pub requires_manual: bool,
}

/// The conflict-copy node id derivation for `KeepBoth`: deterministic
/// in the node id and the losing entry's identity, so every replica
/// derives the same copy id for the same conflict.
pub fn conflict_copy_id(node_id: &NodeId, losing: &JournalEntry) -> NodeId {
    NodeId(format!(
        "{}#conflict-{}-{}",
        node_id.as_str(),
        losing.device_id,
        losing.seq
    ))
}

fn lww_winner<'a>(a: &'a JournalEntry, b: &'a JournalEntry) -> &'a JournalEntry {
    // (lamport, device_id, seq): lamport first, device_id the
    // deterministic tiebreak, seq the final distinguisher.
    if (a.lamport, &a.device_id, a.seq) >= (b.lamport, &b.device_id, b.seq) {
        a
    } else {
        b
    }
}

/// Resolve a detected conflict under its carried policy. Pure: the
/// same conflict resolves identically on every replica.
pub fn resolve_conflict(conflict: Conflict) -> Resolution {
    match conflict.policy {
        ResolutionPolicy::LastWriterWins => {
            let winner = lww_winner(&conflict.local, &conflict.remote).clone();
            Resolution {
                conflict,
                winner: Some(winner),
                conflict_copy_id: None,
                requires_manual: false,
            }
        }
        ResolutionPolicy::KeepBoth => {
            let copy = conflict_copy_id(&conflict.node_id, &conflict.remote);
            Resolution {
                winner: Some(conflict.local.clone()),
                conflict,
                conflict_copy_id: Some(copy),
                requires_manual: false,
            }
        }
        ResolutionPolicy::Manual => Resolution {
            conflict,
            winner: None,
            conflict_copy_id: None,
            requires_manual: true,
        },
    }
}

/// An append-only store of conflict records — the persistence-facing
/// shape a service writes out. Resolving a conflict records it here;
/// nothing in this type removes a record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictLog {
    conflicts: Vec<Conflict>,
}

impl ConflictLog {
    pub fn new() -> ConflictLog {
        ConflictLog::default()
    }

    pub fn record(&mut self, conflict: Conflict) {
        self.conflicts.push(conflict);
    }

    /// Record the conflict carried by a resolution — the normal path:
    /// resolve, then persist the record the resolution hands back.
    pub fn record_resolution(&mut self, resolution: &Resolution) {
        self.conflicts.push(resolution.conflict.clone());
    }

    pub fn all(&self) -> &[Conflict] {
        &self.conflicts
    }

    pub fn for_node(&self, node_id: &NodeId) -> Vec<&Conflict> {
        self.conflicts
            .iter()
            .filter(|c| &c.node_id == node_id)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.conflicts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conflicts.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Placeholder / pin state machine (the G-D2 / G-D3 consumer surface)
// ---------------------------------------------------------------------------

/// Local materialisation state of one node on one device. `Placeholder`
/// is metadata-only (on-demand); `Pinned` is materialised and immune
/// to eviction; `Evicted` was materialised and has been dropped back
/// to a placeholder-class stub by the space manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSyncState {
    Placeholder,
    Pinned,
    Downloading,
    Synced,
    Evicted,
    Error,
}

impl FileSyncState {
    /// The legal-transition table. Notably: `Placeholder -> Synced` is
    /// absent (content must pass through `Downloading`), and no state
    /// transitions to itself.
    pub fn can_transition(self, to: FileSyncState) -> bool {
        use FileSyncState::*;
        matches!(
            (self, to),
            (Placeholder, Downloading)
                | (Placeholder, Error)
                | (Downloading, Synced)
                | (Downloading, Pinned)
                | (Downloading, Placeholder)
                | (Downloading, Error)
                | (Synced, Pinned)
                | (Synced, Evicted)
                | (Synced, Downloading)
                | (Synced, Error)
                | (Pinned, Synced)
                | (Pinned, Downloading)
                | (Pinned, Error)
                | (Evicted, Placeholder)
                | (Evicted, Downloading)
                | (Evicted, Error)
                | (Error, Placeholder)
                | (Error, Downloading)
        )
    }
}

/// One node's placeholder/pin state on one device, with the legal
/// table enforced on every move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSyncState {
    pub node_id: NodeId,
    pub state: FileSyncState,
}

impl NodeSyncState {
    /// A newly discovered node starts as a placeholder.
    pub fn new(node_id: NodeId) -> NodeSyncState {
        NodeSyncState {
            node_id,
            state: FileSyncState::Placeholder,
        }
    }

    pub fn transition(&mut self, to: FileSyncState) -> Result<()> {
        if self.state == FileSyncState::Pinned && to == FileSyncState::Evicted {
            return Err(SyncError::PinnedCannotBeEvicted {
                node_id: self.node_id.clone(),
            });
        }
        if !self.state.can_transition(to) {
            return Err(SyncError::IllegalTransition {
                from: self.state,
                to,
            });
        }
        self.state = to;
        Ok(())
    }

    pub fn begin_download(&mut self) -> Result<()> {
        self.transition(FileSyncState::Downloading)
    }

    pub fn complete_download(&mut self) -> Result<()> {
        self.transition(FileSyncState::Synced)
    }

    pub fn pin(&mut self) -> Result<()> {
        self.transition(FileSyncState::Pinned)
    }

    /// Unpin: a pinned node returns to ordinary synced status, after
    /// which eviction becomes legal again.
    pub fn unpin(&mut self) -> Result<()> {
        self.transition(FileSyncState::Synced)
    }

    pub fn evict(&mut self) -> Result<()> {
        self.transition(FileSyncState::Evicted)
    }

    pub fn fail(&mut self) -> Result<()> {
        self.transition(FileSyncState::Error)
    }

    pub fn is_pinned(&self) -> bool {
        self.state == FileSyncState::Pinned
    }

    /// True when the node's bytes are present locally.
    pub fn is_materialised(&self) -> bool {
        matches!(
            self.state,
            FileSyncState::Pinned | FileSyncState::Synced | FileSyncState::Downloading
        )
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        device: &str,
        seq: u64,
        lamport: u64,
        stamp: &[(&str, u64)],
        node: &str,
        op: SyncOp,
    ) -> JournalEntry {
        JournalEntry {
            seq,
            device_id: device.to_string(),
            lamport,
            vector: VersionVector::from_pairs(stamp),
            node_id: NodeId(node.to_string()),
            op,
            payload_hash: format!("hash-{device}-{seq}"),
            at: 1_700_000_000 + lamport as i64,
        }
    }

    fn fields(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn journal_append_monotonic_and_ingest_rejects_gaps() {
        let mut j = Journal::new();
        let a1 = entry("alice-dev", 1, 1, &[("alice-dev", 1)], "n1", SyncOp::Create);
        let a2 = entry(
            "alice-dev",
            2,
            2,
            &[("alice-dev", 2)],
            "n1",
            SyncOp::Rename { to: "b.txt".into() },
        );
        j.append_local(a1.clone()).unwrap();
        j.append_local(a2.clone()).unwrap();
        assert_eq!(j.len(), 2);
        assert_eq!(j.vector().get("alice-dev"), 2);

        // Duplicate seq (re-append, or re-ingest of a known entry).
        assert_eq!(
            j.append_local(a2.clone()),
            Err(SyncError::DuplicateSeq {
                device_id: "alice-dev".into(),
                seq: 2
            })
        );
        assert_eq!(
            j.ingest(a1),
            Err(SyncError::DuplicateSeq {
                device_id: "alice-dev".into(),
                seq: 1
            })
        );

        // Gap on local append: seq 4 before seq 3.
        let a4 = entry("alice-dev", 4, 4, &[("alice-dev", 4)], "n1", SyncOp::Trash);
        assert_eq!(
            j.append_local(a4),
            Err(SyncError::SeqGap {
                device_id: "alice-dev".into(),
                expected: 3,
                got: 4
            })
        );

        // Gap on peer ingest: a new device must start at seq 1.
        let b2 = entry("bob-dev", 2, 3, &[("bob-dev", 2)], "n2", SyncOp::Create);
        assert_eq!(
            j.ingest(b2),
            Err(SyncError::SeqGap {
                device_id: "bob-dev".into(),
                expected: 1,
                got: 2
            })
        );
        let b1 = entry("bob-dev", 1, 3, &[("bob-dev", 1)], "n2", SyncOp::Create);
        j.ingest(b1).unwrap();
        assert_eq!(j.vector().get("bob-dev"), 1);

        // A gapped batch is atomic: nothing lands.
        let c2 = entry("carol-dev", 2, 5, &[("carol-dev", 2)], "n3", SyncOp::Create);
        assert!(j.ingest_batch(&[c2]).is_err());
        assert_eq!(j.vector().get("carol-dev"), 0);
        let c1 = entry("carol-dev", 1, 5, &[("carol-dev", 1)], "n3", SyncOp::Create);
        let c2 = entry("carol-dev", 2, 6, &[("carol-dev", 2)], "n3", SyncOp::Trash);
        j.ingest_batch(&[c2, c1]).unwrap(); // unordered input is ordered internally
        assert_eq!(j.vector().get("carol-dev"), 2);
    }

    #[test]
    fn vector_compare_happens_before_and_concurrent() {
        let v1 = VersionVector::from_pairs(&[("alice-dev", 1)]);
        let v2 = VersionVector::from_pairs(&[("alice-dev", 2), ("bob-dev", 1)]);
        let v3 = VersionVector::from_pairs(&[("bob-dev", 1)]);
        assert_eq!(v1.compare(&v2), VectorRelation::Before);
        assert_eq!(v2.compare(&v1), VectorRelation::After);
        assert_eq!(v1.compare(&v1), VectorRelation::Equal);
        assert_eq!(v1.compare(&v3), VectorRelation::Concurrent);
        assert_eq!(v2.merge(&v3).get("bob-dev"), 1);
        assert_eq!(v1.merge(&v3).compare(&v2), VectorRelation::Before);

        // Entry-level causality follows the stamps.
        let e1 = entry("alice-dev", 1, 1, &[("alice-dev", 1)], "n1", SyncOp::Create);
        let e2 = entry(
            "bob-dev",
            1,
            2,
            &[("alice-dev", 1), ("bob-dev", 1)],
            "n1",
            SyncOp::Rename { to: "x".into() },
        );
        let e3 = entry("carol-dev", 1, 2, &[("carol-dev", 1)], "n1", SyncOp::Create);
        assert!(e1.happens_before(&e2));
        assert!(!e2.happens_before(&e1));
        assert!(e1.concurrent_with(&e3));
        assert!(!e1.concurrent_with(&e1.clone()));
    }

    #[test]
    fn concurrent_rename_conflict_lww_deterministic() {
        // Same lamport on both sides: device_id is the tiebreak, so
        // bob-dev wins regardless of which side is called "local".
        let local = entry(
            "alice-dev",
            1,
            5,
            &[("alice-dev", 1)],
            "n1",
            SyncOp::Rename { to: "a.txt".into() },
        );
        let remote = entry(
            "bob-dev",
            1,
            5,
            &[("bob-dev", 1)],
            "n1",
            SyncOp::Rename { to: "b.txt".into() },
        );
        let conflict = detect_conflict(&local, &remote).expect("concurrent renames conflict");
        assert_eq!(conflict.kind, ConflictKind::Rename);
        assert_eq!(conflict.policy, ResolutionPolicy::LastWriterWins);
        let resolution = resolve_conflict(conflict);
        assert_eq!(resolution.winner.as_ref().unwrap().device_id, "bob-dev");
        assert!(!resolution.requires_manual);

        let swapped = detect_conflict(&remote, &local).unwrap();
        let swapped_resolution = resolve_conflict(swapped);
        assert_eq!(
            swapped_resolution.winner.as_ref().unwrap().device_id,
            "bob-dev",
            "LWW outcome must not depend on local/remote labelling"
        );

        // A causally-later rename is a fast-forward, not a conflict.
        let later = entry(
            "alice-dev",
            2,
            6,
            &[("alice-dev", 2), ("bob-dev", 1)],
            "n1",
            SyncOp::Rename { to: "c.txt".into() },
        );
        assert!(detect_conflict(&remote, &later).is_none());
        // Disjoint concurrent fields do not conflict either.
        let move_op = entry(
            "carol-dev",
            1,
            5,
            &[("carol-dev", 1)],
            "n1",
            SyncOp::Move { to_parent: None },
        );
        assert!(detect_conflict(&local, &move_op).is_none());
    }

    #[test]
    fn delete_vs_edit_is_manual_conflict() {
        let delete = entry("alice-dev", 1, 4, &[("alice-dev", 1)], "n1", SyncOp::Delete);
        let edit = entry(
            "bob-dev",
            1,
            4,
            &[("bob-dev", 1)],
            "n1",
            SyncOp::Update {
                fields: fields(&["content"]),
            },
        );
        let conflict = detect_conflict(&delete, &edit).expect("delete vs edit must conflict");
        assert_eq!(conflict.kind, ConflictKind::DeleteVsEdit);
        assert_eq!(conflict.policy, ResolutionPolicy::Manual);
        let resolution = resolve_conflict(conflict);
        assert!(
            resolution.winner.is_none(),
            "manual conflicts auto-apply nothing"
        );
        assert!(resolution.requires_manual);

        // Trash (soft-delete) racing a rename is the same class.
        let trash = entry("alice-dev", 1, 4, &[("alice-dev", 1)], "n1", SyncOp::Trash);
        let rename = entry(
            "bob-dev",
            1,
            4,
            &[("bob-dev", 1)],
            "n1",
            SyncOp::Rename { to: "z".into() },
        );
        assert_eq!(
            detect_conflict(&trash, &rename).unwrap().policy,
            ResolutionPolicy::Manual
        );
    }

    #[test]
    fn delta_computation_exact_for_overlap_cases() {
        let a1 = entry("alice-dev", 1, 1, &[("alice-dev", 1)], "n1", SyncOp::Create);
        let a2 = entry("alice-dev", 2, 2, &[("alice-dev", 2)], "n1", SyncOp::Trash);
        let b1 = entry("bob-dev", 1, 1, &[("bob-dev", 1)], "n2", SyncOp::Create);
        let b2 = entry(
            "bob-dev",
            2,
            3,
            &[("bob-dev", 2)],
            "n2",
            SyncOp::Rename { to: "q".into() },
        );
        let all = vec![a1.clone(), a2.clone(), b1.clone(), b2.clone()];
        let full = VersionVector::from_pairs(&[("alice-dev", 2), ("bob-dev", 2)]);

        // Empty case: a peer that knows nothing lacks everything; a
        // session between two empty replicas is a no-op.
        assert_eq!(delta_entries(&all, &VersionVector::new()), all);
        let empty_plan = session_plan(&[], &VersionVector::new(), &VersionVector::new());
        assert!(empty_plan.send.is_empty() && empty_plan.request.is_empty());

        // Complete case: a peer at the full vector lacks nothing, and
        // equal vectors produce no ingest ranges.
        assert!(delta_entries(&all, &full).is_empty());
        assert!(ingest_plan(&full, &full).is_empty());

        // Partial overlap: exactly the entries past the peer's vector.
        let partial = VersionVector::from_pairs(&[("alice-dev", 1), ("bob-dev", 2)]);
        assert_eq!(delta_entries(&all, &partial), vec![a2.clone()]);
        let plan = session_plan(&all, &partial, &full);
        assert!(plan.send.is_empty(), "the full-vector peer lacks nothing");
        assert_eq!(
            plan.request,
            vec![RequestRange {
                device_id: "alice-dev".into(),
                from_seq: 2,
                to_seq: 2
            }]
        );

        // Ingest ranges cover brand-new devices from seq 1.
        let ahead =
            VersionVector::from_pairs(&[("alice-dev", 3), ("bob-dev", 2), ("carol-dev", 1)]);
        assert_eq!(
            ingest_plan(&full, &ahead),
            vec![
                RequestRange {
                    device_id: "alice-dev".into(),
                    from_seq: 3,
                    to_seq: 3
                },
                RequestRange {
                    device_id: "carol-dev".into(),
                    from_seq: 1,
                    to_seq: 1
                },
            ]
        );

        // The Journal wrapper agrees with the free function.
        let mut j = Journal::new();
        j.ingest_batch(&all).unwrap();
        assert_eq!(j.delta_for(&partial).len(), 1);
        assert_eq!(j.vector(), full);
    }

    #[test]
    fn placeholder_state_machine_legal_and_illegal_transitions() {
        let mut s = NodeSyncState::new(NodeId("n1".into()));
        assert_eq!(s.state, FileSyncState::Placeholder);

        // Placeholder -> Synced directly is illegal: no bytes were
        // ever downloaded. The state is unchanged by the refusal.
        assert_eq!(
            s.transition(FileSyncState::Synced),
            Err(SyncError::IllegalTransition {
                from: FileSyncState::Placeholder,
                to: FileSyncState::Synced
            })
        );
        assert_eq!(
            s.transition(FileSyncState::Pinned),
            Err(SyncError::IllegalTransition {
                from: FileSyncState::Placeholder,
                to: FileSyncState::Pinned
            })
        );
        assert_eq!(s.state, FileSyncState::Placeholder);

        // The full legal life cycle.
        s.begin_download().unwrap();
        assert_eq!(s.state, FileSyncState::Downloading);
        assert_eq!(
            s.transition(FileSyncState::Evicted),
            Err(SyncError::IllegalTransition {
                from: FileSyncState::Downloading,
                to: FileSyncState::Evicted
            })
        );
        s.complete_download().unwrap();
        s.pin().unwrap();
        s.unpin().unwrap();
        assert_eq!(s.state, FileSyncState::Synced);
        s.evict().unwrap();
        assert_eq!(s.state, FileSyncState::Evicted);
        s.transition(FileSyncState::Placeholder).unwrap();

        // Failure + retry path.
        s.begin_download().unwrap();
        s.fail().unwrap();
        assert_eq!(s.state, FileSyncState::Error);
        s.begin_download().unwrap();
        s.complete_download().unwrap();
        assert!(s.is_materialised());
    }

    #[test]
    fn pinned_cannot_be_evicted() {
        let mut s = NodeSyncState::new(NodeId("n9".into()));
        s.begin_download().unwrap();
        s.pin().unwrap(); // Downloading -> Pinned: download finished under a pin
        assert!(s.is_pinned());
        assert_eq!(
            s.evict(),
            Err(SyncError::PinnedCannotBeEvicted {
                node_id: NodeId("n9".into())
            })
        );
        assert_eq!(
            s.state,
            FileSyncState::Pinned,
            "refusal leaves the pin in place"
        );
        // Unpinning first makes eviction legal again.
        s.unpin().unwrap();
        s.evict().unwrap();
        assert_eq!(s.state, FileSyncState::Evicted);
    }

    #[test]
    fn conflict_records_are_data_not_dropped() {
        let local = entry(
            "alice-dev",
            1,
            5,
            &[("alice-dev", 1)],
            "n1",
            SyncOp::Rename { to: "a.txt".into() },
        );
        let remote = entry(
            "bob-dev",
            1,
            6,
            &[("bob-dev", 1)],
            "n1",
            SyncOp::Rename { to: "b.txt".into() },
        );
        let conflict = detect_conflict(&local, &remote).unwrap();
        let resolution = resolve_conflict(conflict.clone());
        assert!(resolution.winner.is_some());

        // Resolution hands the record back; the log persists it, and
        // it stays queryable after resolution — by node, in full.
        let mut log = ConflictLog::new();
        log.record_resolution(&resolution);
        assert_eq!(log.len(), 1);
        assert_eq!(log.all()[0], conflict);
        let for_node = log.for_node(&NodeId("n1".into()));
        assert_eq!(for_node.len(), 1);
        assert_eq!(for_node[0].kind, ConflictKind::Rename);
        assert_eq!(for_node[0].local, local);
        assert_eq!(for_node[0].remote, remote);
        assert!(log.for_node(&NodeId("other".into())).is_empty());

        // Manual conflicts are recorded the same way — arguably the
        // ones that matter most, since nothing auto-resolves them.
        let delete = entry("alice-dev", 1, 4, &[("alice-dev", 1)], "n2", SyncOp::Delete);
        let edit = entry(
            "bob-dev",
            1,
            4,
            &[("bob-dev", 1)],
            "n2",
            SyncOp::Update {
                fields: fields(&["size_bytes"]),
            },
        );
        let manual = resolve_conflict(detect_conflict(&delete, &edit).unwrap());
        log.record_resolution(&manual);
        assert_eq!(log.len(), 2);
        assert_eq!(
            log.for_node(&NodeId("n2".into()))[0].policy,
            ResolutionPolicy::Manual
        );
    }

    #[test]
    fn concurrent_content_update_keeps_both_with_derived_copy_id() {
        let local = entry(
            "alice-dev",
            1,
            5,
            &[("alice-dev", 1)],
            "n7",
            SyncOp::Update {
                fields: fields(&["content", "size_bytes"]),
            },
        );
        let remote = entry(
            "bob-dev",
            1,
            6,
            &[("bob-dev", 1)],
            "n7",
            SyncOp::Update {
                fields: fields(&["content"]),
            },
        );
        let conflict = detect_conflict(&local, &remote).unwrap();
        assert_eq!(conflict.kind, ConflictKind::ContentUpdate);
        assert_eq!(conflict.policy, ResolutionPolicy::KeepBoth);
        let resolution = resolve_conflict(conflict);
        // Local keeps the node id; remote is re-homed deterministically.
        assert_eq!(resolution.winner.as_ref().unwrap().device_id, "alice-dev");
        assert_eq!(
            resolution.conflict_copy_id,
            Some(NodeId("n7#conflict-bob-dev-1".into()))
        );
        assert_eq!(
            conflict_copy_id(&NodeId("n7".into()), &remote),
            NodeId("n7#conflict-bob-dev-1".into())
        );

        // Non-overlapping content vs metadata updates apply cleanly.
        let meta = entry(
            "bob-dev",
            1,
            6,
            &[("bob-dev", 1)],
            "n7",
            SyncOp::Update {
                fields: fields(&["size_bytes"]),
            },
        );
        let content_only = entry(
            "alice-dev",
            1,
            5,
            &[("alice-dev", 1)],
            "n7",
            SyncOp::Update {
                fields: fields(&["content"]),
            },
        );
        assert!(detect_conflict(&content_only, &meta).is_none());
    }
}
