//! `il-drive-core` — the Interstitium Drive metadata model (spec §2.2,
//! register G-D1): nodes, tree invariants, ACLs, sharing links, trash and
//! quota accounting over Garage S3 blob storage.
//!
//! Implemented (Prism acceleration lane L-4, 2026-11-17): the pure metadata
//! MODEL of rows D-1, D-5, D-6, D-8 and D-14 —
//!
//! - **D-1 node model** — [`Node`]: files carry `size_bytes` + an opaque
//!   `blob_ref` into Garage; folders are pure tree structure. The model
//!   stores no blob bytes and performs no I/O.
//! - **D-5 tree invariants** — enforced by every mutating operation: no
//!   cycles (a node can never move under itself or a descendant), sibling
//!   names unique case-insensitively among non-trashed nodes, and no
//!   operation on a trashed node except restore / permanent-delete.
//! - **D-6 ACLs** — [`AclEntry`] with [`Role`] `Viewer < Editor < Owner`;
//!   [`Drive::effective_role`] resolves direct + ancestor-inherited roles,
//!   highest wins. A node's `owner_id` is implicitly Owner. Only an
//!   effective Owner may grant the Owner role.
//! - **D-8 sharing links** — [`ShareLink`] stores only SHA-256 hashes of
//!   the token and the optional password, never the secrets themselves;
//!   validation enforces revocation, expiry and password.
//! - **D-14 trash + quota** — trash/restore/permanent-delete with subtree
//!   semantics, and quota accounting: per-owner usage is the sum of that
//!   owner's non-trashed file sizes, and the pooled view sums owners into
//!   the suite's one shared storage pool (Q-15).
//!
//! All timestamps are unix seconds supplied by the caller (`now`), keeping
//! the model deterministic and unit-testable; services stamp them at the
//! edge. No storage engine and no network live here — `il-drive-service`
//! persists this model and Garage holds the blobs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// An identity id (`il-identity` `IdentityRecord.id`) — a node owner or an
/// ACL principal.
pub type UserId = String;

/// Opaque identifier of a [`Node`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub String);

impl NodeId {
    fn fresh() -> NodeId {
        NodeId(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque identifier of a [`ShareLink`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShareLinkId(pub String);

impl ShareLinkId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DriveError {
    #[error("node not found")]
    NotFound,
    #[error("parent node is not a folder")]
    NotAFolder,
    #[error("invalid node name")]
    InvalidName,
    #[error("a non-trashed sibling already has that name (case-insensitive)")]
    NameConflict,
    #[error("operation not allowed on a trashed node")]
    Trashed,
    #[error("node is not trashed")]
    NotTrashed,
    #[error("node was trashed as part of an ancestor's subtree; restore the ancestor")]
    NotTrashRoot,
    #[error("the node's parent is trashed")]
    ParentTrashed,
    #[error("move would create a cycle in the tree")]
    Cycle,
    #[error("parent belongs to a different owner")]
    WrongOwner,
    #[error("permanent delete requires a trashed node")]
    MustBeTrashed,
    #[error("the actor lacks the role this operation requires")]
    PermissionDenied,
    #[error("only an effective Owner may grant the Owner role")]
    OwnerGrantDenied,
    #[error("share links cannot grant the Owner role")]
    InvalidShareRole,
    #[error("share link not found")]
    LinkNotFound,
    #[error("share link token does not match any link")]
    InvalidToken,
    #[error("share link has been revoked")]
    LinkRevoked,
    #[error("share link has expired")]
    LinkExpired,
    #[error("share link requires a password")]
    PasswordRequired,
    #[error("share link password does not match")]
    PasswordMismatch,
}

pub type Result<T> = std::result::Result<T, DriveError>;

// ---------------------------------------------------------------------------
// Node model (D-1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeKind {
    File {
        size_bytes: u64,
        /// Opaque reference of the blob in Garage S3. The model never
        /// resolves it.
        blob_ref: String,
    },
    Folder,
}

impl NodeKind {
    pub fn size_bytes(&self) -> u64 {
        match self {
            NodeKind::File { size_bytes, .. } => *size_bytes,
            NodeKind::Folder => 0,
        }
    }

    pub fn is_folder(&self) -> bool {
        matches!(self, NodeKind::Folder)
    }
}

/// One file or folder in a Drive tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    /// The identity that owns this node. Every node in a tree shares one
    /// owner: creation and moves across owners are rejected.
    pub owner_id: UserId,
    /// `None` for a root-level node.
    pub parent: Option<NodeId>,
    pub kind: NodeKind,
    pub name: String,
    pub trashed: bool,
    pub created_at: i64,
    pub modified_at: i64,
}

// ---------------------------------------------------------------------------
// ACL (D-6)
// ---------------------------------------------------------------------------

/// Access role on a node. Declaration order is the privilege order:
/// `Viewer < Editor < Owner`, so `max` resolves "highest wins".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Editor,
    Owner,
}

/// One access-control grant: `principal` holds `role` on `node` (and, by
/// inheritance, on its descendants unless a deeper grant outranks it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub node: NodeId,
    pub principal: UserId,
    pub role: Role,
}

// ---------------------------------------------------------------------------
// Sharing links (D-8)
// ---------------------------------------------------------------------------

/// A sharing link on a node. Only hashes are stored: `token_hash` is the
/// hex SHA-256 of the bearer token (the plaintext is returned exactly
/// once, at creation) and `password_hash` the hex SHA-256 of the optional
/// link password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLink {
    pub id: ShareLinkId,
    /// Hex SHA-256 of the bearer token. Never the token itself.
    pub token_hash: String,
    pub node: NodeId,
    /// Viewer or Editor only; links never confer Owner.
    pub role: Role,
    /// Unix seconds; the link is valid strictly before this instant.
    pub expires_at: Option<i64>,
    /// Hex SHA-256 of the link password, when one is set.
    pub password_hash: Option<String>,
    pub revoked: bool,
    pub created_at: i64,
}

/// Hex SHA-256 of `data`. Internal hashing for link tokens and passwords
/// (the workspace's `sha2` dependency, as used by `il-crypto` /
/// `il-platform`); tokens are high-entropy, so a plain hash is the right
/// store-only-a-hash construction here.
fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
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

// ---------------------------------------------------------------------------
// The Drive model
// ---------------------------------------------------------------------------

/// The in-memory Drive metadata model: every node, ACL entry and share
/// link for the trees it manages, with all invariants enforced at this
/// API boundary.
#[derive(Debug, Default)]
pub struct Drive {
    nodes: HashMap<NodeId, Node>,
    acl: Vec<AclEntry>,
    links: HashMap<ShareLinkId, ShareLink>,
    /// Trash groups: the node a `trash` call was made on -> the exact set
    /// of nodes that call trashed. Nodes trashed earlier (individually or
    /// by another group) are not adopted, so restoring a group never
    /// resurrects a node that was already in the trash on its own.
    trash_groups: HashMap<NodeId, Vec<NodeId>>,
}

impl Drive {
    pub fn new() -> Drive {
        Drive::default()
    }

    // -- lookups -----------------------------------------------------------

    pub fn get(&self, id: &NodeId) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Direct children of `parent` (`None` = root level), trashed and
    /// live alike; callers filter on `Node::trashed` as needed.
    pub fn children(&self, parent: Option<&NodeId>) -> Vec<&Node> {
        let mut out: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.parent.as_ref() == parent)
            .collect();
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        out
    }

    /// The node plus all of its descendants (breadth-first).
    fn subtree_ids(&self, root: &NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(id) = stack.pop() {
            if self.nodes.contains_key(&id) {
                for child in self.children(Some(&id)) {
                    stack.push(child.id.clone());
                }
                out.push(id);
            }
        }
        out
    }

    /// Total file bytes in the node's subtree, trashed or not — the
    /// accounting figure for what a trash / permanent-delete touches.
    pub fn subtree_bytes(&self, id: &NodeId) -> u64 {
        self.subtree_ids(id)
            .iter()
            .filter_map(|n| self.nodes.get(n))
            .map(|n| n.kind.size_bytes())
            .sum()
    }

    // -- creation ----------------------------------------------------------

    fn validate_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name.trim() != name
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(DriveError::InvalidName);
        }
        Ok(())
    }

    /// Enforce sibling name uniqueness: no other *non-trashed* node under
    /// the same parent may carry the same name, case-insensitively.
    fn check_name_free(
        &self,
        parent: Option<&NodeId>,
        name: &str,
        exclude: Option<&NodeId>,
    ) -> Result<()> {
        let folded = name.to_lowercase();
        for sibling in self.children(parent) {
            if sibling.trashed {
                continue;
            }
            if Some(&sibling.id) == exclude {
                continue;
            }
            if sibling.name.to_lowercase() == folded {
                return Err(DriveError::NameConflict);
            }
        }
        Ok(())
    }

    /// Validate a prospective parent for a node owned by `owner_id` and
    /// return it unchanged: it must exist, be a folder, be live, and
    /// belong to the same owner.
    fn check_parent(&self, parent: Option<&NodeId>, owner_id: &str) -> Result<()> {
        if let Some(pid) = parent {
            let p = self.nodes.get(pid).ok_or(DriveError::NotFound)?;
            if p.trashed {
                return Err(DriveError::Trashed);
            }
            if !p.kind.is_folder() {
                return Err(DriveError::NotAFolder);
            }
            if p.owner_id != owner_id {
                return Err(DriveError::WrongOwner);
            }
        }
        Ok(())
    }

    fn insert_node(
        &mut self,
        owner_id: &str,
        parent: Option<NodeId>,
        kind: NodeKind,
        name: &str,
        now: i64,
    ) -> Result<NodeId> {
        Self::validate_name(name)?;
        self.check_parent(parent.as_ref(), owner_id)?;
        self.check_name_free(parent.as_ref(), name, None)?;
        let id = NodeId::fresh();
        self.nodes.insert(
            id.clone(),
            Node {
                id: id.clone(),
                owner_id: owner_id.to_string(),
                parent,
                kind,
                name: name.to_string(),
                trashed: false,
                created_at: now,
                modified_at: now,
            },
        );
        Ok(id)
    }

    pub fn create_folder(
        &mut self,
        owner_id: &str,
        parent: Option<NodeId>,
        name: &str,
        now: i64,
    ) -> Result<NodeId> {
        self.insert_node(owner_id, parent, NodeKind::Folder, name, now)
    }

    pub fn create_file(
        &mut self,
        owner_id: &str,
        parent: Option<NodeId>,
        name: &str,
        size_bytes: u64,
        blob_ref: &str,
        now: i64,
    ) -> Result<NodeId> {
        self.insert_node(
            owner_id,
            parent,
            NodeKind::File { size_bytes, blob_ref: blob_ref.to_string() },
            name,
            now,
        )
    }

    // -- rename / move -------------------------------------------------------

    fn live_node(&self, id: &NodeId) -> Result<&Node> {
        let node = self.nodes.get(id).ok_or(DriveError::NotFound)?;
        if node.trashed {
            return Err(DriveError::Trashed);
        }
        Ok(node)
    }

    pub fn rename(&mut self, id: &NodeId, new_name: &str, now: i64) -> Result<()> {
        Self::validate_name(new_name)?;
        let parent = self.live_node(id)?.parent.clone();
        self.check_name_free(parent.as_ref(), new_name, Some(id))?;
        let node = self.nodes.get_mut(id).expect("checked above");
        node.name = new_name.to_string();
        node.modified_at = now;
        Ok(())
    }

    /// Move a node under a new parent (`None` = root level). Rejects
    /// cycles: the destination may not be the node itself or any of its
    /// descendants.
    pub fn move_node(
        &mut self,
        id: &NodeId,
        new_parent: Option<NodeId>,
        now: i64,
    ) -> Result<()> {
        let owner = self.live_node(id)?.owner_id.clone();
        if let Some(dest) = &new_parent {
            // Cycle check: walk the destination's ancestor chain; meeting
            // the moving node means the destination is the node itself or
            // one of its descendants.
            let mut cursor = Some(dest.clone());
            while let Some(cur) = cursor {
                if &cur == id {
                    return Err(DriveError::Cycle);
                }
                cursor = self.nodes.get(&cur).and_then(|n| n.parent.clone());
            }
        }
        self.check_parent(new_parent.as_ref(), &owner)?;
        let current_parent = self.nodes[id].parent.clone();
        if current_parent != new_parent {
            let name = self.nodes[id].name.clone();
            self.check_name_free(new_parent.as_ref(), &name, Some(id))?;
        }
        let node = self.nodes.get_mut(id).expect("checked above");
        node.parent = new_parent;
        node.modified_at = now;
        Ok(())
    }

    // -- trash / restore / permanent delete (D-14) ---------------------------

    /// Trash a node and its whole subtree. Nodes already trashed keep
    /// their own trash group; this call's group is exactly the nodes it
    /// newly trashed, which is what a later restore of this node undoes.
    pub fn trash(&mut self, id: &NodeId, now: i64) -> Result<()> {
        let node = self.nodes.get(id).ok_or(DriveError::NotFound)?;
        if node.trashed {
            return Err(DriveError::Trashed);
        }
        let mut newly = Vec::new();
        for nid in self.subtree_ids(id) {
            if let Some(n) = self.nodes.get_mut(&nid) {
                if !n.trashed {
                    n.trashed = true;
                    n.modified_at = now;
                    newly.push(nid);
                }
            }
        }
        self.trash_groups.insert(id.clone(), newly);
        Ok(())
    }

    /// Restore a node previously passed to [`Drive::trash`], together with
    /// exactly the subtree nodes that trash call took down.
    pub fn restore(&mut self, id: &NodeId, now: i64) -> Result<()> {
        let node = self.nodes.get(id).ok_or(DriveError::NotFound)?;
        if !node.trashed {
            return Err(DriveError::NotTrashed);
        }
        if !self.trash_groups.contains_key(id) {
            return Err(DriveError::NotTrashRoot);
        }
        // The parent must be live (or root) for the node to come back
        // into a visible tree, and its name must still be free there.
        if let Some(pid) = &node.parent {
            let parent = self.nodes.get(pid).ok_or(DriveError::NotFound)?;
            if parent.trashed {
                return Err(DriveError::ParentTrashed);
            }
        }
        let name = node.name.clone();
        let parent = node.parent.clone();
        self.check_name_free(parent.as_ref(), &name, Some(id))?;
        let group = self.trash_groups.remove(id).expect("checked above");
        for nid in group {
            if let Some(n) = self.nodes.get_mut(&nid) {
                if n.trashed {
                    n.trashed = false;
                    n.modified_at = now;
                }
            }
        }
        Ok(())
    }

    /// Permanently delete a trashed node and its entire subtree,
    /// including their ACL entries and share links. Returns the file
    /// bytes freed.
    pub fn permanent_delete(&mut self, id: &NodeId) -> Result<u64> {
        let node = self.nodes.get(id).ok_or(DriveError::NotFound)?;
        if !node.trashed {
            return Err(DriveError::MustBeTrashed);
        }
        let ids = self.subtree_ids(id);
        let freed: u64 = ids
            .iter()
            .filter_map(|n| self.nodes.get(n))
            .map(|n| n.kind.size_bytes())
            .sum();
        let id_set: HashSet<&NodeId> = ids.iter().collect();
        for nid in &ids {
            self.nodes.remove(nid);
            self.trash_groups.remove(nid);
        }
        // A surviving trash group may reference now-deleted members.
        for group in self.trash_groups.values_mut() {
            group.retain(|n| !id_set.contains(n));
        }
        self.acl.retain(|e| !id_set.contains(&e.node));
        self.links.retain(|_, l| !id_set.contains(&l.node));
        Ok(freed)
    }

    // -- quota accounting (D-14, Q-15 pooled storage) ------------------------

    /// Bytes one owner is charged: the sum of their non-trashed files.
    pub fn usage(&self, owner_id: &str) -> u64 {
        self.nodes
            .values()
            .filter(|n| n.owner_id == owner_id && !n.trashed)
            .map(|n| n.kind.size_bytes())
            .sum()
    }

    /// Bytes sitting in one owner's trash (recoverable until permanent
    /// delete): the sum of their trashed files.
    pub fn trashed_bytes(&self, owner_id: &str) -> u64 {
        self.nodes
            .values()
            .filter(|n| n.owner_id == owner_id && n.trashed)
            .map(|n| n.kind.size_bytes())
            .sum()
    }

    /// Per-owner usage, sorted by owner id — the breakdown of the pool.
    pub fn usage_by_owner(&self) -> Vec<(UserId, u64)> {
        let mut owners: Vec<&str> =
            self.nodes.values().map(|n| n.owner_id.as_str()).collect();
        owners.sort_unstable();
        owners.dedup();
        owners.into_iter().map(|o| (o.to_string(), self.usage(o))).collect()
    }

    /// The suite's pooled-storage view: every owner's usage summed into
    /// the one shared pool.
    pub fn pooled_usage(&self) -> u64 {
        self.usage_by_owner().iter().map(|(_, bytes)| bytes).sum()
    }

    // -- ACL (D-6) -------------------------------------------------------------

    /// The role `user` effectively holds on `node`: the node's owner is
    /// implicitly Owner; otherwise the highest of the direct grants on
    /// the node and the grants inherited from its ancestors.
    pub fn effective_role(&self, user: &str, node_id: &NodeId) -> Option<Role> {
        let node = self.nodes.get(node_id)?;
        let mut best: Option<Role> = None;
        if node.owner_id == user {
            best = Some(Role::Owner);
        }
        let mut cursor = Some(node_id.clone());
        while let Some(cur) = cursor {
            for entry in self.acl.iter().filter(|e| &e.node == &cur) {
                if entry.principal == user {
                    best = Some(match best {
                        None => entry.role,
                        Some(b) => b.max(entry.role),
                    });
                }
            }
            cursor = self.nodes.get(&cur).and_then(|n| n.parent.clone());
        }
        best
    }

    /// Grant `role` on a node to `principal`. The actor needs an
    /// effective Editor role or better — and an effective Owner role to
    /// grant Owner, so non-owners can never mint owners.
    pub fn grant(
        &mut self,
        actor: &str,
        node_id: &NodeId,
        principal: &str,
        role: Role,
    ) -> Result<()> {
        self.live_node(node_id)?;
        let actor_role = self.effective_role(actor, node_id);
        if role == Role::Owner && actor_role != Some(Role::Owner) {
            return Err(DriveError::OwnerGrantDenied);
        }
        match actor_role {
            Some(Role::Owner) | Some(Role::Editor) => {}
            _ => return Err(DriveError::PermissionDenied),
        }
        self.acl.retain(|e| !(&e.node == node_id && e.principal == principal));
        self.acl.push(AclEntry {
            node: node_id.clone(),
            principal: principal.to_string(),
            role,
        });
        Ok(())
    }

    /// Revoke any grant of `principal` on a node. Same actor rules as
    /// [`Drive::grant`]; the node's implicit ownership is not an ACL
    /// entry and cannot be revoked.
    pub fn revoke(&mut self, actor: &str, node_id: &NodeId, principal: &str) -> Result<()> {
        self.live_node(node_id)?;
        match self.effective_role(actor, node_id) {
            Some(Role::Owner) | Some(Role::Editor) => {}
            _ => return Err(DriveError::PermissionDenied),
        }
        self.acl.retain(|e| !(&e.node == node_id && e.principal == principal));
        Ok(())
    }

    pub fn acl_entries(&self, node_id: &NodeId) -> Vec<&AclEntry> {
        self.acl.iter().filter(|e| &e.node == node_id).collect()
    }

    // -- sharing links (D-8) ---------------------------------------------------

    /// Create a share link on a node. Returns the link record and the
    /// plaintext bearer token — the only moment the token exists outside
    /// the caller's hands; the model stores only its SHA-256 hash.
    pub fn create_share_link(
        &mut self,
        actor: &str,
        node_id: &NodeId,
        role: Role,
        expires_at: Option<i64>,
        password: Option<&str>,
        now: i64,
    ) -> Result<(ShareLink, String)> {
        if role == Role::Owner {
            return Err(DriveError::InvalidShareRole);
        }
        self.live_node(node_id)?;
        match self.effective_role(actor, node_id) {
            Some(Role::Owner) | Some(Role::Editor) => {}
            _ => return Err(DriveError::PermissionDenied),
        }
        let token = format!("{}-{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let link = ShareLink {
            id: ShareLinkId(Uuid::new_v4().to_string()),
            token_hash: sha256_hex(token.as_bytes()),
            node: node_id.clone(),
            role,
            expires_at,
            password_hash: password.map(|p| sha256_hex(p.as_bytes())),
            revoked: false,
            created_at: now,
        };
        self.links.insert(link.id.clone(), link.clone());
        Ok((link, token))
    }

    pub fn get_share_link(&self, id: &ShareLinkId) -> Option<&ShareLink> {
        self.links.get(id)
    }

    /// Import a previously created share-link record exactly as stored
    /// (hashed token and password, expiry, revocation state, role and
    /// creation time all preserved; no plaintext secret is involved or
    /// accepted). This is the restart-rebuild path for services that
    /// persist [`ShareLink`] records: the record is inserted verbatim,
    /// except that the caller is responsible for pointing `link.node`
    /// at the node id the target carries in *this* Drive (a service
    /// that re-mints node ids on rebuild remaps it before importing).
    ///
    /// The target node must exist (live or trashed — a link on a
    /// trashed node validates, per [`Drive::validate_share_link`]);
    /// links never confer Owner, imported or otherwise.
    pub fn import_share_link(&mut self, link: ShareLink) -> Result<()> {
        if link.role == Role::Owner {
            return Err(DriveError::InvalidShareRole);
        }
        if !self.nodes.contains_key(&link.node) {
            return Err(DriveError::NotFound);
        }
        self.links.insert(link.id.clone(), link);
        Ok(())
    }

    /// Revoke a share link. The actor needs an effective Editor role or
    /// better on the linked node.
    pub fn revoke_share_link(&mut self, actor: &str, link_id: &ShareLinkId) -> Result<()> {
        let node = self
            .links
            .get(link_id)
            .ok_or(DriveError::LinkNotFound)?
            .node
            .clone();
        match self.effective_role(actor, &node) {
            Some(Role::Owner) | Some(Role::Editor) => {}
            _ => return Err(DriveError::PermissionDenied),
        }
        self.links.get_mut(link_id).expect("checked above").revoked = true;
        Ok(())
    }

    /// Validate a bearer token at `now`: resolves the link, enforces
    /// revocation, expiry (valid strictly before `expires_at`) and the
    /// optional password, and returns the node and the role the link
    /// confers. A link whose node has been permanently deleted is gone
    /// with the node; a link on a trashed node validates — link lifetime
    /// is governed by the link's own fields.
    pub fn validate_share_link(
        &self,
        token: &str,
        now: i64,
        password: Option<&str>,
    ) -> Result<(NodeId, Role)> {
        let token_hash = sha256_hex(token.as_bytes());
        let link = self
            .links
            .values()
            .find(|l| constant_time_eq(l.token_hash.as_bytes(), token_hash.as_bytes()))
            .ok_or(DriveError::InvalidToken)?;
        if link.revoked {
            return Err(DriveError::LinkRevoked);
        }
        if let Some(exp) = link.expires_at {
            if now >= exp {
                return Err(DriveError::LinkExpired);
            }
        }
        if let Some(expected) = &link.password_hash {
            let presented = password.ok_or(DriveError::PasswordRequired)?;
            let presented_hash = sha256_hex(presented.as_bytes());
            if !constant_time_eq(presented_hash.as_bytes(), expected.as_bytes()) {
                return Err(DriveError::PasswordMismatch);
            }
        }
        Ok((link.node.clone(), link.role))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner-1";
    const OTHER: &str = "owner-2";
    const ALICE: &str = "alice";
    const BOB: &str = "bob";

    fn drive_with_folder() -> (Drive, NodeId) {
        let mut d = Drive::new();
        let folder = d.create_folder(OWNER, None, "Docs", 100).unwrap();
        (d, folder)
    }

    #[test]
    fn cycle_rejection() {
        let (mut d, a) = drive_with_folder();
        let b = d.create_folder(OWNER, Some(a.clone()), "B", 101).unwrap();
        let c = d.create_folder(OWNER, Some(b.clone()), "C", 102).unwrap();
        // Under its own descendant.
        assert_eq!(d.move_node(&a, Some(c.clone()), 103), Err(DriveError::Cycle));
        // Under itself.
        assert_eq!(d.move_node(&a, Some(a.clone()), 103), Err(DriveError::Cycle));
        // A legal move still works: C up to root level.
        d.move_node(&c, None, 104).unwrap();
        assert_eq!(d.get(&c).unwrap().parent, None);
        // And now A under C is legal (C is no longer a descendant).
        d.move_node(&a, Some(c.clone()), 105).unwrap();
        assert_eq!(d.get(&a).unwrap().parent, Some(c));
    }

    #[test]
    fn sibling_name_collision_case_insensitive() {
        let (mut d, folder) = drive_with_folder();
        let orig = d
            .create_file(OWNER, Some(folder.clone()), "Report.txt", 10, "blob-1", 100)
            .unwrap();
        // Exact and case-variant collisions are both rejected.
        assert_eq!(
            d.create_file(OWNER, Some(folder.clone()), "Report.txt", 10, "blob-2", 101),
            Err(DriveError::NameConflict)
        );
        assert_eq!(
            d.create_file(OWNER, Some(folder.clone()), "report.TXT", 10, "blob-3", 101),
            Err(DriveError::NameConflict)
        );
        // The same name under a different parent is fine.
        let other = d.create_folder(OWNER, None, "Other", 102).unwrap();
        d.create_file(OWNER, Some(other), "report.txt", 10, "blob-4", 103).unwrap();
        // Rename into a collision is rejected too.
        let f = d
            .create_file(OWNER, Some(folder.clone()), "notes.md", 5, "blob-5", 104)
            .unwrap();
        assert_eq!(d.rename(&f, "REPORT.txt", 105), Err(DriveError::NameConflict));
        // Trashing the original frees the name (uniqueness is among
        // non-trashed siblings only).
        d.trash(&orig, 106).unwrap();
        d.create_file(OWNER, Some(folder.clone()), "report.txt", 10, "blob-6", 107)
            .unwrap();
    }

    #[test]
    fn trash_restore_round_trip() {
        let (mut d, folder) = drive_with_folder();
        let f1 = d
            .create_file(OWNER, Some(folder.clone()), "a.bin", 100, "blob-a", 100)
            .unwrap();
        let sub = d.create_folder(OWNER, Some(folder.clone()), "Sub", 100).unwrap();
        let f2 = d
            .create_file(OWNER, Some(sub.clone()), "b.bin", 250, "blob-b", 100)
            .unwrap();
        assert_eq!(d.usage(OWNER), 350);
        assert_eq!(d.subtree_bytes(&folder), 350);

        d.trash(&folder, 200).unwrap();
        assert!(d.get(&folder).unwrap().trashed);
        assert!(d.get(&f1).unwrap().trashed);
        assert!(d.get(&f2).unwrap().trashed);
        assert_eq!(d.usage(OWNER), 0);
        assert_eq!(d.trashed_bytes(OWNER), 350);
        // Operations on trashed nodes are rejected.
        assert_eq!(d.rename(&f1, "x.bin", 201), Err(DriveError::Trashed));
        assert_eq!(
            d.create_file(OWNER, Some(folder.clone()), "c.bin", 1, "blob-c", 201),
            Err(DriveError::Trashed)
        );
        // A subtree member cannot be restored on its own.
        assert_eq!(d.restore(&f2, 202), Err(DriveError::NotTrashRoot));

        d.restore(&folder, 203).unwrap();
        assert!(!d.get(&folder).unwrap().trashed);
        assert!(!d.get(&f1).unwrap().trashed);
        assert!(!d.get(&f2).unwrap().trashed);
        assert_eq!(d.usage(OWNER), 350);
        assert_eq!(d.trashed_bytes(OWNER), 0);
        // Restoring a live node is an error.
        assert_eq!(d.restore(&folder, 204), Err(DriveError::NotTrashed));
    }

    #[test]
    fn trash_keeps_previously_trashed_children_trashed() {
        let (mut d, folder) = drive_with_folder();
        let f = d
            .create_file(OWNER, Some(folder.clone()), "own-trash.bin", 10, "blob-t", 100)
            .unwrap();
        d.trash(&f, 110).unwrap();
        d.trash(&folder, 111).unwrap();
        d.restore(&folder, 112).unwrap();
        assert!(!d.get(&folder).unwrap().trashed);
        // The file was trashed on its own before the folder went; the
        // folder's restore must not resurrect it.
        assert!(d.get(&f).unwrap().trashed);
        d.restore(&f, 113).unwrap();
        assert!(!d.get(&f).unwrap().trashed);
    }

    #[test]
    fn permanent_delete_frees_quota() {
        let (mut d, folder) = drive_with_folder();
        let f1 = d
            .create_file(OWNER, Some(folder.clone()), "a.bin", 400, "blob-a", 100)
            .unwrap();
        d.create_file(OWNER, None, "keep.bin", 50, "blob-k", 100).unwrap();
        assert_eq!(d.usage(OWNER), 450);
        assert_eq!(d.pooled_usage(), 450);

        // Permanent delete requires trash first.
        assert_eq!(d.permanent_delete(&f1), Err(DriveError::MustBeTrashed));

        d.trash(&folder, 200).unwrap();
        assert_eq!(d.usage(OWNER), 50);
        let freed = d.permanent_delete(&folder).unwrap();
        assert_eq!(freed, 400);
        assert!(d.get(&folder).is_none());
        assert!(d.get(&f1).is_none());
        assert_eq!(d.usage(OWNER), 50);
        assert_eq!(d.trashed_bytes(OWNER), 0);
        assert_eq!(d.pooled_usage(), 50);
    }

    #[test]
    fn acl_inheritance_highest_role_and_owner_grant_rule() {
        let (mut d, folder) = drive_with_folder();
        let sub = d.create_folder(OWNER, Some(folder.clone()), "Sub", 100).unwrap();
        let file = d
            .create_file(OWNER, Some(sub.clone()), "a.bin", 10, "blob-a", 100)
            .unwrap();

        // No grant: no role. The owner is implicitly Owner everywhere.
        assert_eq!(d.effective_role(ALICE, &file), None);
        assert_eq!(d.effective_role(OWNER, &file), Some(Role::Owner));

        // A grant on the top folder inherits all the way down.
        d.grant(OWNER, &folder, ALICE, Role::Viewer).unwrap();
        assert_eq!(d.effective_role(ALICE, &sub), Some(Role::Viewer));
        assert_eq!(d.effective_role(ALICE, &file), Some(Role::Viewer));

        // A deeper direct grant outranks the inherited one (highest wins).
        d.grant(OWNER, &file, ALICE, Role::Editor).unwrap();
        assert_eq!(d.effective_role(ALICE, &file), Some(Role::Editor));
        assert_eq!(d.effective_role(ALICE, &sub), Some(Role::Viewer));

        // Non-owners cannot grant Owner — neither a Viewer...
        assert_eq!(
            d.grant(ALICE, &folder, BOB, Role::Owner),
            Err(DriveError::OwnerGrantDenied)
        );
        // ...nor an Editor (Alice is Editor on the file only; promote her
        // on the folder and try again).
        d.grant(OWNER, &folder, ALICE, Role::Editor).unwrap();
        assert_eq!(
            d.grant(ALICE, &folder, BOB, Role::Owner),
            Err(DriveError::OwnerGrantDenied)
        );
        // A stranger cannot grant anything at all.
        assert_eq!(
            d.grant(BOB, &folder, BOB, Role::Viewer),
            Err(DriveError::PermissionDenied)
        );
        // The owner CAN grant Owner; Bob then resolves Owner by grant even
        // though he is not the node's owner_id.
        d.grant(OWNER, &folder, BOB, Role::Owner).unwrap();
        assert_eq!(d.effective_role(BOB, &file), Some(Role::Owner));

        // Revocation removes the inherited role again.
        d.revoke(OWNER, &folder, ALICE).unwrap();
        assert_eq!(d.effective_role(ALICE, &sub), None);
        assert_eq!(d.effective_role(ALICE, &file), Some(Role::Editor));
    }

    #[test]
    fn share_link_expiry_revocation_and_password() {
        let (mut d, folder) = drive_with_folder();
        let file = d
            .create_file(OWNER, Some(folder.clone()), "a.bin", 10, "blob-a", 100)
            .unwrap();

        // Plain expiring link.
        let (link, token) = d
            .create_share_link(OWNER, &file, Role::Viewer, Some(1_000), None, 500)
            .unwrap();
        // Only the hash is stored — never the token itself.
        assert_ne!(link.token_hash, token);
        assert!(!link.token_hash.contains(&token));
        assert_eq!(link.token_hash.len(), 64);
        assert_eq!(
            d.validate_share_link(&token, 999, None),
            Ok((file.clone(), Role::Viewer))
        );
        // At the expiry instant the link is dead.
        assert_eq!(
            d.validate_share_link(&token, 1_000, None),
            Err(DriveError::LinkExpired)
        );
        // Unknown tokens are rejected.
        assert_eq!(
            d.validate_share_link("not-a-token", 500, None),
            Err(DriveError::InvalidToken)
        );

        // Password-protected Editor link.
        let (plink, ptoken) = d
            .create_share_link(OWNER, &file, Role::Editor, None, Some("hunter2-test"), 500)
            .unwrap();
        assert!(plink.password_hash.is_some());
        assert_ne!(plink.password_hash.as_deref(), Some("hunter2-test"));
        assert_eq!(
            d.validate_share_link(&ptoken, 600, None),
            Err(DriveError::PasswordRequired)
        );
        assert_eq!(
            d.validate_share_link(&ptoken, 600, Some("wrong")),
            Err(DriveError::PasswordMismatch)
        );
        assert_eq!(
            d.validate_share_link(&ptoken, 600, Some("hunter2-test")),
            Ok((file.clone(), Role::Editor))
        );

        // Revocation kills a link immediately.
        d.revoke_share_link(OWNER, &plink.id).unwrap();
        assert_eq!(
            d.validate_share_link(&ptoken, 600, Some("hunter2-test")),
            Err(DriveError::LinkRevoked)
        );

        // Links never confer Owner, and strangers cannot mint links.
        assert_eq!(
            d.create_share_link(OWNER, &file, Role::Owner, None, None, 500),
            Err(DriveError::InvalidShareRole)
        );
        assert_eq!(
            d.create_share_link(BOB, &file, Role::Viewer, None, None, 500),
            Err(DriveError::PermissionDenied)
        );
    }

    #[test]
    fn share_link_import_restores_hashed_link_across_rebuild() {
        let (mut d, folder) = drive_with_folder();
        let file = d
            .create_file(OWNER, Some(folder.clone()), "a.bin", 10, "blob-a", 100)
            .unwrap();
        let (link, token) = d
            .create_share_link(
                OWNER,
                &file,
                Role::Editor,
                Some(1_000),
                Some("pw-test"),
                500,
            )
            .unwrap();
        let (revoked_link, revoked_token) = d
            .create_share_link(OWNER, &file, Role::Viewer, None, None, 500)
            .unwrap();
        d.revoke_share_link(OWNER, &revoked_link.id).unwrap();
        let stored_revoked = d.get_share_link(&revoked_link.id).unwrap().clone();
        let stored = link.clone();

        // A rebuilt Drive re-mints node ids; the caller remaps the
        // record's node before importing it verbatim.
        let mut rebuilt = Drive::new();
        let folder2 = rebuilt.create_folder(OWNER, None, "Docs", 100).unwrap();
        let file2 = rebuilt
            .create_file(OWNER, Some(folder2), "a.bin", 10, "blob-a", 100)
            .unwrap();
        let mut imported = stored.clone();
        imported.node = file2.clone();
        rebuilt.import_share_link(imported).unwrap();
        let mut imported_revoked = stored_revoked;
        imported_revoked.node = file2.clone();
        rebuilt.import_share_link(imported_revoked).unwrap();

        // Same token, same decisions: password gate, expiry, role, and
        // the revoked link stays revoked. Only hashes were ever stored.
        let restored = rebuilt.get_share_link(&link.id).unwrap();
        assert_eq!(restored.token_hash, stored.token_hash);
        assert_eq!(restored.password_hash, stored.password_hash);
        assert_eq!(restored.expires_at, Some(1_000));
        assert!(!restored.revoked);
        assert_eq!(
            rebuilt.validate_share_link(&token, 600, None),
            Err(DriveError::PasswordRequired)
        );
        assert_eq!(
            rebuilt.validate_share_link(&token, 600, Some("pw-test")),
            Ok((file2.clone(), Role::Editor))
        );
        assert_eq!(
            rebuilt.validate_share_link(&token, 1_000, Some("pw-test")),
            Err(DriveError::LinkExpired)
        );
        assert_eq!(
            rebuilt.validate_share_link(&revoked_token, 600, None),
            Err(DriveError::LinkRevoked)
        );

        // Imports pointing at unknown nodes, or conferring Owner, fail.
        let mut orphan = stored.clone();
        orphan.node = NodeId("no-such-node".to_string());
        assert_eq!(rebuilt.import_share_link(orphan), Err(DriveError::NotFound));
        let mut owner_link = stored;
        owner_link.role = Role::Owner;
        owner_link.node = file2;
        assert_eq!(
            rebuilt.import_share_link(owner_link),
            Err(DriveError::InvalidShareRole)
        );
    }

    #[test]
    fn quota_sums_across_owners_into_the_pool() {
        let mut d = Drive::new();
        let f1 = d.create_folder(OWNER, None, "Mine", 100).unwrap();
        d.create_file(OWNER, Some(f1), "a.bin", 100, "blob-a", 100).unwrap();
        d.create_file(OWNER, None, "b.bin", 23, "blob-b", 100).unwrap();
        let f2 = d.create_folder(OTHER, None, "Theirs", 100).unwrap();
        d.create_file(OTHER, Some(f2.clone()), "c.bin", 1_000, "blob-c", 100)
            .unwrap();
        // Cross-owner placement is rejected, keeping per-owner accounting
        // and the tree itself unambiguous.
        assert_eq!(
            d.create_file(OWNER, Some(f2.clone()), "intruder.bin", 1, "blob-x", 100),
            Err(DriveError::WrongOwner)
        );

        assert_eq!(d.usage(OWNER), 123);
        assert_eq!(d.usage(OTHER), 1_000);
        assert_eq!(
            d.usage_by_owner(),
            vec![(OWNER.to_string(), 123), (OTHER.to_string(), 1_000)]
        );
        assert_eq!(d.pooled_usage(), 1_123);

        // Trashed bytes leave the pool until restored or deleted.
        let c = d.children(Some(&f2))[0].id.clone();
        d.trash(&c, 200).unwrap();
        assert_eq!(d.usage(OTHER), 0);
        assert_eq!(d.pooled_usage(), 123);
        assert_eq!(d.trashed_bytes(OTHER), 1_000);
    }
}
