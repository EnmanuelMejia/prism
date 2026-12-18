//! `il-docs-core` — collaborative document core for the Docs service
//! (spec §2.7, G-X1). Real implementation (Lane L-16, 2026-11-17).
//!
//! # Scope, precisely
//!
//! - **Document model**: a bounded block set — paragraphs, headings,
//!   lists, code blocks and quotes, with runs carrying bold / italic /
//!   underline / link, plus tables and images (spec row X-1, Lane
//!   L-131). A table block holds a rectangular grid of cells; each
//!   cell's content is the same run model as body text, edited by
//!   cell-addressed ops (block + row + column + character range) and
//!   row/column structure ops. An image block is **reference-only**:
//!   it carries an opaque blob/file reference string, alt text and
//!   optional dimensions — image bytes are never stored in the
//!   document (the estate precedent: the photos metadata layer and
//!   fax documents likewise hold references, not bytes), and no
//!   upload pipeline lives here (that is a client/Drive concern).
//!   Other rich content from spec row X-1 is a **named remainder**:
//!   it is not represented here and is never silently dropped.
//!   Foreign-format import (row X-7) exists for exactly one format:
//!   [`from_docx`] imports `.docx` packages whose ZIP entries are
//!   STORED or DEFLATE-compressed (see its section docs for the
//!   mapping and the warning / refusal taxonomy — DEFLATE, Word's
//!   default output, imports since Lane L-155 via `il-zip`'s
//!   hand-rolled inflater; packages using any other compression
//!   method are refused typed, naming the entry). `.xlsx` import
//!   is a later X-7 slice and is not implemented here; export is
//!   the Markdown/HTML renderers below plus the DOCX emitter.
//! - **PDF export (row X-7, Lane L-154)**: [`to_pdf`] renders the
//!   document through the print pipeline as a hand-rolled PDF 1.4
//!   file (standard Type1 fonts, UNCOMPRESSED content streams —
//!   this tree has no zlib). Text is WinAnsi-encoded: a character
//!   outside WinAnsi is substituted with `?` under a documented,
//!   test-pinned policy and reported by
//!   [`pdf_substituted_characters`], never silently lost. Images
//!   render as bordered placeholder boxes carrying their alt text
//!   and reference (the model holds references, not bytes). PDF
//!   *import* is a named remainder, not implemented and never
//!   faked: arbitrary PDF text extraction needs font/ToUnicode
//!   machinery disproportionate to a print pipeline.
//! - **Collaboration**: an operation log with operational transformation
//!   (OT) over exactly the [`Op`] set below. This is deliberately *not*
//!   a general CRDT: there is no tombstone graph, no vector-clock
//!   causality tracking beyond Lamport stamps carried on each op, and
//!   transformation is defined pairwise for concurrent ops generated
//!   against the same base state. Full CRDT generality (the spec's
//!   `yrs` direction) is a named remainder.
//! - **Suggestions (row X-3)**: a suggestion/comment model layered on
//!   the op log — comments (below) plus track-changes-style
//!   suggestions: proposals stored alongside the document that never
//!   mutate it, accepted by transforming their ops against everything
//!   logged since their base revision with the same OT and applying
//!   them through the normal history path, or rejected with no
//!   document effect at all. See [`Suggestion`].
//! - **Drive coupling**: [`Document::drive_node_id`] carries the Drive
//!   node identifier **opaquely, as a string**. In this tree
//!   `il-drive-core` is still a placeholder stub and defines no node-id
//!   type, so no typed reference is possible yet; when Drive lands its
//!   id type this field migrates to it.
//! - **Offsets are character offsets** (Unicode scalar values), never
//!   byte offsets, everywhere in this crate.
//!
//! Text operations ([`Op::InsertText`], [`Op::DeleteText`],
//! [`Op::FormatRange`]) address run-bearing blocks (paragraph, heading,
//! quote) and, for insert/delete only, code blocks. On list blocks they
//! return [`DocsError::UnsupportedForBlock`] — lists are edited in this
//! core by block replacement (`DeleteBlock` + `InsertBlock`); per-item
//! text addressing is a named remainder. Table cells are addressed by
//! the parallel cell ops ([`Op::InsertCellText`],
//! [`Op::DeleteCellText`], [`Op::FormatCellRange`]): the same block
//! index plus a `(row, col)` cell coordinate and the same
//! character-offset discipline inside the cell. Images carry no text
//! axis at all and are edited by block replacement, like lists.

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// A single span of text with uniform formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub text: String,
    #[serde(default)]
    pub bold: bool,
    #[serde(default)]
    pub italic: bool,
    #[serde(default)]
    pub underline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl Run {
    pub fn plain(text: impl Into<String>) -> Run {
        Run { text: text.into(), bold: false, italic: false, underline: false, link: None }
    }
    fn attrs_eq(&self, other: &Run) -> bool {
        self.bold == other.bold
            && self.italic == other.italic
            && self.underline == other.underline
            && self.link == other.link
    }
}

/// One block of a document. The bounded block set for this core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Block {
    Paragraph { runs: Vec<Run> },
    Heading { level: u8, runs: Vec<Run> },
    List { ordered: bool, items: Vec<Vec<Run>> },
    Code { text: String },
    Quote { runs: Vec<Run> },
    /// A rectangular grid of cells: `rows[r][c]` is the run list of
    /// the cell at row `r`, column `c`. Invariants, enforced on every
    /// apply path that creates or edits a table (never silently
    /// padded): at least one row, at least one column, and every row
    /// has exactly the same number of cells — a ragged grid is a
    /// typed [`DocsError::InvalidOperation`].
    Table { rows: Vec<Vec<Vec<Run>>> },
    /// A reference-only image: `reference` is an opaque blob/file
    /// reference string, never image bytes. `reference` must be
    /// non-empty; `alt` is plain text under the same escaping
    /// discipline as other text in the exporters. `width` / `height`,
    /// when present, are pixel dimensions and must be positive.
    Image {
        reference: String,
        #[serde(default)]
        alt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
    },
}

impl Block {
    /// Plain-text length in characters, for run-bearing and code blocks.
    /// Lists return `None` (no single text axis in this core).
    fn text_len(&self) -> Option<usize> {
        match self {
            Block::Paragraph { runs } | Block::Heading { runs, .. } | Block::Quote { runs } => {
                Some(runs.iter().map(|r| r.text.chars().count()).sum())
            }
            Block::Code { text } => Some(text.chars().count()),
            // Tables have per-cell text axes (see the cell ops), not
            // one block axis; images have no text axis at all.
            Block::List { .. } | Block::Table { .. } | Block::Image { .. } => None,
        }
    }
    fn runs_mut(&mut self) -> Option<&mut Vec<Run>> {
        match self {
            Block::Paragraph { runs } | Block::Heading { runs, .. } | Block::Quote { runs } => {
                Some(runs)
            }
            _ => None,
        }
    }
}

/// A collaborative document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub id: String,
    pub owner: String,
    /// Opaque Drive node identifier (string form). See crate docs:
    /// `il-drive-core` defines no node-id type in this tree yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_node_id: Option<String>,
    pub title: String,
    pub blocks: Vec<Block>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// Number of operations applied to reach this state.
    pub version: u64,
}

impl Document {
    pub fn new(id: impl Into<String>, owner: impl Into<String>, title: impl Into<String>, now: i64) -> Document {
        Document {
            id: id.into(),
            owner: owner.into(),
            drive_node_id: None,
            title: title.into(),
            blocks: Vec::new(),
            created_at: now,
            updated_at: now,
            version: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DocsError {
    #[error("block index {block} out of range (document has {blocks} blocks)")]
    BlockOutOfRange { block: usize, blocks: usize },
    #[error("offset {offset} out of range (block text length {len})")]
    OffsetOutOfRange { offset: usize, len: usize },
    #[error("range {start}..{end} out of range (block text length {len})")]
    RangeOutOfRange { start: usize, end: usize, len: usize },
    #[error("cell (row {row}, column {col}) out of range in block {block} (table has {rows} rows, {cols} columns)")]
    CellOutOfRange { block: usize, row: usize, col: usize, rows: usize, cols: usize },
    #[error("row {row} out of range in block {block} (table has {rows} rows)")]
    RowOutOfRange { block: usize, row: usize, rows: usize },
    #[error("column {col} out of range in block {block} (table has {cols} columns)")]
    ColumnOutOfRange { block: usize, col: usize, cols: usize },
    #[error("operation is not supported for this block kind")]
    UnsupportedForBlock,
    #[error("undo is not supported for this operation kind")]
    UnsupportedUndo,
    #[error("version {version} out of range (log has {log_len} entries)")]
    VersionOutOfRange { version: u64, log_len: usize },
    #[error("invalid operation: {0}")]
    InvalidOperation(String),
    #[error("comment {0} not found")]
    CommentNotFound(String),
    #[error("suggestion {0} not found")]
    SuggestionNotFound(String),
    #[error("suggestion {0} is already resolved")]
    SuggestionAlreadyResolved(String),
    #[error("suggestion {0} conflicts with a later edit")]
    SuggestionConflict(String),
}

pub type Result<T> = std::result::Result<T, DocsError>;

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Formatting attributes for [`Op::FormatRange`]. `None` fields are left
/// unchanged. `link: Some(None)` clears a link; `Some(Some(url))` sets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatAttrs {
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub underline: Option<bool>,
    pub link: Option<Option<String>>,
}

impl FormatAttrs {
    pub fn bold() -> FormatAttrs {
        FormatAttrs { bold: Some(true), italic: None, underline: None, link: None }
    }
}

/// One edit operation. Every op carries its actor and a Lamport stamp;
/// the pair `(lamport, actor)` is the deterministic ordering key used
/// for insert/insert tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    InsertText { block: usize, offset: usize, text: String, actor: String, lamport: u64 },
    DeleteText { block: usize, offset: usize, len: usize, actor: String, lamport: u64 },
    InsertBlock { index: usize, block: Block, actor: String, lamport: u64 },
    DeleteBlock { index: usize, actor: String, lamport: u64 },
    FormatRange { block: usize, start: usize, end: usize, attrs: FormatAttrs, actor: String, lamport: u64 },
    /// Insert text into one table cell. `block` names the table
    /// block; `(row, col)` names the cell; `offset` is a character
    /// offset inside that cell's run text — the same discipline as
    /// [`Op::InsertText`], one addressing level down.
    InsertCellText { block: usize, row: usize, col: usize, offset: usize, text: String, actor: String, lamport: u64 },
    /// Delete `len` characters at `offset` from one table cell.
    DeleteCellText { block: usize, row: usize, col: usize, offset: usize, len: usize, actor: String, lamport: u64 },
    /// Apply formatting to a character range inside one table cell.
    FormatCellRange { block: usize, row: usize, col: usize, start: usize, end: usize, attrs: FormatAttrs, actor: String, lamport: u64 },
    /// Insert a new table row at `row` (`row == rows` appends).
    /// `cells` is the new row's content, one run list per cell; its
    /// length must equal the table's column count exactly.
    InsertTableRow { block: usize, row: usize, cells: Vec<Vec<Run>>, actor: String, lamport: u64 },
    /// Delete the table row at `row`. Deleting the last remaining
    /// row is a typed error (a table keeps at least one row).
    DeleteTableRow { block: usize, row: usize, actor: String, lamport: u64 },
    /// Insert a new table column at `col` (`col == cols` appends).
    /// `cells` is the new column's content, one run list per row;
    /// its length must equal the table's row count exactly.
    InsertTableColumn { block: usize, col: usize, cells: Vec<Vec<Run>>, actor: String, lamport: u64 },
    /// Delete the table column at `col`. Deleting the last
    /// remaining column is a typed error.
    DeleteTableColumn { block: usize, col: usize, actor: String, lamport: u64 },
    /// Transform artifact: an op fully consumed by a concurrent op.
    /// Applying it is a defined no-op, never an error.
    NoOp,
}

impl Op {
    fn actor_lamport(&self) -> Option<(&str, u64)> {
        match self {
            Op::InsertText { actor, lamport, .. }
            | Op::DeleteText { actor, lamport, .. }
            | Op::InsertBlock { actor, lamport, .. }
            | Op::DeleteBlock { actor, lamport, .. }
            | Op::FormatRange { actor, lamport, .. }
            | Op::InsertCellText { actor, lamport, .. }
            | Op::DeleteCellText { actor, lamport, .. }
            | Op::FormatCellRange { actor, lamport, .. }
            | Op::InsertTableRow { actor, lamport, .. }
            | Op::DeleteTableRow { actor, lamport, .. }
            | Op::InsertTableColumn { actor, lamport, .. }
            | Op::DeleteTableColumn { actor, lamport, .. } => Some((actor.as_str(), *lamport)),
            Op::NoOp => None,
        }
    }
    /// The block index this op refers to, if any.
    fn block_ref(&self) -> Option<usize> {
        match self {
            Op::InsertText { block, .. }
            | Op::DeleteText { block, .. }
            | Op::FormatRange { block, .. }
            | Op::InsertCellText { block, .. }
            | Op::DeleteCellText { block, .. }
            | Op::FormatCellRange { block, .. }
            | Op::InsertTableRow { block, .. }
            | Op::DeleteTableRow { block, .. }
            | Op::InsertTableColumn { block, .. }
            | Op::DeleteTableColumn { block, .. } => Some(*block),
            Op::InsertBlock { index, .. } | Op::DeleteBlock { index, .. } => Some(*index),
            Op::NoOp => None,
        }
    }
    /// This op with its actor replaced (payload and lamport preserved).
    /// Used when an accepted suggestion is logged under its accepter.
    fn with_actor(self, new_actor: &str) -> Op {
        match self {
            Op::InsertText { block, offset, text, lamport, .. } => {
                Op::InsertText { block, offset, text, actor: new_actor.to_string(), lamport }
            }
            Op::DeleteText { block, offset, len, lamport, .. } => {
                Op::DeleteText { block, offset, len, actor: new_actor.to_string(), lamport }
            }
            Op::InsertBlock { index, block, lamport, .. } => {
                Op::InsertBlock { index, block, actor: new_actor.to_string(), lamport }
            }
            Op::DeleteBlock { index, lamport, .. } => {
                Op::DeleteBlock { index, actor: new_actor.to_string(), lamport }
            }
            Op::FormatRange { block, start, end, attrs, lamport, .. } => {
                Op::FormatRange { block, start, end, attrs, actor: new_actor.to_string(), lamport }
            }
            Op::InsertCellText { block, row, col, offset, text, lamport, .. } => {
                Op::InsertCellText { block, row, col, offset, text, actor: new_actor.to_string(), lamport }
            }
            Op::DeleteCellText { block, row, col, offset, len, lamport, .. } => {
                Op::DeleteCellText { block, row, col, offset, len, actor: new_actor.to_string(), lamport }
            }
            Op::FormatCellRange { block, row, col, start, end, attrs, lamport, .. } => {
                Op::FormatCellRange { block, row, col, start, end, attrs, actor: new_actor.to_string(), lamport }
            }
            Op::InsertTableRow { block, row, cells, lamport, .. } => {
                Op::InsertTableRow { block, row, cells, actor: new_actor.to_string(), lamport }
            }
            Op::DeleteTableRow { block, row, lamport, .. } => {
                Op::DeleteTableRow { block, row, actor: new_actor.to_string(), lamport }
            }
            Op::InsertTableColumn { block, col, cells, lamport, .. } => {
                Op::InsertTableColumn { block, col, cells, actor: new_actor.to_string(), lamport }
            }
            Op::DeleteTableColumn { block, col, lamport, .. } => {
                Op::DeleteTableColumn { block, col, actor: new_actor.to_string(), lamport }
            }
            Op::NoOp => Op::NoOp,
        }
    }
    fn with_block_ref(self, new_ref: usize) -> Op {
        match self {
            Op::InsertText { offset, text, actor, lamport, .. } => {
                Op::InsertText { block: new_ref, offset, text, actor, lamport }
            }
            Op::DeleteText { offset, len, actor, lamport, .. } => {
                Op::DeleteText { block: new_ref, offset, len, actor, lamport }
            }
            Op::FormatRange { start, end, attrs, actor, lamport, .. } => {
                Op::FormatRange { block: new_ref, start, end, attrs, actor, lamport }
            }
            Op::InsertBlock { block, actor, lamport, .. } => {
                Op::InsertBlock { index: new_ref, block, actor, lamport }
            }
            Op::DeleteBlock { actor, lamport, .. } => Op::DeleteBlock { index: new_ref, actor, lamport },
            Op::InsertCellText { row, col, offset, text, actor, lamport, .. } => {
                Op::InsertCellText { block: new_ref, row, col, offset, text, actor, lamport }
            }
            Op::DeleteCellText { row, col, offset, len, actor, lamport, .. } => {
                Op::DeleteCellText { block: new_ref, row, col, offset, len, actor, lamport }
            }
            Op::FormatCellRange { row, col, start, end, attrs, actor, lamport, .. } => {
                Op::FormatCellRange { block: new_ref, row, col, start, end, attrs, actor, lamport }
            }
            Op::InsertTableRow { row, cells, actor, lamport, .. } => {
                Op::InsertTableRow { block: new_ref, row, cells, actor, lamport }
            }
            Op::DeleteTableRow { row, actor, lamport, .. } => {
                Op::DeleteTableRow { block: new_ref, row, actor, lamport }
            }
            Op::InsertTableColumn { col, cells, actor, lamport, .. } => {
                Op::InsertTableColumn { block: new_ref, col, cells, actor, lamport }
            }
            Op::DeleteTableColumn { col, actor, lamport, .. } => {
                Op::DeleteTableColumn { block: new_ref, col, actor, lamport }
            }
            Op::NoOp => Op::NoOp,
        }
    }
    /// This op with its table row coordinate replaced (cell ops and
    /// row structure ops only; every other op passes through).
    fn with_row(self, new_row: usize) -> Op {
        match self {
            Op::InsertCellText { block, col, offset, text, actor, lamport, .. } => {
                Op::InsertCellText { block, row: new_row, col, offset, text, actor, lamport }
            }
            Op::DeleteCellText { block, col, offset, len, actor, lamport, .. } => {
                Op::DeleteCellText { block, row: new_row, col, offset, len, actor, lamport }
            }
            Op::FormatCellRange { block, col, start, end, attrs, actor, lamport, .. } => {
                Op::FormatCellRange { block, row: new_row, col, start, end, attrs, actor, lamport }
            }
            Op::InsertTableRow { block, cells, actor, lamport, .. } => {
                Op::InsertTableRow { block, row: new_row, cells, actor, lamport }
            }
            Op::DeleteTableRow { block, actor, lamport, .. } => {
                Op::DeleteTableRow { block, row: new_row, actor, lamport }
            }
            other => other,
        }
    }
    /// This op with its table column coordinate replaced (cell ops
    /// and column structure ops only; others pass through).
    fn with_col(self, new_col: usize) -> Op {
        match self {
            Op::InsertCellText { block, row, offset, text, actor, lamport, .. } => {
                Op::InsertCellText { block, row, col: new_col, offset, text, actor, lamport }
            }
            Op::DeleteCellText { block, row, offset, len, actor, lamport, .. } => {
                Op::DeleteCellText { block, row, col: new_col, offset, len, actor, lamport }
            }
            Op::FormatCellRange { block, row, start, end, attrs, actor, lamport, .. } => {
                Op::FormatCellRange { block, row, col: new_col, start, end, attrs, actor, lamport }
            }
            Op::InsertTableColumn { block, cells, actor, lamport, .. } => {
                Op::InsertTableColumn { block, col: new_col, cells, actor, lamport }
            }
            Op::DeleteTableColumn { block, actor, lamport, .. } => {
                Op::DeleteTableColumn { block, col: new_col, actor, lamport }
            }
            other => other,
        }
    }
    /// The table coordinate this op addresses, if it is a cell op:
    /// `(block, row, col)`.
    fn cell_coord(&self) -> Option<(usize, usize, usize)> {
        match self {
            Op::InsertCellText { block, row, col, .. }
            | Op::DeleteCellText { block, row, col, .. }
            | Op::FormatCellRange { block, row, col, .. } => Some((*block, *row, *col)),
            _ => None,
        }
    }
    fn is_table_op(&self) -> bool {
        matches!(
            self,
            Op::InsertCellText { .. }
                | Op::DeleteCellText { .. }
                | Op::FormatCellRange { .. }
                | Op::InsertTableRow { .. }
                | Op::DeleteTableRow { .. }
                | Op::InsertTableColumn { .. }
                | Op::DeleteTableColumn { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// Run manipulation (character offsets)
// ---------------------------------------------------------------------------

fn normalize(runs: &mut Vec<Run>) {
    runs.retain(|r| !r.text.is_empty());
    let mut out: Vec<Run> = Vec::with_capacity(runs.len());
    for r in runs.drain(..) {
        if let Some(last) = out.last_mut() {
            if last.attrs_eq(&r) {
                last.text.push_str(&r.text);
                continue;
            }
        }
        out.push(r);
    }
    *runs = out;
}

fn runs_plain_text(runs: &[Run]) -> String {
    runs.iter().map(|r| r.text.as_str()).collect()
}

/// Split the run list at a character offset, returning two run lists.
fn runs_split(runs: &[Run], offset: usize) -> (Vec<Run>, Vec<Run>) {
    let mut left = Vec::new();
    let mut right = Vec::new();
    let mut pos = 0usize;
    for r in runs {
        let n = r.text.chars().count();
        if pos + n <= offset {
            left.push(r.clone());
        } else if pos >= offset {
            right.push(r.clone());
        } else {
            let cut = offset - pos;
            let head: String = r.text.chars().take(cut).collect();
            let tail: String = r.text.chars().skip(cut).collect();
            if !head.is_empty() {
                left.push(Run { text: head, ..r.clone() });
            }
            if !tail.is_empty() {
                right.push(Run { text: tail, ..r.clone() });
            }
        }
        pos += n;
    }
    (left, right)
}

fn runs_insert(runs: &mut Vec<Run>, offset: usize, text: &str) {
    // Formatting inheritance: the character before the offset, else the
    // character at the offset, else plain.
    let template: Run = if offset > 0 {
        let mut pos = 0usize;
        let mut found = Run::plain("");
        for r in runs.iter() {
            let n = r.text.chars().count();
            if pos + n >= offset {
                found = r.clone();
                break;
            }
            pos += n;
        }
        found
    } else if let Some(first) = runs.first() {
        first.clone()
    } else {
        Run::plain("")
    };
    let (mut left, right) = runs_split(runs, offset);
    left.push(Run { text: text.to_string(), ..template });
    left.extend(right);
    *runs = left;
    normalize(runs);
}

fn runs_delete(runs: &mut Vec<Run>, start: usize, end: usize) -> String {
    let plain = runs_plain_text(runs);
    let deleted: String = plain.chars().skip(start).take(end - start).collect();
    let (mut left, right_all) = runs_split(runs, start);
    let (_, right) = runs_split(&right_all, end - start);
    left.extend(right);
    *runs = left;
    normalize(runs);
    deleted
}

fn runs_format(runs: &mut Vec<Run>, start: usize, end: usize, attrs: &FormatAttrs) {
    let (mut left, rest) = runs_split(runs, start);
    let (mut mid, right) = runs_split(&rest, end - start);
    for r in mid.iter_mut() {
        if let Some(b) = attrs.bold {
            r.bold = b;
        }
        if let Some(i) = attrs.italic {
            r.italic = i;
        }
        if let Some(u) = attrs.underline {
            r.underline = u;
        }
        if let Some(l) = &attrs.link {
            r.link = l.clone();
        }
    }
    left.append(&mut mid);
    left.extend(right);
    *runs = left;
    normalize(runs);
}

fn splice_text(text: &str, offset: usize, delete_len: usize, insert: &str) -> String {
    let head: String = text.chars().take(offset).collect();
    let tail: String = text.chars().skip(offset + delete_len).collect();
    format!("{head}{insert}{tail}")
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

fn block_at<'a>(doc: &'a Document, idx: usize) -> Result<&'a Block> {
    doc.blocks.get(idx).ok_or(DocsError::BlockOutOfRange { block: idx, blocks: doc.blocks.len() })
}

/// Structural integrity for a block about to enter a document.
/// Tables: at least one row and one column, and a rectangular grid
/// — a ragged row is a typed error here, never silently padded to
/// rectangular. Images: the reference must be non-empty (an image
/// block is reference-only; an empty reference names nothing) and
/// any stated dimension must be positive. Other blocks carry no
/// extra invariants. This crate has no general size-cap convention,
/// so no cell-count cap is invented; rectangularity and non-emptiness
/// are the stated bounds.
fn validate_block(block: &Block) -> Result<()> {
    match block {
        Block::Table { rows } => {
            if rows.is_empty() {
                return Err(DocsError::InvalidOperation("table must have at least one row".into()));
            }
            let cols = rows[0].len();
            if cols == 0 {
                return Err(DocsError::InvalidOperation("table must have at least one column".into()));
            }
            for (i, row) in rows.iter().enumerate() {
                if row.len() != cols {
                    return Err(DocsError::InvalidOperation(format!(
                        "table row {i} has {} cells, expected {cols} (ragged tables are not accepted)",
                        row.len()
                    )));
                }
            }
            Ok(())
        }
        Block::Image { reference, width, height, .. } => {
            if reference.trim().is_empty() {
                return Err(DocsError::InvalidOperation(
                    "image reference must not be empty (image blocks are reference-only)".into(),
                ));
            }
            if width == &Some(0) || height == &Some(0) {
                return Err(DocsError::InvalidOperation(
                    "image dimensions, when present, must be positive".into(),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `(rows, cols)` of the table block at `idx`, with typed errors for
/// a missing block (via [`block_at`]) and a non-table block.
fn table_dims(doc: &Document, idx: usize) -> Result<(usize, usize)> {
    match block_at(doc, idx)? {
        Block::Table { rows } => {
            if rows.is_empty() {
                return Err(DocsError::InvalidOperation("table has no rows".into()));
            }
            Ok((rows.len(), rows[0].len()))
        }
        _ => Err(DocsError::UnsupportedForBlock),
    }
}

fn cell_text_len(doc: &Document, block: usize, row: usize, col: usize) -> Result<usize> {
    let (rows, cols) = table_dims(doc, block)?;
    match doc.blocks.get(block) {
        Some(Block::Table { rows: grid }) => {
            if row >= rows || col >= cols {
                return Err(DocsError::CellOutOfRange { block, row, col, rows, cols });
            }
            Ok(grid[row][col].iter().map(|r| r.text.chars().count()).sum())
        }
        _ => Err(DocsError::UnsupportedForBlock),
    }
}

/// Apply one op to a document. All bounds are validated before any
/// mutation, so a rejected op leaves the document unchanged, and no
/// input can panic this function.
pub fn apply(doc: &mut Document, op: &Op) -> Result<()> {
    apply_inner(doc, op).map(|_| ())
}

/// Like [`apply`], returning the text a `DeleteText` removed (used by
/// history to build exact inverses).
fn apply_inner(doc: &mut Document, op: &Op) -> Result<Option<String>> {
    match op {
        Op::NoOp => Ok(None),
        Op::InsertText { block, offset, text, .. } => {
            if text.is_empty() {
                return Err(DocsError::InvalidOperation("insert of empty text".into()));
            }
            let b = block_at(doc, *block)?;
            let len = b.text_len().ok_or(DocsError::UnsupportedForBlock)?;
            if *offset > len {
                return Err(DocsError::OffsetOutOfRange { offset: *offset, len });
            }
            let b = &mut doc.blocks[*block];
            match b {
                Block::Code { text: code } => {
                    *code = splice_text(code, *offset, 0, text);
                }
                _ => {
                    let runs = b.runs_mut().ok_or(DocsError::UnsupportedForBlock)?;
                    runs_insert(runs, *offset, text);
                }
            }
            doc.version += 1;
            Ok(None)
        }
        Op::DeleteText { block, offset, len: dlen, .. } => {
            let b = block_at(doc, *block)?;
            let blen = b.text_len().ok_or(DocsError::UnsupportedForBlock)?;
            if *dlen == 0 {
                return Ok(None); // transform artifact: defined no-op
            }
            if offset.checked_add(*dlen).map_or(true, |end| end > blen) {
                return Err(DocsError::RangeOutOfRange {
                    start: *offset,
                    end: offset.saturating_add(*dlen),
                    len: blen,
                });
            }
            let b = &mut doc.blocks[*block];
            let deleted = match b {
                Block::Code { text: code } => {
                    let d: String = code.chars().skip(*offset).take(*dlen).collect();
                    *code = splice_text(code, *offset, *dlen, "");
                    d
                }
                _ => {
                    let runs = b.runs_mut().ok_or(DocsError::UnsupportedForBlock)?;
                    runs_delete(runs, *offset, *offset + *dlen)
                }
            };
            doc.version += 1;
            Ok(Some(deleted))
        }
        Op::InsertBlock { index, block, .. } => {
            if *index > doc.blocks.len() {
                return Err(DocsError::BlockOutOfRange { block: *index, blocks: doc.blocks.len() });
            }
            validate_block(block)?;
            doc.blocks.insert(*index, block.clone());
            doc.version += 1;
            Ok(None)
        }
        Op::DeleteBlock { index, .. } => {
            if *index >= doc.blocks.len() {
                return Err(DocsError::BlockOutOfRange { block: *index, blocks: doc.blocks.len() });
            }
            doc.blocks.remove(*index);
            doc.version += 1;
            Ok(None)
        }
        Op::FormatRange { block, start, end, attrs, .. } => {
            let b = block_at(doc, *block)?;
            let blen = b.text_len().ok_or(DocsError::UnsupportedForBlock)?;
            if start > end || *end > blen {
                return Err(DocsError::RangeOutOfRange { start: *start, end: *end, len: blen });
            }
            if start == end {
                return Ok(None); // transform artifact / empty range: no-op
            }
            let b = &mut doc.blocks[*block];
            let runs = b.runs_mut().ok_or(DocsError::UnsupportedForBlock)?;
            runs_format(runs, *start, *end, attrs);
            doc.version += 1;
            Ok(None)
        }
        Op::InsertCellText { block, row, col, offset, text, .. } => {
            if text.is_empty() {
                return Err(DocsError::InvalidOperation("insert of empty text".into()));
            }
            let len = cell_text_len(doc, *block, *row, *col)?;
            if *offset > len {
                return Err(DocsError::OffsetOutOfRange { offset: *offset, len });
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => runs_insert(&mut rows[*row][*col], *offset, text),
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
        Op::DeleteCellText { block, row, col, offset, len: dlen, .. } => {
            let blen = cell_text_len(doc, *block, *row, *col)?;
            if *dlen == 0 {
                return Ok(None); // transform artifact: defined no-op
            }
            if offset.checked_add(*dlen).map_or(true, |end| end > blen) {
                return Err(DocsError::RangeOutOfRange {
                    start: *offset,
                    end: offset.saturating_add(*dlen),
                    len: blen,
                });
            }
            let deleted = match &mut doc.blocks[*block] {
                Block::Table { rows } => runs_delete(&mut rows[*row][*col], *offset, *offset + *dlen),
                _ => return Err(DocsError::UnsupportedForBlock),
            };
            doc.version += 1;
            Ok(Some(deleted))
        }
        Op::FormatCellRange { block, row, col, start, end, attrs, .. } => {
            let blen = cell_text_len(doc, *block, *row, *col)?;
            if start > end || *end > blen {
                return Err(DocsError::RangeOutOfRange { start: *start, end: *end, len: blen });
            }
            if start == end {
                return Ok(None); // transform artifact / empty range: no-op
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => runs_format(&mut rows[*row][*col], *start, *end, attrs),
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
        Op::InsertTableRow { block, row, cells, .. } => {
            let (nrows, ncols) = table_dims(doc, *block)?;
            if *row > nrows {
                return Err(DocsError::RowOutOfRange { block: *block, row: *row, rows: nrows });
            }
            if cells.len() != ncols {
                return Err(DocsError::InvalidOperation(format!(
                    "inserted row has {} cells, expected {ncols} (ragged tables are not accepted)",
                    cells.len()
                )));
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => rows.insert(*row, cells.clone()),
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
        Op::DeleteTableRow { block, row, .. } => {
            let (nrows, _) = table_dims(doc, *block)?;
            if *row >= nrows {
                return Err(DocsError::RowOutOfRange { block: *block, row: *row, rows: nrows });
            }
            if nrows == 1 {
                return Err(DocsError::InvalidOperation(
                    "cannot delete the last remaining table row".into(),
                ));
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => {
                    rows.remove(*row);
                }
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
        Op::InsertTableColumn { block, col, cells, .. } => {
            let (nrows, ncols) = table_dims(doc, *block)?;
            if *col > ncols {
                return Err(DocsError::ColumnOutOfRange { block: *block, col: *col, cols: ncols });
            }
            if cells.len() != nrows {
                return Err(DocsError::InvalidOperation(format!(
                    "inserted column has {} cells, expected {nrows} (ragged tables are not accepted)",
                    cells.len()
                )));
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => {
                    for (r, cell) in cells.iter().enumerate() {
                        rows[r].insert(*col, cell.clone());
                    }
                }
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
        Op::DeleteTableColumn { block, col, .. } => {
            let (_, ncols) = table_dims(doc, *block)?;
            if *col >= ncols {
                return Err(DocsError::ColumnOutOfRange { block: *block, col: *col, cols: ncols });
            }
            if ncols == 1 {
                return Err(DocsError::InvalidOperation(
                    "cannot delete the last remaining table column".into(),
                ));
            }
            match &mut doc.blocks[*block] {
                Block::Table { rows } => {
                    for row in rows.iter_mut() {
                        row.remove(*col);
                    }
                }
                _ => return Err(DocsError::UnsupportedForBlock),
            }
            doc.version += 1;
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------
// Operational transformation
// ---------------------------------------------------------------------------

fn op_key(op: &Op) -> (u64, &str) {
    op.actor_lamport().map(|(a, l)| (l, a)).unwrap_or((0, ""))
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// A cell op re-expressed as its plain-text counterpart (same block
/// field, carrying the cell's text axis), so the pairwise text rules
/// below apply to cell content *unchanged* — there is no second text
/// transform implementation for cells.
fn cell_as_text(op: &Op) -> Option<Op> {
    match op {
        Op::InsertCellText { block, offset, text, actor, lamport, .. } => {
            Some(Op::InsertText { block: *block, offset: *offset, text: text.clone(), actor: actor.clone(), lamport: *lamport })
        }
        Op::DeleteCellText { block, offset, len, actor, lamport, .. } => {
            Some(Op::DeleteText { block: *block, offset: *offset, len: *len, actor: actor.clone(), lamport: *lamport })
        }
        Op::FormatCellRange { block, start, end, attrs, actor, lamport, .. } => {
            Some(Op::FormatRange { block: *block, start: *start, end: *end, attrs: attrs.clone(), actor: actor.clone(), lamport: *lamport })
        }
        _ => None,
    }
}

/// Inverse of [`cell_as_text`]: a transformed text op put back into
/// the cell at `(block, row, col)` it came from.
fn text_as_cell(op: Op, block: usize, row: usize, col: usize) -> Op {
    match op {
        Op::InsertText { offset, text, actor, lamport, .. } => {
            Op::InsertCellText { block, row, col, offset, text, actor, lamport }
        }
        Op::DeleteText { offset, len, actor, lamport, .. } => {
            Op::DeleteCellText { block, row, col, offset, len, actor, lamport }
        }
        Op::FormatRange { start, end, attrs, actor, lamport, .. } => {
            Op::FormatCellRange { block, row, col, start, end, attrs, actor, lamport }
        }
        Op::NoOp => Op::NoOp,
        other => other,
    }
}

/// Transform for the table op family (Lane L-131). Returns `None`
/// when neither op is a table op, leaving the established rules in
/// [`transform`] in charge. Rule table, following the existing
/// precedents one level down (rows/columns are to a table what block
/// indexes are to a document):
///
/// - Cell op vs cell op in a *different* cell (or block): independent,
///   unchanged. In the *same* cell: exactly the plain-text pairwise
///   rules, via [`cell_as_text`] / [`text_as_cell`] — insert inside a
///   concurrent delete is consumed (`NoOp`), delete/delete overlap is
///   subtracted, format ranges clamp, insert/insert ties break by
///   `(lamport, actor)`.
/// - Row/column insert vs a cell op or delete-structure op targeting
///   an existing row/column at or after the insertion point: the
///   coordinate shifts by one. Vs a concurrent insert-structure op
///   at the same position: the `(lamport, actor)` tie-break decides,
///   exactly as for concurrent `InsertBlock`s.
/// - Row/column delete vs a cell op or delete-structure op on the
///   deleted row/column itself: `NoOp` (the target is gone — the
///   consumed precedent). Vs an insert-structure op *at* the deleted
///   position: the insert survives at that position (the
///   `InsertBlock`-vs-`DeleteBlock` precedent). Coordinates after
///   the deleted row/column shift down by one.
/// - Row insert vs column insert (and vice versa): the later-applied
///   insert's payload gains one **empty** cell at the crossing
///   coordinate, so the grid stays rectangular in both application
///   orders and the crossing cell is empty either way. Row/column
///   delete vs the perpendicular insert: the payload cell for the
///   deleted row/column is removed from the insert's payload.
/// - A cell op vs a structure op, a structure op vs a block op, and
///   any plain-text/format op vs a table op: no coordinate moves
///   (cell text edits do not move rows or columns, and a block that
///   held runs in the base state cannot also have held a table).
fn transform_table(a: &Op, b: &Op) -> Option<Op> {
    if !a.is_table_op() && !b.is_table_op() {
        return None;
    }
    // Cell vs cell.
    if let (Some(at), Some(bt)) = (cell_as_text(a), cell_as_text(b)) {
        let coord_a = a.cell_coord().unwrap();
        let coord_b = b.cell_coord().unwrap();
        if coord_a != coord_b {
            return Some(b.clone());
        }
        let (block, row, col) = coord_b;
        return Some(text_as_cell(transform(&at, &bt), block, row, col));
    }
    // A cell op does not move structure, block or plain-text ops;
    // a formatting op never moves anything.
    if a.cell_coord().is_some() || matches!(a, Op::FormatCellRange { .. }) {
        return Some(b.clone());
    }
    match a {
        Op::InsertTableRow { block: ba, row: ra, .. } => {
            if b.block_ref() != Some(*ba) {
                return Some(b.clone());
            }
            Some(match b {
                Op::InsertCellText { row: rb, .. }
                | Op::DeleteCellText { row: rb, .. }
                | Op::FormatCellRange { row: rb, .. }
                | Op::DeleteTableRow { row: rb, .. } => {
                    if rb >= ra {
                        b.clone().with_row(*rb + 1)
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableRow { row: rb, .. } => {
                    if rb > ra || (rb == ra && op_key(b) > op_key(a)) {
                        b.clone().with_row(*rb + 1)
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableColumn { block, col, cells, actor, lamport } => {
                    let mut cells = cells.clone();
                    cells.insert((*ra).min(cells.len()), Vec::new());
                    Op::InsertTableColumn { block: *block, col: *col, cells, actor: actor.clone(), lamport: *lamport }
                }
                _ => b.clone(),
            })
        }
        Op::DeleteTableRow { block: ba, row: ra, .. } => {
            if b.block_ref() != Some(*ba) {
                return Some(b.clone());
            }
            Some(match b {
                Op::InsertCellText { row: rb, .. }
                | Op::DeleteCellText { row: rb, .. }
                | Op::FormatCellRange { row: rb, .. }
                | Op::DeleteTableRow { row: rb, .. } => {
                    if rb > ra {
                        b.clone().with_row(*rb - 1)
                    } else if rb == ra {
                        Op::NoOp // the target row is gone: consumed
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableRow { row: rb, .. } => {
                    if rb > ra {
                        b.clone().with_row(*rb - 1)
                    } else {
                        b.clone() // an insert at the deleted position survives there
                    }
                }
                Op::InsertTableColumn { block, col, cells, actor, lamport } => {
                    let mut cells = cells.clone();
                    if *ra < cells.len() {
                        cells.remove(*ra);
                    }
                    Op::InsertTableColumn { block: *block, col: *col, cells, actor: actor.clone(), lamport: *lamport }
                }
                _ => b.clone(),
            })
        }
        Op::InsertTableColumn { block: ba, col: ca, .. } => {
            if b.block_ref() != Some(*ba) {
                return Some(b.clone());
            }
            Some(match b {
                Op::InsertCellText { col: cb, .. }
                | Op::DeleteCellText { col: cb, .. }
                | Op::FormatCellRange { col: cb, .. }
                | Op::DeleteTableColumn { col: cb, .. } => {
                    if cb >= ca {
                        b.clone().with_col(*cb + 1)
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableColumn { col: cb, .. } => {
                    if cb > ca || (cb == ca && op_key(b) > op_key(a)) {
                        b.clone().with_col(*cb + 1)
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableRow { block, row, cells, actor, lamport } => {
                    let mut cells = cells.clone();
                    cells.insert((*ca).min(cells.len()), Vec::new());
                    Op::InsertTableRow { block: *block, row: *row, cells, actor: actor.clone(), lamport: *lamport }
                }
                _ => b.clone(),
            })
        }
        Op::DeleteTableColumn { block: ba, col: ca, .. } => {
            if b.block_ref() != Some(*ba) {
                return Some(b.clone());
            }
            Some(match b {
                Op::InsertCellText { col: cb, .. }
                | Op::DeleteCellText { col: cb, .. }
                | Op::FormatCellRange { col: cb, .. }
                | Op::DeleteTableColumn { col: cb, .. } => {
                    if cb > ca {
                        b.clone().with_col(*cb - 1)
                    } else if cb == ca {
                        Op::NoOp // the target column is gone: consumed
                    } else {
                        b.clone()
                    }
                }
                Op::InsertTableColumn { col: cb, .. } => {
                    if cb > ca {
                        b.clone().with_col(*cb - 1)
                    } else {
                        b.clone() // an insert at the deleted position survives there
                    }
                }
                Op::InsertTableRow { block, row, cells, actor, lamport } => {
                    let mut cells = cells.clone();
                    if *ca < cells.len() {
                        cells.remove(*ca);
                    }
                    Op::InsertTableRow { block: *block, row: *row, cells, actor: actor.clone(), lamport: *lamport }
                }
                _ => b.clone(),
            })
        }
        // `a` is a plain op and `b` a table op (or vice versa handled
        // above): plain text/format ops carry no table coordinates.
        _ => Some(b.clone()),
    }
}

/// Transform `b` against concurrent op `a`: both were generated against
/// the same base state; the result `b'` is `b` re-expressed so it can be
/// applied *after* `a` with `b`'s intent preserved. The full rule table
/// is in the crate-level design notes and in each match arm below.
pub fn transform(a: &Op, b: &Op) -> Op {
    // Block-structure ops shift the block references of every other op.
    match a {
        Op::InsertBlock { index: ia, .. } => {
            return match b.block_ref() {
                None => b.clone(),
                Some(rb) => {
                    if rb > *ia {
                        b.clone().with_block_ref(rb + 1)
                    } else if rb == *ia {
                        match b {
                            // Concurrent block inserts at the same index:
                            // deterministic order by (lamport, actor).
                            Op::InsertBlock { .. } => {
                                if op_key(b) > op_key(a) {
                                    b.clone().with_block_ref(rb + 1)
                                } else {
                                    b.clone()
                                }
                            }
                            _ => b.clone().with_block_ref(rb + 1),
                        }
                    } else {
                        b.clone()
                    }
                }
            };
        }
        Op::DeleteBlock { index: ia, .. } => {
            return match b.block_ref() {
                None => b.clone(),
                Some(rb) => {
                    if rb > *ia {
                        b.clone().with_block_ref(rb - 1)
                    } else if rb == *ia {
                        match b {
                            Op::InsertBlock { .. } => b.clone(), // inserts at the position survive
                            _ => Op::NoOp,                       // target block is gone
                        }
                    } else {
                        b.clone()
                    }
                }
            };
        }
        _ => {}
    }
    // b is a block op and a is not: a's text edits do not move blocks.
    if matches!(b, Op::InsertBlock { .. } | Op::DeleteBlock { .. } | Op::NoOp) {
        return b.clone();
    }
    // Table ops (Lane L-131): cell and row/column structure rules.
    if let Some(out) = transform_table(a, b) {
        return out;
    }

    match (a, b) {
        (
            Op::InsertText { block: ba, offset: oa, text: ta, .. },
            Op::InsertText { block: bb, offset: ob, text: tb, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            let mut o = *ob;
            if o > *oa || (o == *oa && op_key(b) > op_key(a)) {
                o += char_len(ta);
            }
            Op::InsertText { block: *bb, offset: o, text: tb.clone(), actor: actor.clone(), lamport: *lamport }
        }
        (
            Op::InsertText { block: ba, offset: oa, text: ta, .. },
            Op::DeleteText { block: bb, offset: ob, len: lb, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            let (mut o, mut l) = (*ob, *lb);
            if *oa <= o {
                o += char_len(ta);
            } else if *oa < o + l {
                l += char_len(ta); // insert lands inside the deleted range: it is deleted too
            }
            Op::DeleteText { block: *bb, offset: o, len: l, actor: actor.clone(), lamport: *lamport }
        }
        (
            Op::DeleteText { block: ba, offset: oa, len: la, .. },
            Op::InsertText { block: bb, offset: ob, text, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            if *ob <= *oa {
                b.clone() // at or before the deleted range: position unchanged
            } else if *ob >= *oa + *la {
                Op::InsertText {
                    block: *bb,
                    offset: *ob - *la,
                    text: text.clone(),
                    actor: actor.clone(),
                    lamport: *lamport,
                }
            } else {
                Op::NoOp // strictly inside a concurrently deleted range: the insert is lost
            }
        }
        (
            Op::DeleteText { block: ba, offset: oa, len: la, .. },
            Op::DeleteText { block: bb, offset: ob, len: lb, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            let (a0, a1) = (*oa, *oa + *la);
            let (b0, b1) = (*ob, *ob + *lb);
            let overlap = a1.min(b1).saturating_sub(a0.max(b0));
            let deleted_before_b = if a0 < b0 { a1.min(b0) - a0 } else { 0 };
            let new_len = lb - overlap;
            if new_len == 0 {
                return Op::NoOp;
            }
            Op::DeleteText {
                block: *bb,
                offset: b0 - deleted_before_b,
                len: new_len,
                actor: actor.clone(),
                lamport: *lamport,
            }
        }
        (
            Op::InsertText { block: ba, offset: oa, text: ta, .. },
            Op::FormatRange { block: bb, start, end, attrs, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            let ins = char_len(ta);
            // Start boundary: an insert exactly at the start is NOT
            // included; end boundary: an insert exactly at the end IS.
            let s = if *start > *oa { *start + ins } else { *start };
            let e = if *end >= *oa { *end + ins } else { *end };
            Op::FormatRange { block: *bb, start: s, end: e, attrs: attrs.clone(), actor: actor.clone(), lamport: *lamport }
        }
        (
            Op::DeleteText { block: ba, offset: oa, len: la, .. },
            Op::FormatRange { block: bb, start, end, attrs, actor, lamport },
        ) => {
            if ba != bb {
                return b.clone();
            }
            let clamp = |p: usize| -> usize {
                if p <= *oa {
                    p
                } else if p >= *oa + *la {
                    p - *la
                } else {
                    *oa
                }
            };
            Op::FormatRange {
                block: *bb,
                start: clamp(*start),
                end: clamp(*end),
                attrs: attrs.clone(),
                actor: actor.clone(),
                lamport: *lamport,
            }
        }
        // Formatting never moves text; format/format is last-applied-wins
        // by construction (both ranges apply in arrival order).
        _ => b.clone(),
    }
}

/// Transform an op against a whole concurrent stream, in order.
pub fn transform_against_stream(op: &Op, stream: &[Op]) -> Op {
    let mut out = op.clone();
    for a in stream {
        out = transform(a, &out);
    }
    out
}

// ---------------------------------------------------------------------------
// History: versioned op log, snapshots, undo
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LogEntry {
    op: Op,
    /// Text removed by a `DeleteText`, captured at apply time so the
    /// exact inverse can be generated later.
    deleted_text: Option<String>,
}

/// A document plus its full versioned operation log.
#[derive(Debug, Clone)]
pub struct DocHistory {
    initial: Document,
    current: Document,
    log: Vec<LogEntry>,
}

impl DocHistory {
    pub fn new(doc: Document) -> DocHistory {
        DocHistory { initial: doc.clone(), current: doc, log: Vec::new() }
    }

    pub fn document(&self) -> &Document {
        &self.current
    }

    pub fn version(&self) -> u64 {
        self.log.len() as u64
    }

    pub fn log(&self) -> Vec<Op> {
        self.log.iter().map(|e| e.op.clone()).collect()
    }

    /// Validate + apply an op and append it to the log.
    pub fn apply_op(&mut self, op: Op) -> Result<()> {
        let mut trial = self.current.clone();
        let deleted = apply_inner(&mut trial, &op)?;
        self.current = trial;
        self.log.push(LogEntry { op, deleted_text: deleted });
        Ok(())
    }

    /// Reconstruct the document at `version` by replaying the first
    /// `version` logged ops from the initial state.
    pub fn snapshot_at(&self, version: u64) -> Result<Document> {
        if version > self.log.len() as u64 {
            return Err(DocsError::VersionOutOfRange { version, log_len: self.log.len() });
        }
        let mut doc = self.initial.clone();
        for entry in self.log.iter().take(version as usize) {
            apply(&mut doc, &entry.op)?;
        }
        Ok(doc)
    }

    /// Undo the most recent logged op by generating and applying its
    /// inverse as `actor` at `lamport`. Inverses exist for text
    /// insert/delete; block and format ops return
    /// [`DocsError::UnsupportedUndo`] and leave the history unchanged —
    /// never a silent no-op.
    pub fn undo_last(&mut self, actor: &str, lamport: u64) -> Result<Op> {
        let entry = self.log.last().ok_or(DocsError::InvalidOperation("nothing to undo".into()))?;
        let inverse = match &entry.op {
            Op::InsertText { block, offset, text, .. } => Op::DeleteText {
                block: *block,
                offset: *offset,
                len: char_len(text),
                actor: actor.to_string(),
                lamport,
            },
            Op::DeleteText { block, offset, .. } => {
                let text = entry
                    .deleted_text
                    .clone()
                    .ok_or(DocsError::InvalidOperation("deleted text not recorded".into()))?;
                Op::InsertText { block: *block, offset: *offset, text, actor: actor.to_string(), lamport }
            }
            _ => return Err(DocsError::UnsupportedUndo),
        };
        self.apply_op(inverse.clone())?;
        Ok(inverse)
    }
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub author: String,
    pub text: String,
    /// Unix seconds.
    pub at: i64,
}

/// A comment anchored to a block. The optional `range` is a
/// block-relative character range, **best-effort under edits**: this
/// core does not re-anchor ranges when the anchored block is edited, so
/// a range may drift or fall out of bounds after concurrent edits —
/// consumers must clamp/validate it. The block anchor itself is stable
/// unless the block is deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comment {
    pub id: String,
    pub doc_id: String,
    pub block: usize,
    pub range: Option<(usize, usize)>,
    pub author: String,
    pub text: String,
    /// Unix seconds.
    pub at: i64,
    pub resolved: bool,
    pub replies: Vec<Reply>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommentStore {
    comments: Vec<Comment>,
}

impl CommentStore {
    pub fn new() -> CommentStore {
        CommentStore { comments: Vec::new() }
    }

    pub fn add(&mut self, c: Comment) -> String {
        let id = c.id.clone();
        self.comments.push(c);
        id
    }

    pub fn get(&self, id: &str) -> Option<&Comment> {
        self.comments.iter().find(|c| c.id == id)
    }

    pub fn reply(&mut self, id: &str, reply: Reply) -> Result<()> {
        let c = self
            .comments
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| DocsError::CommentNotFound(id.to_string()))?;
        c.replies.push(reply);
        Ok(())
    }

    pub fn resolve(&mut self, id: &str) -> Result<()> {
        let c = self
            .comments
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| DocsError::CommentNotFound(id.to_string()))?;
        c.resolved = true;
        Ok(())
    }

    pub fn for_doc(&self, doc_id: &str) -> Vec<&Comment> {
        self.comments.iter().filter(|c| c.doc_id == doc_id).collect()
    }
}

// ---------------------------------------------------------------------------
// Suggestions (track-changes-style, spec row X-3)
// ---------------------------------------------------------------------------

/// Lifecycle of a [`Suggestion`]. Transitions are enforced by the
/// core functions below, never by caller care: `Pending` is the only
/// state an accept or reject may act on, so a double-accept (or an
/// accept after a reject, and so on) is impossible by construction —
/// it returns [`DocsError::SuggestionAlreadyResolved`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionState {
    Pending,
    Accepted,
    Rejected,
    /// Accept was attempted but transformation against the ops applied
    /// since `base_revision` showed the suggestion's target was
    /// consumed by a later edit. Terminal: nothing was applied.
    Conflicted,
}

/// A proposed edit, layered on the op log. Proposing NEVER mutates
/// the document: the proposal is only stored here, and the document
/// and its op log are untouched until an accept applies the
/// transformed ops through the normal history apply path.
///
/// Attribution: `author` is the proposer, preserved in this record
/// forever. On accept, the applied ops are logged with their `actor`
/// set to the accepter (`resolved_by`); `applied_ops` holds exactly
/// the ops that were appended to the log, so the suggestion record is
/// the attribution link between the logged edit and its author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    pub id: String,
    pub doc_id: String,
    pub author: String,
    /// Revision of the document the proposed ops were written
    /// against. The ops are a sequence: each assumes the previous
    /// ones have been applied on top of that base state.
    pub base_revision: u64,
    pub ops: Vec<Op>,
    pub state: SuggestionState,
    /// Unix seconds.
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    /// On accept: the transformed ops exactly as appended to the log
    /// (actor = accepter). Empty in every other state.
    #[serde(default)]
    pub applied_ops: Vec<Op>,
    /// On conflict: why the accept could not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_reason: Option<String>,
}

impl Suggestion {
    pub fn new(
        id: impl Into<String>,
        doc_id: impl Into<String>,
        author: impl Into<String>,
        base_revision: u64,
        ops: Vec<Op>,
        now: i64,
    ) -> Suggestion {
        Suggestion {
            id: id.into(),
            doc_id: doc_id.into(),
            author: author.into(),
            base_revision,
            ops,
            state: SuggestionState::Pending,
            created_at: now,
            resolved_by: None,
            resolved_at: None,
            applied_ops: Vec::new(),
            conflict_reason: None,
        }
    }
}

/// Sibling store for suggestions, following the `CommentStore`
/// pattern: suggestions live alongside the document, not inside it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SuggestionStore {
    suggestions: Vec<Suggestion>,
}

impl SuggestionStore {
    pub fn new() -> SuggestionStore {
        SuggestionStore { suggestions: Vec::new() }
    }

    pub fn get(&self, id: &str) -> Option<&Suggestion> {
        self.suggestions.iter().find(|s| s.id == id)
    }

    pub fn for_doc(&self, doc_id: &str) -> Vec<&Suggestion> {
        self.suggestions.iter().filter(|s| s.doc_id == doc_id).collect()
    }
}

/// Transform a whole proposed op sequence against a concurrent op
/// stream, using only the pairwise [`transform`] above (no second
/// transform implementation). The grid pass keeps both sequences
/// aligned: after cell (i, j), proposed op `i` and stream op `j` have
/// each been re-expressed against the other, so later cells compare
/// ops that address the same evolving state.
pub fn transform_sequence(proposed: &[Op], stream: &[Op]) -> Vec<Op> {
    let mut p: Vec<Op> = proposed.to_vec();
    let mut c: Vec<Op> = stream.to_vec();
    for i in 0..p.len() {
        for j in 0..c.len() {
            let new_p = transform(&c[j], &p[i]);
            let new_c = transform(&p[i], &c[j]);
            p[i] = new_p;
            c[j] = new_c;
        }
    }
    p
}

/// Validate and store a proposal. The document and its history are
/// taken by shared reference and are NEVER mutated here (pinned by
/// test): validation replays the proposed ops against a snapshot at
/// `base_revision` only. A proposal whose ops do not apply cleanly,
/// in sequence, on top of that snapshot is a typed error and is not
/// stored.
pub fn propose_suggestion(
    history: &DocHistory,
    store: &mut SuggestionStore,
    mut suggestion: Suggestion,
) -> Result<String> {
    if suggestion.ops.is_empty() {
        return Err(DocsError::InvalidOperation("suggestion carries no operations".into()));
    }
    if suggestion.ops.iter().any(|op| matches!(op, Op::NoOp)) {
        return Err(DocsError::InvalidOperation(
            "no_op is a transform artifact and cannot be proposed".into(),
        ));
    }
    // Suggestions over table *content* (Lane L-131 boundary): the
    // cell and row/column structure ops are NOT proposable. The
    // suggested-view projection addresses text per block, not per
    // cell, so a cell op could not be marked honestly there — the
    // proposal is rejected here, typed, rather than accepted and
    // mangled in the view. Whole-block suggestions over tables and
    // images (InsertBlock / DeleteBlock of the block itself) remain
    // proposable, as do all ops over non-table blocks; a pending
    // table/image block renders in the view as its content.
    if suggestion.ops.iter().any(|op| op.is_table_op()) {
        return Err(DocsError::InvalidOperation(
            "suggestions over table cell or row/column content are not supported: \
             propose a whole-block change, or edit the table directly"
                .into(),
        ));
    }
    if store.get(&suggestion.id).is_some() {
        return Err(DocsError::InvalidOperation(format!(
            "duplicate suggestion id {}",
            suggestion.id
        )));
    }
    if suggestion.base_revision > history.version() {
        return Err(DocsError::VersionOutOfRange {
            version: suggestion.base_revision,
            log_len: history.version() as usize,
        });
    }
    let mut trial = history.snapshot_at(suggestion.base_revision)?;
    for op in &suggestion.ops {
        let before = trial.version;
        apply(&mut trial, op)?;
        if trial.version != before + 1 {
            return Err(DocsError::InvalidOperation(
                "suggestion operation does not change the document".into(),
            ));
        }
    }
    suggestion.state = SuggestionState::Pending;
    suggestion.resolved_by = None;
    suggestion.resolved_at = None;
    suggestion.applied_ops = Vec::new();
    suggestion.conflict_reason = None;
    let id = suggestion.id.clone();
    store.suggestions.push(suggestion);
    Ok(id)
}

/// Accept a pending suggestion: transform its ops against every op
/// logged since its `base_revision` (the core's existing OT, via
/// [`transform_sequence`]), then apply the transformed ops through
/// the history's normal apply path — the accept is an ordinary logged
/// op sequence, indistinguishable in the log from a direct edit
/// except that its ops carry the accepter as `actor` and the
/// suggestion record (author + `applied_ops`) preserves who proposed
/// it. Rejecting a suggestion never goes through here and never
/// touches the document, so acceptance needs no undo machinery.
///
/// Conflict rule (pinned by test): if any transformed op is a `NoOp`
/// (its target region was consumed by a later delete), or a
/// transformed op no longer applies / no longer changes the document,
/// NOTHING is applied — the suggestion moves to
/// [`SuggestionState::Conflicted`] with a recorded reason and this
/// returns [`DocsError::SuggestionConflict`]. An accept never silently
/// applies nothing (or a partial sequence) and claims success.
pub fn accept_suggestion(
    history: &mut DocHistory,
    store: &mut SuggestionStore,
    id: &str,
    accepter: &str,
    now: i64,
) -> Result<Vec<Op>> {
    let idx = store
        .suggestions
        .iter()
        .position(|s| s.id == id)
        .ok_or_else(|| DocsError::SuggestionNotFound(id.to_string()))?;
    if store.suggestions[idx].state != SuggestionState::Pending {
        return Err(DocsError::SuggestionAlreadyResolved(id.to_string()));
    }
    let suggestion = store.suggestions[idx].clone();
    if suggestion.base_revision > history.version() {
        return Err(DocsError::VersionOutOfRange {
            version: suggestion.base_revision,
            log_len: history.version() as usize,
        });
    }
    let log = history.log();
    let stream = &log[suggestion.base_revision as usize..];
    let transformed = transform_sequence(&suggestion.ops, stream);

    let mut conflict: Option<String> = None;
    let mut applied: Vec<Op> = Vec::new();
    let mut trial_history = history.clone();
    if transformed.iter().any(|op| matches!(op, Op::NoOp)) {
        conflict = Some(
            "a proposed operation was fully consumed by a later edit \
             (it transformed to a no-op)"
                .into(),
        );
    } else {
        for op in &transformed {
            let stamped = op.clone().with_actor(accepter);
            let before = trial_history.version();
            match trial_history.apply_op(stamped.clone()) {
                Ok(()) if trial_history.version() == before + 1 => applied.push(stamped),
                Ok(()) => {
                    conflict = Some(
                        "a transformed operation no longer changes the document \
                         (its target was consumed by a later edit)"
                            .into(),
                    );
                    break;
                }
                Err(e) => {
                    conflict = Some(format!("a transformed operation no longer applies: {e}"));
                    break;
                }
            }
        }
    }

    if let Some(reason) = conflict {
        let s = &mut store.suggestions[idx];
        s.state = SuggestionState::Conflicted;
        s.resolved_by = Some(accepter.to_string());
        s.resolved_at = Some(now);
        s.conflict_reason = Some(reason);
        return Err(DocsError::SuggestionConflict(id.to_string()));
    }

    *history = trial_history;
    let s = &mut store.suggestions[idx];
    s.state = SuggestionState::Accepted;
    s.resolved_by = Some(accepter.to_string());
    s.resolved_at = Some(now);
    s.applied_ops = applied.clone();
    Ok(applied)
}

/// Reject a pending suggestion. Never touches the document or its
/// history — there is deliberately no history parameter.
pub fn reject_suggestion(
    store: &mut SuggestionStore,
    id: &str,
    rejecter: &str,
    now: i64,
) -> Result<()> {
    let s = store
        .suggestions
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| DocsError::SuggestionNotFound(id.to_string()))?;
    if s.state != SuggestionState::Pending {
        return Err(DocsError::SuggestionAlreadyResolved(id.to_string()));
    }
    s.state = SuggestionState::Rejected;
    s.resolved_by = Some(rejecter.to_string());
    s.resolved_at = Some(now);
    Ok(())
}

// ---------------------------------------------------------------------------
// Read model: document viewed with pending suggestions marked
// ---------------------------------------------------------------------------

/// How a segment of a [`BlockView`] relates to the stored document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    /// Text of the stored document, untouched by any suggestion.
    Original,
    /// Text a pending suggestion would insert.
    ProposedInsert,
    /// Stored text a pending suggestion would delete.
    ProposedDelete,
    /// Stored text a pending suggestion would reformat.
    ProposedFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSegment {
    pub kind: SegmentKind,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockView {
    /// Index of the block in the stored document. For a block a
    /// suggestion would insert, the index it would be inserted at.
    pub block_index: usize,
    /// Block kind name (`paragraph`, `heading`, `list`, `code`,
    /// `quote`, `table`, `image`) — the same names as the block
    /// model's tags.
    pub kind: String,
    /// Set when this whole block is a pending suggestion's insert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inserted_by: Option<String>,
    pub segments: Vec<ViewSegment>,
}

/// The document rendered with its pending suggestions marked, as
/// data. This is a projection only: building it mutates nothing, and
/// the stored document (and therefore the Markdown/HTML exporters,
/// which render the stored document) never contain proposed text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentView {
    pub doc_id: String,
    pub revision: u64,
    pub blocks: Vec<BlockView>,
}

fn block_plain_text(block: &Block) -> String {
    match block {
        Block::Paragraph { runs } | Block::Heading { runs, .. } | Block::Quote { runs } => {
            runs_plain_text(runs)
        }
        Block::Code { text } => text.clone(),
        Block::List { items, .. } => {
            items.iter().map(|item| runs_plain_text(item)).collect::<Vec<_>>().join("\n")
        }
        Block::Table { rows } => rows
            .iter()
            .map(|row| row.iter().map(|cell| runs_plain_text(cell)).collect::<Vec<_>>().join(" | "))
            .collect::<Vec<_>>()
            .join("\n"),
        Block::Image { reference, alt, .. } => {
            if alt.is_empty() {
                reference.clone()
            } else {
                alt.clone()
            }
        }
    }
}

fn block_kind_name(block: &Block) -> &'static str {
    match block {
        Block::Paragraph { .. } => "paragraph",
        Block::Heading { .. } => "heading",
        Block::List { .. } => "list",
        Block::Code { .. } => "code",
        Block::Quote { .. } => "quote",
        Block::Table { .. } => "table",
        Block::Image { .. } => "image",
    }
}

fn push_char_segment(
    segments: &mut Vec<ViewSegment>,
    kind: SegmentKind,
    suggestion_id: &Option<String>,
    ch: char,
) {
    if let Some(last) = segments.last_mut() {
        if last.kind == kind && &last.suggestion_id == suggestion_id {
            last.text.push(ch);
            return;
        }
    }
    segments.push(ViewSegment { kind, text: ch.to_string(), suggestion_id: suggestion_id.clone() });
}

/// Build the [`DocumentView`] for a history plus its suggestion
/// store. Each pending suggestion's ops are transformed against the
/// ops logged since its base revision (the same transformation an
/// accept would use), so the marks show where the proposal lands on
/// the CURRENT document, not on its stale base.
///
/// Documented limitation of this projection: within one multi-op
/// suggestion, each op is marked in current-document coordinates.
/// An op whose target is text that an earlier op of the SAME
/// suggestion inserted has no current-document position and is not
/// separately marked (the earlier insert itself is marked). The
/// accept path — transform plus sequential apply through the
/// history — is authoritative for sequence semantics; this view is
/// a display projection only.
pub fn view_with_suggestions(history: &DocHistory, store: &SuggestionStore) -> DocumentView {
    use std::collections::{BTreeMap, HashMap};
    let doc = history.document();
    let log = history.log();

    // Per-block overlays, in suggestion store order (deterministic).
    let mut text_inserts: BTreeMap<usize, Vec<(usize, String, String)>> = BTreeMap::new();
    let mut ranges: Vec<(usize, usize, usize, SegmentKind, String)> = Vec::new();
    let mut block_deletes: HashMap<usize, String> = HashMap::new();
    let mut block_inserts: BTreeMap<usize, Vec<(String, Block)>> = BTreeMap::new();

    for s in store.for_doc(&doc.id) {
        if s.state != SuggestionState::Pending {
            continue;
        }
        if s.base_revision as usize > log.len() {
            continue;
        }
        let transformed = transform_sequence(&s.ops, &log[s.base_revision as usize..]);
        for op in transformed {
            match op {
                Op::InsertText { block, offset, text, .. } => {
                    text_inserts.entry(block).or_default().push((offset, s.id.clone(), text));
                }
                Op::DeleteText { block, offset, len, .. } if len > 0 => {
                    ranges.push((block, offset, offset + len, SegmentKind::ProposedDelete, s.id.clone()));
                }
                Op::FormatRange { block, start, end, .. } if start < end => {
                    ranges.push((block, start, end, SegmentKind::ProposedFormat, s.id.clone()));
                }
                Op::DeleteBlock { index, .. } => {
                    block_deletes.entry(index).or_insert_with(|| s.id.clone());
                }
                Op::InsertBlock { index, block, .. } => {
                    block_inserts.entry(index).or_default().push((s.id.clone(), block));
                }
                _ => {}
            }
        }
    }

    let mut out_blocks: Vec<BlockView> = Vec::new();
    for i in 0..=doc.blocks.len() {
        if let Some(list) = block_inserts.get(&i) {
            for (sid, block) in list {
                out_blocks.push(BlockView {
                    block_index: i,
                    kind: block_kind_name(block).to_string(),
                    inserted_by: Some(sid.clone()),
                    segments: vec![ViewSegment {
                        kind: SegmentKind::ProposedInsert,
                        text: block_plain_text(block),
                        suggestion_id: Some(sid.clone()),
                    }],
                });
            }
        }
        if i == doc.blocks.len() {
            break;
        }
        let block = &doc.blocks[i];
        let text = block_plain_text(block);
        let chars: Vec<char> = text.chars().collect();
        let mut tags: Vec<(SegmentKind, Option<String>)> =
            vec![(SegmentKind::Original, None); chars.len()];
        if let Some(sid) = block_deletes.get(&i) {
            for t in tags.iter_mut() {
                *t = (SegmentKind::ProposedDelete, Some(sid.clone()));
            }
        }
        for (b, start, end, kind, sid) in &ranges {
            if *b == i {
                for p in *start..(*end).min(chars.len()) {
                    if tags[p].0 == SegmentKind::Original {
                        tags[p] = (*kind, Some(sid.clone()));
                    }
                }
            }
        }
        let mut inserts_at: BTreeMap<usize, Vec<ViewSegment>> = BTreeMap::new();
        if let Some(list) = text_inserts.get(&i) {
            for (offset, sid, text) in list {
                inserts_at.entry((*offset).min(chars.len())).or_default().push(ViewSegment {
                    kind: SegmentKind::ProposedInsert,
                    text: text.clone(),
                    suggestion_id: Some(sid.clone()),
                });
            }
        }
        let mut segments: Vec<ViewSegment> = Vec::new();
        for pos in 0..=chars.len() {
            if let Some(segs) = inserts_at.get(&pos) {
                segments.extend(segs.iter().cloned());
            }
            if pos == chars.len() {
                break;
            }
            let (kind, sid) = tags[pos].clone();
            push_char_segment(&mut segments, kind, &sid, chars[pos]);
        }
        if segments.is_empty() {
            segments.push(ViewSegment { kind: SegmentKind::Original, text: String::new(), suggestion_id: None });
        }
        out_blocks.push(BlockView {
            block_index: i,
            kind: block_kind_name(block).to_string(),
            inserted_by: None,
            segments,
        });
    }

    DocumentView { doc_id: doc.id.clone(), revision: history.version(), blocks: out_blocks }
}

// ---------------------------------------------------------------------------
// Export: Markdown + minimal HTML (deterministic)
// ---------------------------------------------------------------------------

fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\\' | '`' | '*' | '_' | '[' | ']') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn runs_to_markdown(runs: &[Run]) -> String {
    let mut out = String::new();
    for r in runs {
        let mut s = md_escape(&r.text);
        if r.bold && r.italic {
            s = format!("***{s}***");
        } else if r.bold {
            s = format!("**{s}**");
        } else if r.italic {
            s = format!("*{s}*");
        }
        if r.underline {
            s = format!("<u>{s}</u>");
        }
        if let Some(url) = &r.link {
            s = format!("[{s}]({url})");
        }
        out.push_str(&s);
    }
    out
}

/// Markdown for one table cell: the runs go through the same
/// [`runs_to_markdown`] as body text (no second formatter), then the
/// two characters that would break a pipe table are neutralised in
/// the rendered cell: `|` becomes `\|` and a newline becomes a
/// space. (A literal backslash already in the text was escaped by
/// `md_escape` on the way through, so the `\|` introduced here is
/// unambiguous.)
fn runs_to_markdown_cell(runs: &[Run]) -> String {
    runs_to_markdown(runs).replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Markdown image syntax for an image block. The alt text takes the
/// same escaping as the cell rule above (it sits inside `![...]`,
/// where `]` and `|` would break the construct; newlines become
/// spaces). The reference is emitted verbatim, exactly as link
/// targets are in [`runs_to_markdown`].
fn image_to_markdown(reference: &str, alt: &str) -> String {
    let alt = md_escape(alt).replace('|', "\\|").replace(['\n', '\r'], " ");
    format!("![{alt}]({reference})")
}

/// Render the document to Markdown. Blocks are joined by a blank line
/// and the output ends with exactly one newline. A table renders as
/// a pipe table whose first row is the header row.
pub fn to_markdown(doc: &Document) -> String {
    let mut parts: Vec<String> = Vec::new();
    for b in &doc.blocks {
        parts.push(match b {
            Block::Heading { level, runs } => {
                format!("{} {}", "#".repeat((*level).clamp(1, 6) as usize), runs_to_markdown(runs))
            }
            Block::Paragraph { runs } => runs_to_markdown(runs),
            Block::Quote { runs } => format!("> {}", runs_to_markdown(runs)),
            Block::Code { text } => format!("```\n{text}\n```"),
            Block::List { ordered, items } => {
                let mut lines = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    if *ordered {
                        lines.push(format!("{}. {}", i + 1, runs_to_markdown(item)));
                    } else {
                        lines.push(format!("- {}", runs_to_markdown(item)));
                    }
                }
                lines.join("\n")
            }
            Block::Table { rows } => {
                let mut lines = Vec::new();
                for (i, row) in rows.iter().enumerate() {
                    let cells: Vec<String> = row.iter().map(|cell| runs_to_markdown_cell(cell)).collect();
                    lines.push(format!("| {} |", cells.join(" | ")));
                    if i == 0 {
                        lines.push(format!("|{}|", vec![" --- "; row.len()].join("|")));
                    }
                }
                lines.join("\n")
            }
            Block::Image { reference, alt, .. } => image_to_markdown(reference, alt),
        });
    }
    let mut out = parts.join("\n\n");
    out.push('\n');
    out
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn runs_to_html(runs: &[Run]) -> String {
    let mut out = String::new();
    for r in runs {
        let mut s = html_escape(&r.text);
        if r.underline {
            s = format!("<u>{s}</u>");
        }
        if r.italic {
            s = format!("<em>{s}</em>");
        }
        if r.bold {
            s = format!("<strong>{s}</strong>");
        }
        if let Some(url) = &r.link {
            s = format!("<a href=\"{}\">{s}</a>", html_escape(url));
        }
        out.push_str(&s);
    }
    out
}

/// HTML for an image block. The reference and alt are attribute
/// values, so both go through [`html_escape`] (which escapes `"`,
/// `<`, `>` and `&`): an alt or reference containing `<` or a quote
/// cannot break out of the tag. A `|` needs no escaping in HTML.
/// Dimensions, when present, render as `width` / `height`
/// attributes in that order.
fn image_to_html(reference: &str, alt: &str, width: Option<u32>, height: Option<u32>) -> String {
    let mut s = format!("<img src=\"{}\" alt=\"{}\"", html_escape(reference), html_escape(alt));
    if let Some(w) = width {
        s.push_str(&format!(" width=\"{w}\""));
    }
    if let Some(h) = height {
        s.push_str(&format!(" height=\"{h}\""));
    }
    s.push('>');
    s
}

/// Render the document to a minimal, deterministic HTML fragment.
/// Blocks are joined by single newlines; output ends with one newline.
/// A table's first row renders as header cells (`<th>`), the rest
/// as `<td>`; cell runs go through the same [`runs_to_html`] as body
/// text, so cell text is HTML-escaped exactly like body text.
pub fn to_html(doc: &Document) -> String {
    let mut parts: Vec<String> = Vec::new();
    for b in &doc.blocks {
        parts.push(match b {
            Block::Heading { level, runs } => {
                let l = (*level).clamp(1, 6);
                format!("<h{l}>{}</h{l}>", runs_to_html(runs))
            }
            Block::Paragraph { runs } => format!("<p>{}</p>", runs_to_html(runs)),
            Block::Quote { runs } => format!("<blockquote>{}</blockquote>", runs_to_html(runs)),
            Block::Code { text } => format!("<pre><code>{}</code></pre>", html_escape(text)),
            Block::List { ordered, items } => {
                let tag = if *ordered { "ol" } else { "ul" };
                let mut s = format!("<{tag}>");
                for item in items {
                    s.push_str(&format!("\n<li>{}</li>", runs_to_html(item)));
                }
                s.push_str(&format!("\n</{tag}>"));
                s
            }
            Block::Table { rows } => {
                let mut s = "<table>".to_string();
                for (i, row) in rows.iter().enumerate() {
                    let tag = if i == 0 { "th" } else { "td" };
                    s.push_str("\n<tr>");
                    for cell in row {
                        s.push_str(&format!("<{tag}>{}</{tag}>", runs_to_html(cell)));
                    }
                    s.push_str("</tr>");
                }
                s.push_str("\n</table>");
                s
            }
            Block::Image { reference, alt, width, height } => {
                image_to_html(reference, alt, *width, *height)
            }
        });
    }
    let mut out = parts.join("\n");
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// Export: DOCX (OOXML package) — spec row X-7, emit only (Lane L-132)
//
// A `.docx` is a ZIP archive of XML parts. This workspace's dependency
// set contains no ZIP or compression crate and none may be added, so
// the package is written by the hand-rolled STORED (uncompressed,
// method 0) ZIP writer ([`zip_stored`]) with a table-driven CRC-32
// ([`crc32`]). STORED entries are valid ZIP that OOXML readers
// accept; the only cost is size (no compression), never correctness.
// The writer was written here, in the docs core, because Docs was
// its first consumer, as a reusable, format-agnostic entry-list
// writer; in Lane L-133 it was lifted verbatim into the shared
// `il-zip` crate (as the L-132 lane recommended) so the Sheets
// `.xlsx` exporter (row X-7's other half) builds on the same writer
// over a different part set rather than a copy, and it is
// re-exported from this crate unchanged.
//
// Byte determinism (the calendar core's ICS determinism is the house
// precedent): every entry carries the same fixed DOS timestamp
// (1980-01-01 00:00:00, the earliest representable DOS date), entries
// are written in a fixed order, and hyperlink relationship ids are
// assigned in document order of first appearance — the same document
// always exports to identical bytes (pinned by test).
//
// Feature mapping (core model -> WordprocessingML construct). Every
// lossy mapping is named, here and in the lane report:
//
// | Model feature | OOXML construct |
// |---|---|
// | Heading level L | paragraph with `w:pStyle` `Heading{L}`, L clamped to 1..=6 (the same clamp as the Markdown/HTML exporters) — levels above 6 lose their exact level |
// | Paragraph | `w:p` of runs |
// | Run bold / italic / underline | `w:rPr` children `w:b` / `w:i` / `w:u w:val="single"` (emitted in schema order: `w:rFonts`, `w:b`, `w:i`, `w:u`) |
// | Run link | the run wrapped in `w:hyperlink` with `r:id` naming an external hyperlink relationship in `word/_rels/document.xml.rels`; one relationship per DISTINCT link target, in first-appearance order |
// | List (ordered / unordered) | LOSSY: one paragraph per item with a literal text prefix (`1. `, `2. `, ... / `• `) — not WordprocessingML numbering. Deliberate: the core's list model is a flat item list with no nesting, level or start-offset state to preserve, and literal prefixes keep `word/_rels/document.xml.rels` strictly hyperlink-scoped (it exists if and only if the document has links). What is lost: Word does not treat the items as a list (no renumbering, no list restyling) and ordered numbers are frozen text |
// | Code block | one paragraph per line; each line's run carries a monospace `w:rFonts` (Consolas) run property |
// | Quote | paragraph with `w:pStyle` `Quote` |
// | Table | `w:tbl` with `w:tr` / `w:tc`; each cell's content is one paragraph of runs. First-row header marking: YES — the first row carries `w:tblHeader` (it repeats as a header row across page breaks, matching the Markdown/HTML exporters' first-row-as-header treatment); no shading or bolding is invented beyond the runs' own attributes |
// | Image (reference-only) | LOSSY: a plain paragraph carrying the same placeholder text as the service's plain-text export (`[Image: alt (reference)]`, or `[Image: reference]` with empty alt). A `.docx` cannot reference an external image by an opaque Drive/blob id, and embedding image bytes the document does not hold would fabricate content — so the reference survives as text and the image itself, plus any stated dimensions, does not |
// | Document title | not carried: the Markdown/HTML exporters render blocks only, and so does this one; no core-properties part is emitted |
//
// Package parts, in entry order: `[Content_Types].xml`, `_rels/.rels`,
// `word/document.xml`, and — only when the document contains at least
// one link — `word/_rels/document.xml.rels`. A document with no links
// has NO `word/_rels/document.xml.rels` part (pinned by test). The
// paragraph styles named above (`Heading1`..`Heading6`, `Quote`) are
// WordprocessingML built-in style ids; no `word/styles.xml` part is
// emitted in this minimum viable package.
//
// XML correctness: all text and attribute values go through the same
// escaper as the HTML exporter ([`html_escape`]: `&`, `<`, `>`, `"`).
// A `w:t` segment carries `xml:space="preserve"` exactly when its
// first or last character is a space or tab (the whitespace Word
// would otherwise trim). A newline inside run text becomes `w:br`
// between `w:t` segments. Runs with empty text are skipped.
// ---------------------------------------------------------------------------

/// The ZIP writer and CRC-32 this exporter uses now live in the
/// shared `il-zip` crate (extracted verbatim in Lane L-133, on the
/// L-132 lane's recommendation, so the Sheets `.xlsx` exporter
/// builds on the same writer instead of a copy). They are
/// re-exported here so this crate's public surface — and its
/// `.docx` bytes — are unchanged by the move.
pub use il_zip::{crc32, inflate, zip_read, zip_read_stored, zip_stored, InflateError, ZipError};

const DOCX_XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";

/// Run properties for one run, in WordprocessingML schema order
/// (`w:rFonts`, `w:b`, `w:i`, `w:u`). Empty string when the run is
/// plain and not monospace.
fn docx_run_props(run: &Run, monospace: bool) -> String {
    if !monospace && !run.bold && !run.italic && !run.underline {
        return String::new();
    }
    let mut s = String::from("<w:rPr>");
    if monospace {
        s.push_str("<w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\" w:cs=\"Consolas\"/>");
    }
    if run.bold {
        s.push_str("<w:b/>");
    }
    if run.italic {
        s.push_str("<w:i/>");
    }
    if run.underline {
        s.push_str("<w:u w:val=\"single\"/>");
    }
    s.push_str("</w:rPr>");
    s
}

/// Run text as `w:t` segments joined by `w:br` (one segment per line).
/// A segment carries `xml:space="preserve"` exactly when its first or
/// last character is a space or tab.
fn docx_text(text: &str) -> String {
    let mut out = String::new();
    for (i, segment) in text.split('\n').enumerate() {
        if i > 0 {
            out.push_str("<w:br/>");
        }
        if segment.is_empty() {
            continue;
        }
        let preserve = segment.starts_with([' ', '\t']) || segment.ends_with([' ', '\t']);
        if preserve {
            out.push_str("<w:t xml:space=\"preserve\">");
        } else {
            out.push_str("<w:t>");
        }
        out.push_str(&html_escape(segment));
        out.push_str("</w:t>");
    }
    out
}

/// One run as WordprocessingML: a `w:r`, wrapped in `w:hyperlink` when
/// the run carries a link. Link targets are collected into `links`
/// (distinct, first-appearance order) and the relationship id is the
/// target's 1-based position (`rId1`, `rId2`, ...).
fn docx_run(run: &Run, monospace: bool, links: &mut Vec<String>) -> String {
    if run.text.is_empty() {
        return String::new();
    }
    let inner = format!("<w:r>{}{}</w:r>", docx_run_props(run, monospace), docx_text(&run.text));
    match &run.link {
        None => inner,
        Some(url) => {
            let idx = match links.iter().position(|u| u == url) {
                Some(i) => i,
                None => {
                    links.push(url.clone());
                    links.len() - 1
                }
            };
            format!("<w:hyperlink r:id=\"rId{}\">{inner}</w:hyperlink>", idx + 1)
        }
    }
}

fn docx_runs(runs: &[Run], links: &mut Vec<String>) -> String {
    runs.iter().map(|r| docx_run(r, false, links)).collect()
}

/// One paragraph. `style` is a built-in style id (`Heading1`, `Quote`,
/// ...). A paragraph with no style and no content is `<w:p/>`.
fn docx_paragraph(style: Option<&str>, runs: &[Run], links: &mut Vec<String>) -> String {
    let body = docx_runs(runs, links);
    if style.is_none() && body.is_empty() {
        return "<w:p/>".to_string();
    }
    let ppr = match style {
        Some(s) => format!("<w:pPr><w:pStyle w:val=\"{s}\"/></w:pPr>"),
        None => String::new(),
    };
    format!("<w:p>{ppr}{body}</w:p>")
}

/// One block as WordprocessingML body content (a list or code block
/// yields several paragraphs; a table yields one `w:tbl`).
fn docx_block(block: &Block, links: &mut Vec<String>) -> String {
    match block {
        Block::Heading { level, runs } => {
            let style = format!("Heading{}", (*level).clamp(1, 6));
            docx_paragraph(Some(&style), runs, links)
        }
        Block::Paragraph { runs } => docx_paragraph(None, runs, links),
        Block::Quote { runs } => docx_paragraph(Some("Quote"), runs, links),
        Block::List { ordered, items } => {
            let mut out = String::new();
            for (i, item) in items.iter().enumerate() {
                let prefix = if *ordered { format!("{}. ", i + 1) } else { "• ".to_string() };
                let prefix_run = Run::plain(prefix);
                out.push_str("<w:p>");
                out.push_str(&docx_run(&prefix_run, false, links));
                out.push_str(&docx_runs(item, links));
                out.push_str("</w:p>");
            }
            out
        }
        Block::Code { text } => {
            let mut out = String::new();
            for line in text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.is_empty() {
                    out.push_str("<w:p/>");
                } else {
                    let run = Run::plain(line);
                    out.push_str(&format!("<w:p>{}</w:p>", docx_run(&run, true, links)));
                }
            }
            out
        }
        Block::Table { rows } => {
            let mut out = String::from("<w:tbl><w:tblPr><w:tblW w:w=\"0\" w:type=\"auto\"/></w:tblPr>");
            for (i, row) in rows.iter().enumerate() {
                out.push_str("<w:tr>");
                if i == 0 {
                    out.push_str("<w:trPr><w:tblHeader w:val=\"true\"/></w:trPr>");
                }
                for cell in row {
                    out.push_str("<w:tc>");
                    out.push_str(&docx_paragraph(None, cell, links));
                    out.push_str("</w:tc>");
                }
                out.push_str("</w:tr>");
            }
            out.push_str("</w:tbl>");
            out
        }
        Block::Image { reference, alt, .. } => {
            // Reference-only (see the mapping table above): the image
            // is a placeholder paragraph in the plain-text export's
            // exact form; dimensions are not carried.
            let text = if alt.is_empty() {
                format!("[Image: {reference}]")
            } else {
                format!("[Image: {alt} ({reference})]")
            };
            docx_paragraph(None, &[Run::plain(text)], links)
        }
    }
}

/// Render the document as a `.docx` package (OOXML emit, spec row
/// X-7). See the section docs above for the feature mapping, the
/// lossy mappings, and the determinism rules.
pub fn to_docx(doc: &Document) -> Vec<u8> {
    let mut links: Vec<String> = Vec::new();
    let mut body = String::new();
    for b in &doc.blocks {
        body.push_str(&docx_block(b, &mut links));
    }
    let document_xml = format!(
        "{DOCX_XML_DECL}<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><w:body>{body}</w:body></w:document>"
    );
    let content_types = format!(
        "{DOCX_XML_DECL}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>"
    );
    let root_rels = format!(
        "{DOCX_XML_DECL}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>"
    );
    let doc_rels: String;
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document_xml.as_bytes()),
    ];
    if !links.is_empty() {
        let mut rels = format!("{DOCX_XML_DECL}<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">");
        for (i, url) in links.iter().enumerate() {
            rels.push_str(&format!(
                "<Relationship Id=\"rId{}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"{}\" TargetMode=\"External\"/>",
                i + 1,
                html_escape(url)
            ));
        }
        rels.push_str("</Relationships>");
        doc_rels = rels;
        entries.push(("word/_rels/document.xml.rels", doc_rels.as_bytes()));
    }
    zip_stored(&entries)
}

// ---------------------------------------------------------------------------
// Export: PDF via the print pipeline — spec row X-7, emit only
// (Lane L-154)
//
// A `.pdf` here is a hand-rolled PDF 1.4 file: Catalog -> Pages ->
// one Page + one content stream per sheet, plus font objects for
// six of the 14 standard Type1 fonts (Helvetica, Helvetica-Bold,
// Helvetica-Oblique, Helvetica-BoldOblique, Courier, Courier-Bold),
// which PDF readers supply themselves, so nothing is embedded. The
// cross-reference table and trailer are computed by hand from the
// exact byte offsets of the objects as written, and a test parses
// the output back to prove every offset points at its object.
//
// This tree has no DEFLATE *compressor* for emit (the DOCX/XLSX
// importers' inflater in `il-zip` only decodes), so content
// streams are written UNCOMPRESSED: valid PDF, larger files,
// never a correctness cost.
//
// Byte determinism (the house rule, as for DOCX/ICS): the Info
// dictionary carries a fixed Producer/Creator string, there are no
// timestamps, no document IDs and no random bytes — the same
// document always exports to identical bytes (pinned by test).
//
// Layout (the print-pipeline choices, stated once here): US Letter
// (612x792 pt) with 72 pt margins on all sides, so the text measure
// is 468 pt. Body text is Helvetica 11/15; headings are
// Helvetica-Bold at 24/20/16/14/12/11 for levels 1..=6 (the same
// 1..=6 clamp as the other exporters); quotes are indented 18 pt
// with a left rule and an oblique base; code is Courier 9/12;
// tables are 10/13. A centred "Page N of M" footer in Helvetica 9
// sits in the bottom margin: the emitter lays out every page
// first, then stamps the numbers, because it generates the bytes
// itself and knows M before anything is serialised.
//
// Feature mapping (core model -> PDF rendering). Every lossy
// mapping is named, here and in the lane report:
//
// | Model feature | PDF rendering |
// |---|---|
// | Heading level L | Helvetica-Bold text at the size above, L clamped to 1..=6 |
// | Paragraph | word-wrapped Helvetica text (wrap algorithm below) |
// | Run bold / italic | font selection: Helvetica-Bold / -Oblique / -BoldOblique (Courier-Bold for bold code; the font set has no Courier-Oblique, so italic inside code is not distinguished — named loss) |
// | Run underline | a 0.5 pt rule drawn under exactly the run's laid-out span |
// | Run link | the run's text, followed by ` (target)` in unformatted text — the print-pipeline-honest choice: a paper reader cannot click, so the target must be visible on the page. NO link annotation is emitted |
// | List (ordered / unordered) | one entry per item with a literal text prefix (`1. `, `2. `, ... / `• `) in a hanging indent measured from the widest prefix — the same literal-prefix posture as the DOCX emitter |
// | Code block | Courier, one model line per visual line, HARD-WRAPPED BY CHARACTERS at the measure (spaces preserved, tabs expanded to 4 spaces) — a code line is never clipped and never overflows |
// | Quote | indented 18 pt, oblique base, thin left rule |
// | Table | a ruled grid: equal column shares of the measure (the model carries no column widths), cell text word-wrapped inside 4 pt cell padding, every row-line boxed so a row split across pages keeps its rules on both pages. First-row header marking: NONE invented — cell runs render with exactly their own attributes, as in the DOCX emitter |
// | Image (reference-only) | a bordered placeholder box (full measure, 72 pt tall) carrying the same placeholder text as the plain-text export (`[Image: alt (reference)]`, or `[Image: reference]` with empty alt), word-wrapped inside the box and clipped after 4 lines. The model holds references, not bytes, so there is nothing to embed — fabricating image content would be worse than the box |
// | Document title | not carried, exactly as in the Markdown/HTML/DOCX exporters: blocks only |
//
// Pagination: blocks are first reduced to line-granular items
// (wrapped text lines, table row-lines, the image box), so a block
// taller than a page splits by lines across pages — it can neither
// overflow the page nor loop. An item that does not fit in the
// remaining space moves to the next page; spacing items are
// dropped at a page top.
//
// Wrapping uses the real Helvetica AFM widths (a hand-authored
// table for the printable ASCII range, from the standard Adobe
// metrics; Courier is fixed at 600 units). Bold text is measured
// with a 2% safety margin over the regular widths. Non-ASCII
// WinAnsi glyphs are measured by their base letter's width (or the
// common 556 units when unknown) — an approximation, stated here;
// the pinned wrap guarantee is exercised on ASCII text. A single
// word longer than the measure is hard-split by characters, so a
// wrapped line never exceeds the measure.
//
// Text encoding: WinAnsiEncoding throughout. Substitution policy
// (DOCUMENTED, never silent): a character with no WinAnsi glyph —
// anything outside the WinAnsi repertoire, e.g. CJK or emoji — is
// rendered as `?`, and every distinct such character in the
// document is reported by [`pdf_substituted_characters`], which a
// caller (the docs service, a UI) can surface so the loss is
// visible. Layout whitespace is not substitution: `\n` is a line
// break, `\r` is dropped (so CRLF reads as one break), `\t` is a
// space (4 spaces in code). PDF literal strings escape `(`, `)`
// and `\`, and every byte outside printable ASCII is written as an
// octal escape, so substituted/escaped content cannot corrupt the
// stream structure.
//
// PDF IMPORT IS OUT OF SCOPE for this slice (coordinator
// decision): the spec frames PDF via the print pipeline (export),
// and arbitrary PDF text extraction needs font/ToUnicode machinery
// disproportionate to it. It is a named remainder, never faked —
// there is deliberately no `from_pdf` in this crate.
// ---------------------------------------------------------------------------

const PDF_PAGE_W: f32 = 612.0;
const PDF_PAGE_H: f32 = 792.0;
const PDF_MARGIN: f32 = 72.0;
/// Text measure: page width minus both margins (468 pt).
const PDF_TEXT_W: f32 = PDF_PAGE_W - 2.0 * PDF_MARGIN;
/// Y of the top of the content area (PDF coordinates, origin at
/// the page's bottom-left).
const PDF_TOP: f32 = PDF_PAGE_H - PDF_MARGIN;
/// Y of the bottom of the content area.
const PDF_BOTTOM: f32 = PDF_MARGIN;
const PDF_BODY_SIZE: f32 = 11.0;
const PDF_BODY_LEADING: f32 = 15.0;

/// One of the six standard Type1 fonts this emitter uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdfFont {
    Helvetica,
    HelveticaBold,
    HelveticaOblique,
    HelveticaBoldOblique,
    Courier,
    CourierBold,
}

impl PdfFont {
    fn all() -> [PdfFont; 6] {
        [
            PdfFont::Helvetica,
            PdfFont::HelveticaBold,
            PdfFont::HelveticaOblique,
            PdfFont::HelveticaBoldOblique,
            PdfFont::Courier,
            PdfFont::CourierBold,
        ]
    }
    /// Resource name in each Page's font dictionary (`/F1`..`/F6`).
    fn resource(self) -> &'static str {
        match self {
            PdfFont::Helvetica => "F1",
            PdfFont::HelveticaBold => "F2",
            PdfFont::HelveticaOblique => "F3",
            PdfFont::HelveticaBoldOblique => "F4",
            PdfFont::Courier => "F5",
            PdfFont::CourierBold => "F6",
        }
    }
    fn base_font(self) -> &'static str {
        match self {
            PdfFont::Helvetica => "Helvetica",
            PdfFont::HelveticaBold => "Helvetica-Bold",
            PdfFont::HelveticaOblique => "Helvetica-Oblique",
            PdfFont::HelveticaBoldOblique => "Helvetica-BoldOblique",
            PdfFont::Courier => "Courier",
            PdfFont::CourierBold => "Courier-Bold",
        }
    }
    fn is_bold(self) -> bool {
        matches!(self, PdfFont::HelveticaBold | PdfFont::HelveticaBoldOblique | PdfFont::CourierBold)
    }
    fn is_mono(self) -> bool {
        matches!(self, PdfFont::Courier | PdfFont::CourierBold)
    }
}

/// Font selection for one character: bold/italic pick the Helvetica
/// variant; in a monospace context bold picks Courier-Bold and
/// italic is not distinguished (no Courier-Oblique in the set).
fn pdf_font_for(bold: bool, italic: bool, mono: bool) -> PdfFont {
    if mono {
        if bold {
            PdfFont::CourierBold
        } else {
            PdfFont::Courier
        }
    } else {
        match (bold, italic) {
            (true, true) => PdfFont::HelveticaBoldOblique,
            (true, false) => PdfFont::HelveticaBold,
            (false, true) => PdfFont::HelveticaOblique,
            (false, false) => PdfFont::Helvetica,
        }
    }
}

/// The WinAnsi byte for a character, or `None` when WinAnsi has no
/// glyph for it (the substitution case — see the section docs).
fn winansi_byte(ch: char) -> Option<u8> {
    match ch {
        ' '..='~' => Some(ch as u32 as u8),
        // Latin-1 supplement: WinAnsi agrees with Unicode here.
        '\u{00A0}'..='\u{00FF}' => Some(ch as u32 as u8),
        '\u{20AC}' => Some(0x80), // €
        '\u{201A}' => Some(0x82), // ‚
        '\u{0192}' => Some(0x83), // ƒ
        '\u{201E}' => Some(0x84), // „
        '\u{2026}' => Some(0x85), // …
        '\u{2020}' => Some(0x86), // †
        '\u{2021}' => Some(0x87), // ‡
        '\u{02C6}' => Some(0x88), // ˆ
        '\u{2030}' => Some(0x89), // ‰
        '\u{0160}' => Some(0x8A), // Š
        '\u{2039}' => Some(0x8B), // ‹
        '\u{0152}' => Some(0x8C), // Œ
        '\u{017D}' => Some(0x8E), // Ž
        '\u{2018}' => Some(0x91), // '
        '\u{2019}' => Some(0x92), // '
        '\u{201C}' => Some(0x93), // "
        '\u{201D}' => Some(0x94), // "
        '\u{2022}' => Some(0x95), // •
        '\u{2013}' => Some(0x96), // –
        '\u{2014}' => Some(0x97), // —
        '\u{02DC}' => Some(0x98), // ˜
        '\u{2122}' => Some(0x99), // ™
        '\u{0161}' => Some(0x9A), // š
        '\u{203A}' => Some(0x9B), // ›
        '\u{0153}' => Some(0x9C), // œ
        '\u{017E}' => Some(0x9E), // ž
        '\u{0178}' => Some(0x9F), // Ÿ
        _ => None,
    }
}

/// Encode text to WinAnsi bytes under the documented substitution
/// policy: a character with no WinAnsi glyph becomes `?`.
fn pdf_encode(text: &str) -> Vec<u8> {
    text.chars().map(|c| winansi_byte(c).unwrap_or(b'?')).collect()
}

/// Every distinct character in the document that PDF export will
/// substitute with `?` under the WinAnsi policy (see the PDF
/// section docs), sorted by code point. Layout whitespace (`\n`,
/// `\r`, `\t`) is not substitution and is not reported. An empty
/// result means the export is glyph-lossless. This is the honest
/// mechanism the brief requires: substitution is countable and
/// surfacable, never silent.
pub fn pdf_substituted_characters(doc: &Document) -> Vec<char> {
    fn scan(text: &str, set: &mut std::collections::BTreeSet<char>) {
        for ch in text.chars() {
            if !matches!(ch, '\n' | '\r' | '\t') && winansi_byte(ch).is_none() {
                set.insert(ch);
            }
        }
    }
    fn scan_runs(runs: &[Run], set: &mut std::collections::BTreeSet<char>) {
        for r in runs {
            scan(&r.text, set);
            if let Some(url) = &r.link {
                scan(url, set);
            }
        }
    }
    let mut set = std::collections::BTreeSet::new();
    for b in &doc.blocks {
        match b {
            Block::Paragraph { runs } | Block::Heading { runs, .. } | Block::Quote { runs } => {
                scan_runs(runs, &mut set)
            }
            Block::List { items, .. } => {
                for item in items {
                    scan_runs(item, &mut set);
                }
            }
            Block::Code { text } => scan(text, &mut set),
            Block::Table { rows } => {
                for row in rows {
                    for cell in row {
                        scan_runs(cell, &mut set);
                    }
                }
            }
            Block::Image { reference, alt, .. } => {
                scan(reference, &mut set);
                scan(alt, &mut set);
            }
        }
    }
    set.into_iter().collect()
}

/// Helvetica AFM width of a character, in thousandths of an em,
/// hand-authored from the standard Adobe metrics for the printable
/// ASCII range. Non-ASCII WinAnsi glyphs are approximated by their
/// base letter (accented Latin) or a named punctuation width, with
/// 556 (the most common Helvetica width) as the fallback; a
/// substituted character measures as the `?` it renders as.
fn helvetica_width(ch: char) -> u32 {
    let ch = if winansi_byte(ch).is_some() { ch } else { '?' };
    match ch {
        ' ' => 278,
        '!' => 278,
        '"' => 355,
        '#' => 556,
        '$' => 556,
        '%' => 889,
        '&' => 667,
        '\'' => 191,
        '(' => 333,
        ')' => 333,
        '*' => 389,
        '+' => 584,
        ',' => 278,
        '-' => 333,
        '.' => 278,
        '/' => 278,
        '0'..='9' => 556,
        ':' => 278,
        ';' => 278,
        '<' => 584,
        '=' => 584,
        '>' => 584,
        '?' => 556,
        '@' => 1015,
        'A' => 667,
        'B' => 667,
        'C' => 722,
        'D' => 722,
        'E' => 667,
        'F' => 611,
        'G' => 778,
        'H' => 722,
        'I' => 278,
        'J' => 500,
        'K' => 667,
        'L' => 556,
        'M' => 833,
        'N' => 722,
        'O' => 778,
        'P' => 667,
        'Q' => 778,
        'R' => 722,
        'S' => 667,
        'T' => 611,
        'U' => 722,
        'V' => 667,
        'W' => 944,
        'X' => 667,
        'Y' => 667,
        'Z' => 611,
        '[' => 278,
        '\\' => 278,
        ']' => 278,
        '^' => 469,
        '_' => 556,
        '`' => 222,
        'a' => 556,
        'b' => 556,
        'c' => 500,
        'd' => 556,
        'e' => 556,
        'f' => 278,
        'g' => 556,
        'h' => 556,
        'i' => 222,
        'j' => 222,
        'k' => 500,
        'l' => 222,
        'm' => 833,
        'n' => 556,
        'o' => 556,
        'p' => 556,
        'q' => 556,
        'r' => 333,
        's' => 500,
        't' => 278,
        'u' => 556,
        'v' => 500,
        'w' => 722,
        'x' => 500,
        'y' => 500,
        'z' => 500,
        '{' => 334,
        '|' => 260,
        '}' => 334,
        '~' => 584,
        // WinAnsi punctuation beyond ASCII (AFM widths).
        '\u{2022}' => 350,  // •
        '\u{2013}' => 556,  // –
        '\u{2014}' => 1000, // —
        '\u{2026}' => 1000, // …
        '\u{2018}' | '\u{2019}' => 191,
        '\u{201C}' | '\u{201D}' => 333,
        '\u{20AC}' => 556,  // €
        '\u{2122}' => 1000, // ™
        '\u{2039}' | '\u{203A}' => 333,
        '\u{0152}' => 1000, // Œ
        '\u{0153}' => 944,  // œ
        '\u{0160}' => 667,  // Š
        '\u{0161}' => 500,  // š
        '\u{017D}' => 611,  // Ž
        '\u{017E}' => 500,  // ž
        '\u{0178}' => 667,  // Ÿ
        '\u{0192}' => 556,  // ƒ
        '\u{2020}' | '\u{2021}' => 556, // † ‡
        '\u{2030}' => 1000, // ‰
        // Accented Latin letters measure as their base letter.
        '\u{00C0}'..='\u{00C5}' | '\u{00E0}'..='\u{00E5}' => 667,
        '\u{00C6}' => 1000, // Æ
        '\u{00E6}' => 889,  // æ
        '\u{00C7}' => 722,  // Ç
        '\u{00E7}' => 500,  // ç
        '\u{00C8}'..='\u{00CB}' | '\u{00E8}'..='\u{00EB}' => 667,
        '\u{00CC}'..='\u{00CF}' => 278,
        '\u{00EC}'..='\u{00EF}' => 222,
        '\u{00D0}' => 722, // Ð
        '\u{00F0}' => 556, // ð
        '\u{00D1}' => 722, // Ñ
        '\u{00F1}' => 556, // ñ
        '\u{00D2}'..='\u{00D6}' | '\u{00D8}' => 778,
        '\u{00F2}'..='\u{00F6}' | '\u{00F8}' => 556,
        '\u{00D9}'..='\u{00DC}' => 722,
        '\u{00F9}'..='\u{00FC}' => 556,
        '\u{00DD}' => 667, // Ý
        '\u{00FD}' | '\u{00FF}' => 500,
        '\u{00DE}' => 667, // Þ
        '\u{00FE}' => 556, // þ
        '\u{00DF}' => 611, // ß
        _ => 556,
    }
}

/// Laid-out width of one character in points at `size`, in the
/// font its attributes select. Courier is fixed-pitch (600 units);
/// bold Helvetica measures with a 2% safety margin over the
/// regular widths so bold lines wrap inside the measure too.
fn pdf_char_width(ch: char, bold: bool, italic: bool, mono: bool, size: f32) -> f32 {
    let font = pdf_font_for(bold, italic, mono);
    if font.is_mono() {
        return size * 0.6;
    }
    let mut w = helvetica_width(ch) as f32 * size / 1000.0;
    if font.is_bold() {
        w *= 1.02;
    }
    w
}

/// One character of laid-out text with its run attributes.
#[derive(Debug, Clone, Copy)]
struct PdfChar {
    ch: char,
    bold: bool,
    italic: bool,
    underline: bool,
}

/// Flatten runs into styled characters. A link run is followed by
/// ` (target)` in unformatted characters (see the mapping table).
/// `\n` survives as a break marker, `\r` is dropped, `\t` becomes
/// a space.
fn runs_to_pdf_chars(runs: &[Run], base_italic: bool) -> Vec<PdfChar> {
    let mut out: Vec<PdfChar> = Vec::new();
    let push = |ch: char, bold: bool, italic: bool, underline: bool, out: &mut Vec<PdfChar>| {
        let ch = match ch {
            '\r' => return,
            '\t' => ' ',
            c => c,
        };
        out.push(PdfChar { ch, bold, italic, underline });
    };
    for r in runs {
        for ch in r.text.chars() {
            push(ch, r.bold, r.italic || base_italic, r.underline, &mut out);
        }
        if let Some(url) = &r.link {
            for ch in format!(" ({url})").chars() {
                push(ch, false, base_italic, false, &mut out);
            }
        }
    }
    out
}

/// One laid-out span: consecutive characters sharing font and
/// underline state, already WinAnsi-encoded.
#[derive(Debug, Clone)]
struct PdfSpan {
    font: PdfFont,
    size: f32,
    bytes: Vec<u8>,
    width: f32,
    /// Offset of this span from the line's left edge, in points.
    x_off: f32,
    underline: bool,
}

/// One wrapped line of text.
#[derive(Debug, Clone)]
struct PdfLine {
    spans: Vec<PdfSpan>,
    width: f32,
}

fn pdf_make_line(chars: Vec<PdfChar>, size: f32, mono: bool) -> PdfLine {
    let mut spans: Vec<PdfSpan> = Vec::new();
    let mut x = 0.0f32;
    let mut i = 0;
    while i < chars.len() {
        let first = chars[i];
        let font = pdf_font_for(first.bold, first.italic, mono);
        let mut j = i;
        let mut text = String::new();
        let mut width = 0.0f32;
        while j < chars.len() {
            let c = chars[j];
            if pdf_font_for(c.bold, c.italic, mono) != font || c.underline != first.underline {
                break;
            }
            text.push(c.ch);
            width += pdf_char_width(c.ch, c.bold, c.italic, mono, size);
            j += 1;
        }
        spans.push(PdfSpan {
            font,
            size,
            bytes: pdf_encode(&text),
            width,
            x_off: x,
            underline: first.underline,
        });
        x += width;
        i = j;
    }
    PdfLine { spans, width: x }
}

fn pdf_chars_width(chars: &[PdfChar], size: f32, mono: bool) -> f32 {
    chars.iter().map(|c| pdf_char_width(c.ch, c.bold, c.italic, mono, size)).sum()
}

/// Greedy word wrap of styled characters to `measure`, using real
/// glyph widths. `\n` forces a break; runs of spaces collapse to
/// the single separating space; a word longer than the measure is
/// hard-split by characters. The result never exceeds the measure
/// (for the width model documented above) and always terminates:
/// every hard-split chunk consumes at least one character.
fn wrap_pdf_chars(chars: &[PdfChar], size: f32, mono: bool, measure: f32) -> Vec<PdfLine> {
    let mut lines: Vec<PdfLine> = Vec::new();
    // Split into segments on '\n'.
    let mut segments: Vec<&[PdfChar]> = Vec::new();
    let mut start = 0;
    for (i, c) in chars.iter().enumerate() {
        if c.ch == '\n' {
            segments.push(&chars[start..i]);
            start = i + 1;
        }
    }
    segments.push(&chars[start..]);
    for seg in segments {
        wrap_pdf_segment(seg, size, mono, measure, &mut lines);
    }
    if lines.is_empty() {
        lines.push(PdfLine { spans: Vec::new(), width: 0.0 });
    }
    lines
}

fn wrap_pdf_segment(
    seg: &[PdfChar],
    size: f32,
    mono: bool,
    measure: f32,
    lines: &mut Vec<PdfLine>,
) {
    let lines_before = lines.len();
    // Tokenise into words, remembering the space that precedes
    // each word (the first space of a run; the rest collapse).
    struct Word {
        space: Option<PdfChar>,
        chars: Vec<PdfChar>,
        width: f32,
    }
    let mut words: Vec<Word> = Vec::new();
    let mut pending_space: Option<PdfChar> = None;
    let mut cur: Vec<PdfChar> = Vec::new();
    for &c in seg {
        if c.ch == ' ' {
            if !cur.is_empty() {
                let done = std::mem::take(&mut cur);
                let width = pdf_chars_width(&done, size, mono);
                words.push(Word { space: pending_space.take(), chars: done, width });
            }
            if pending_space.is_none() && !words.is_empty() {
                pending_space = Some(c);
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        let width = pdf_chars_width(&cur, size, mono);
        words.push(Word { space: pending_space.take(), chars: cur, width });
    }

    let mut line_chars: Vec<PdfChar> = Vec::new();
    let mut line_w = 0.0f32;
    for word in words {
        let space_w = if line_chars.is_empty() {
            0.0
        } else {
            word.space.map(|s| pdf_char_width(s.ch, s.bold, s.italic, mono, size)).unwrap_or(0.0)
        };
        if !line_chars.is_empty() && line_w + space_w + word.width > measure {
            lines.push(pdf_make_line(std::mem::take(&mut line_chars), size, mono));
            line_w = 0.0;
        }
        if line_chars.is_empty() {
            if word.width <= measure {
                line_w = word.width;
                line_chars = word.chars;
            } else {
                // Hard-split an over-long word by characters.
                let mut rest = word.chars;
                while pdf_chars_width(&rest, size, mono) > measure {
                    let mut take = 0usize;
                    let mut w = 0.0f32;
                    for c in &rest {
                        let cw = pdf_char_width(c.ch, c.bold, c.italic, mono, size);
                        if take > 0 && w + cw > measure {
                            break;
                        }
                        w += cw;
                        take += 1;
                    }
                    let chunk: Vec<PdfChar> = rest.drain(..take.max(1)).collect();
                    lines.push(pdf_make_line(chunk, size, mono));
                }
                line_w = pdf_chars_width(&rest, size, mono);
                line_chars = rest;
            }
        } else {
            if let Some(s) = word.space {
                line_chars.push(s);
                line_w += space_w;
            }
            line_chars.extend(word.chars);
            line_w += word.width;
        }
    }
    if !line_chars.is_empty() || lines.len() == lines_before {
        lines.push(pdf_make_line(line_chars, size, mono));
    }
}

/// A drawing operation inside one layout item, positioned relative
/// to the item's top-left (y grows downward here; placement
/// converts to PDF coordinates).
#[derive(Debug, Clone)]
enum PdfOp {
    Text { x: f32, dy: f32, font: PdfFont, size: f32, bytes: Vec<u8> },
    Line { x1: f32, dy1: f32, x2: f32, dy2: f32 },
    Rect { x: f32, dy: f32, w: f32, h: f32 },
}

/// One line-granular unit of layout: pagination moves or splits
/// blocks only at item boundaries.
#[derive(Debug, Clone)]
struct PdfItem {
    height: f32,
    ops: Vec<PdfOp>,
}

/// Drawing operations with absolute PDF coordinates.
#[derive(Debug, Clone)]
enum PdfPlaced {
    Text { x: f32, y: f32, font: PdfFont, size: f32, bytes: Vec<u8> },
    Line { x1: f32, y1: f32, x2: f32, y2: f32 },
    Rect { x: f32, y: f32, w: f32, h: f32 },
}

/// Convert one wrapped line into a layout item: text spans at
/// `line_x`, plus a drawn rule under each underlined span.
fn pdf_text_item(line: &PdfLine, line_x: f32, size: f32, leading: f32) -> PdfItem {
    let mut ops = Vec::new();
    for span in &line.spans {
        let x = line_x + span.x_off;
        ops.push(PdfOp::Text { x, dy: size, font: span.font, size: span.size, bytes: span.bytes.clone() });
        if span.underline {
            ops.push(PdfOp::Line { x1: x, dy1: size + 2.0, x2: x + span.width, dy2: size + 2.0 });
        }
    }
    PdfItem { height: leading, ops }
}

fn pdf_space(height: f32) -> PdfItem {
    PdfItem { height, ops: Vec::new() }
}

fn pdf_heading_size(level: u8) -> f32 {
    match level.clamp(1, 6) {
        1 => 24.0,
        2 => 20.0,
        3 => 16.0,
        4 => 14.0,
        5 => 12.0,
        _ => 11.0,
    }
}

/// Reduce one block to line-granular layout items (see the
/// section docs for the per-kind rendering).
fn pdf_block_items(block: &Block) -> Vec<PdfItem> {
    match block {
        Block::Heading { level, runs } => {
            let size = pdf_heading_size(*level);
            let leading = size * 1.3;
            let chars = runs_to_pdf_chars(runs, false);
            let mut items = vec![pdf_space(6.0)];
            for line in wrap_pdf_chars(&chars, size, false, PDF_TEXT_W) {
                items.push(pdf_text_item(&line, PDF_MARGIN, size, leading));
            }
            items.push(pdf_space(4.0));
            items
        }
        Block::Paragraph { runs } => {
            let chars = runs_to_pdf_chars(runs, false);
            let mut items: Vec<PdfItem> = wrap_pdf_chars(&chars, PDF_BODY_SIZE, false, PDF_TEXT_W)
                .iter()
                .map(|line| pdf_text_item(line, PDF_MARGIN, PDF_BODY_SIZE, PDF_BODY_LEADING))
                .collect();
            items.push(pdf_space(6.0));
            items
        }
        Block::Quote { runs } => {
            let indent = 18.0;
            let chars = runs_to_pdf_chars(runs, true);
            let mut items: Vec<PdfItem> = Vec::new();
            for line in wrap_pdf_chars(&chars, PDF_BODY_SIZE, false, PDF_TEXT_W - indent) {
                let mut item = pdf_text_item(&line, PDF_MARGIN + indent, PDF_BODY_SIZE, PDF_BODY_LEADING);
                item.ops.push(PdfOp::Line {
                    x1: PDF_MARGIN + 4.0,
                    dy1: 1.0,
                    x2: PDF_MARGIN + 4.0,
                    dy2: PDF_BODY_LEADING - 1.0,
                });
                items.push(item);
            }
            items.push(pdf_space(6.0));
            items
        }
        Block::List { ordered, items } => {
            let size = PDF_BODY_SIZE;
            let prefixes: Vec<String> = (0..items.len())
                .map(|i| if *ordered { format!("{}. ", i + 1) } else { "\u{2022} ".to_string() })
                .collect();
            let prefix_w = prefixes
                .iter()
                .map(|p| {
                    p.chars().map(|c| pdf_char_width(c, false, false, false, size)).sum::<f32>()
                })
                .fold(0.0f32, f32::max);
            let indent = prefix_w + 6.0;
            let mut out: Vec<PdfItem> = Vec::new();
            for (item_runs, prefix) in items.iter().zip(&prefixes) {
                let chars = runs_to_pdf_chars(item_runs, false);
                let lines = wrap_pdf_chars(&chars, size, false, PDF_TEXT_W - indent);
                for (j, line) in lines.iter().enumerate() {
                    let mut it = pdf_text_item(line, PDF_MARGIN + indent, size, PDF_BODY_LEADING);
                    if j == 0 {
                        it.ops.insert(
                            0,
                            PdfOp::Text {
                                x: PDF_MARGIN,
                                dy: size,
                                font: PdfFont::Helvetica,
                                size,
                                bytes: pdf_encode(prefix),
                            },
                        );
                    }
                    out.push(it);
                }
            }
            out.push(pdf_space(6.0));
            out
        }
        Block::Code { text } => {
            let size = 9.0;
            let leading = 12.0;
            let max_chars = ((PDF_TEXT_W / (size * 0.6)).floor() as usize).max(1);
            let mut items: Vec<PdfItem> = Vec::new();
            for raw_line in text.split('\n') {
                let expanded = raw_line.replace('\t', "    ").replace('\r', "");
                let chars: Vec<PdfChar> = expanded
                    .chars()
                    .map(|ch| PdfChar { ch, bold: false, italic: false, underline: false })
                    .collect();
                if chars.is_empty() {
                    items.push(PdfItem { height: leading, ops: Vec::new() });
                    continue;
                }
                // Hard-wrap by characters (documented choice):
                // code is never word-wrapped and never clipped.
                let mut start = 0;
                while start < chars.len() {
                    let end = (start + max_chars).min(chars.len());
                    let line = pdf_make_line(chars[start..end].to_vec(), size, true);
                    items.push(pdf_text_item(&line, PDF_MARGIN, size, leading));
                    start = end;
                }
            }
            items.push(pdf_space(6.0));
            items
        }
        Block::Table { rows } => {
            if rows.is_empty() || rows[0].is_empty() {
                return Vec::new();
            }
            let ncols = rows[0].len();
            let col_w = PDF_TEXT_W / ncols as f32;
            let size = 10.0;
            let leading = 13.0;
            let mut items: Vec<PdfItem> = Vec::new();
            for row in rows {
                let cell_lines: Vec<Vec<PdfLine>> = row
                    .iter()
                    .map(|cell| {
                        wrap_pdf_chars(&runs_to_pdf_chars(cell, false), size, false, col_w - 8.0)
                    })
                    .collect();
                let nlines = cell_lines.iter().map(|l| l.len()).max().unwrap_or(1).max(1);
                for j in 0..nlines {
                    let first = j == 0;
                    let last = j + 1 == nlines;
                    let pad_top = if first { 3.0 } else { 0.0 };
                    let pad_bot = if last { 3.0 } else { 0.0 };
                    let height = leading + pad_top + pad_bot;
                    let mut ops = vec![PdfOp::Line {
                        x1: PDF_MARGIN,
                        dy1: 0.0,
                        x2: PDF_MARGIN + PDF_TEXT_W,
                        dy2: 0.0,
                    }];
                    if last {
                        ops.push(PdfOp::Line {
                            x1: PDF_MARGIN,
                            dy1: height,
                            x2: PDF_MARGIN + PDF_TEXT_W,
                            dy2: height,
                        });
                    }
                    for c in 0..=ncols {
                        let x = PDF_MARGIN + c as f32 * col_w;
                        ops.push(PdfOp::Line { x1: x, dy1: 0.0, x2: x, dy2: height });
                    }
                    for (c, lines) in cell_lines.iter().enumerate() {
                        if let Some(line) = lines.get(j) {
                            for span in &line.spans {
                                let x = PDF_MARGIN + c as f32 * col_w + 4.0 + span.x_off;
                                ops.push(PdfOp::Text {
                                    x,
                                    dy: pad_top + size,
                                    font: span.font,
                                    size: span.size,
                                    bytes: span.bytes.clone(),
                                });
                                if span.underline {
                                    ops.push(PdfOp::Line {
                                        x1: x,
                                        dy1: pad_top + size + 2.0,
                                        x2: x + span.width,
                                        dy2: pad_top + size + 2.0,
                                    });
                                }
                            }
                        }
                    }
                    items.push(PdfItem { height, ops });
                }
            }
            items.push(pdf_space(6.0));
            items
        }
        Block::Image { reference, alt, .. } => {
            // Bordered placeholder box (see the mapping table):
            // the placeholder text of the plain-text export,
            // wrapped inside the box, clipped after 4 lines.
            let text = if alt.is_empty() {
                format!("[Image: {reference}]")
            } else {
                format!("[Image: {alt} ({reference})]")
            };
            let run = Run { text, italic: true, ..Run::plain("") };
            let chars = runs_to_pdf_chars(&[run], false);
            let size = 10.0;
            let mut ops = vec![PdfOp::Rect { x: PDF_MARGIN, dy: 0.0, w: PDF_TEXT_W, h: 72.0 }];
            for (i, line) in wrap_pdf_chars(&chars, size, false, PDF_TEXT_W - 16.0)
                .iter()
                .take(4)
                .enumerate()
            {
                for span in &line.spans {
                    ops.push(PdfOp::Text {
                        x: PDF_MARGIN + 8.0 + span.x_off,
                        dy: 16.0 + i as f32 * 13.0,
                        font: span.font,
                        size: span.size,
                        bytes: span.bytes.clone(),
                    });
                }
            }
            vec![PdfItem { height: 72.0, ops }, pdf_space(6.0)]
        }
    }
}

/// Lay items out onto pages. An item that does not fit in the
/// remaining space moves to the next page (an item alone on a
/// fresh page is placed even if it would overflow — line-granular
/// items are far smaller than a page, so this cannot loop);
/// spacing items are dropped at a page top.
fn pdf_paginate(items: Vec<PdfItem>) -> Vec<Vec<PdfPlaced>> {
    let mut pages: Vec<Vec<PdfPlaced>> = Vec::new();
    let mut page: Vec<PdfPlaced> = Vec::new();
    let mut y_top = PDF_TOP;
    for item in &items {
        if item.ops.is_empty() && (y_top - PDF_TOP).abs() < f32::EPSILON {
            continue; // spacing at a page top
        }
        if y_top - item.height < PDF_BOTTOM - 0.01 && !page.is_empty() {
            pages.push(std::mem::take(&mut page));
            y_top = PDF_TOP;
            if item.ops.is_empty() {
                continue; // spacing landed exactly at a page top
            }
        }
        for op in &item.ops {
            page.push(match op {
                PdfOp::Text { x, dy, font, size, bytes } => PdfPlaced::Text {
                    x: *x,
                    y: y_top - dy,
                    font: *font,
                    size: *size,
                    bytes: bytes.clone(),
                },
                PdfOp::Line { x1, dy1, x2, dy2 } => PdfPlaced::Line {
                    x1: *x1,
                    y1: y_top - dy1,
                    x2: *x2,
                    y2: y_top - dy2,
                },
                PdfOp::Rect { x, dy, w, h } => {
                    PdfPlaced::Rect { x: *x, y: y_top - dy - h, w: *w, h: *h }
                }
            });
        }
        y_top -= item.height;
    }
    pages.push(page);
    pages
}

/// Deterministic number formatting for content streams: integers
/// print bare, everything else with at most two decimals.
fn pdf_num(v: f32) -> String {
    let r = (v * 100.0).round() / 100.0;
    if (r - r.round()).abs() < 0.001 {
        format!("{}", r.round() as i64)
    } else {
        let s = format!("{r:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Escape WinAnsi bytes for a PDF literal string: `(`, `)` and
/// `\` are backslash-escaped; bytes outside printable ASCII are
/// octal escapes.
fn pdf_escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'(' => out.push_str("\\("),
            b')' => out.push_str("\\)"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out
}

/// Serialise one page's placed operations as an (uncompressed)
/// PDF content stream.
fn pdf_content_stream(ops: &[PdfPlaced]) -> Vec<u8> {
    let mut s = String::from("0.5 w\n");
    for op in ops {
        match op {
            PdfPlaced::Text { x, y, font, size, bytes } => {
                s.push_str(&format!(
                    "BT /{} {} Tf 1 0 0 1 {} {} Tm ({}) Tj ET\n",
                    font.resource(),
                    pdf_num(*size),
                    pdf_num(*x),
                    pdf_num(*y),
                    pdf_escape(bytes)
                ));
            }
            PdfPlaced::Line { x1, y1, x2, y2 } => {
                s.push_str(&format!(
                    "{} {} m {} {} l S\n",
                    pdf_num(*x1),
                    pdf_num(*y1),
                    pdf_num(*x2),
                    pdf_num(*y2)
                ));
            }
            PdfPlaced::Rect { x, y, w, h } => {
                s.push_str(&format!(
                    "{} {} {} {} re S\n",
                    pdf_num(*x),
                    pdf_num(*y),
                    pdf_num(*w),
                    pdf_num(*h)
                ));
            }
        }
    }
    s.into_bytes()
}

/// Render the document as a PDF 1.4 file (print pipeline, spec
/// row X-7). See the section docs above for the layout, the
/// feature mapping, the WinAnsi substitution policy and the
/// named remainders (uncompressed content streams, no embedded
/// fonts/images, no link annotations, no PDF import).
pub fn to_pdf(doc: &Document) -> Vec<u8> {
    let items: Vec<PdfItem> = doc.blocks.iter().flat_map(pdf_block_items).collect();
    let mut pages = pdf_paginate(items);
    if pages.is_empty() {
        pages.push(Vec::new());
    }
    // Second pass: stamp "Page N of M" footers now that M is
    // known (see the section docs).
    let total = pages.len();
    for (i, page) in pages.iter_mut().enumerate() {
        let text = format!("Page {} of {}", i + 1, total);
        let size = 9.0;
        let width: f32 =
            text.chars().map(|c| pdf_char_width(c, false, false, false, size)).sum();
        page.push(PdfPlaced::Text {
            x: (PDF_PAGE_W - width) / 2.0,
            y: 36.0,
            font: PdfFont::Helvetica,
            size,
            bytes: pdf_encode(&text),
        });
    }

    let n_pages = pages.len();
    let first_font_obj = 3 + 2 * n_pages;
    let info_obj = first_font_obj + 6;
    let total_objs = info_obj;

    let mut bodies: Vec<(usize, Vec<u8>)> = Vec::new();
    bodies.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
    let kids: Vec<String> = (0..n_pages).map(|i| format!("{} 0 R", 3 + 2 * i)).collect();
    bodies.push((
        2,
        format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), n_pages).into_bytes(),
    ));
    let font_dict: Vec<String> = PdfFont::all()
        .iter()
        .enumerate()
        .map(|(i, f)| format!("/{} {} 0 R", f.resource(), first_font_obj + i))
        .collect();
    for (i, page) in pages.iter().enumerate() {
        let page_obj = 3 + 2 * i;
        let content_obj = page_obj + 1;
        bodies.push((
            page_obj,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << {} >> >> /Contents {} 0 R >>",
                pdf_num(PDF_PAGE_W),
                pdf_num(PDF_PAGE_H),
                font_dict.join(" "),
                content_obj
            )
            .into_bytes(),
        ));
        let stream = pdf_content_stream(page);
        let mut body = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        body.extend_from_slice(&stream);
        body.extend_from_slice(b"endstream");
        bodies.push((content_obj, body));
    }
    for (i, font) in PdfFont::all().iter().enumerate() {
        bodies.push((
            first_font_obj + i,
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{} /Encoding /WinAnsiEncoding >>",
                font.base_font()
            )
            .into_bytes(),
        ));
    }
    bodies.push((
        info_obj,
        b"<< /Producer (Prism Docs PDF export - il-docs-core) /Creator (Prism Docs - il-docs-core) >>"
            .to_vec(),
    ));
    bodies.sort_by_key(|(n, _)| *n);

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = vec![0usize; total_objs + 1];
    for (n, body) in &bodies {
        offsets[*n] = out.len();
        out.extend_from_slice(format!("{n} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", total_objs + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for n in 1..=total_objs {
        out.extend_from_slice(format!("{:010} 00000 n \n", offsets[n]).as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info {} 0 R >>\nstartxref\n{}\n%%EOF\n",
            total_objs + 1,
            info_obj,
            xref_pos
        )
        .as_bytes(),
    );
    out
}


// ---------------------------------------------------------------------------
// DOCX import (spec row X-7, Lane L-152) — the inverse of the emitter
// above, following the tree's import-honesty pattern (the calendar
// core's ICS importer, Lane L-123): whole-file failures import
// NOTHING and are typed [`DocxImportError`]s; constructs that would
// change meaning on a guess REFUSE typed; losses that are external
// to the model import with named [`DocxImportWarning`]s carried on
// the [`DocxImport`] result. Nothing is silently dropped.
//
// The package is read through `il-zip`'s general reader
// ([`zip_read`]). STORED and DEFLATE entries import: DEFLATE —
// which is the DEFAULT output of Microsoft Word — is decoded by
// `il-zip`'s hand-rolled RFC 1951 inflater (Lane L-155), with the
// CRC verified against the decompressed bytes. A package whose
// entries use any OTHER compression method is refused with
// `DocxImportError::Zip(ZipError::UnsupportedCompression)` naming
// the entry, and a corrupt DEFLATE stream is refused with
// `DocxImportError::Zip(ZipError::Inflate)` naming the entry and
// the inflate failure. This tree's own [`to_docx`] output (always
// STORED) and foreign packages written either way (e.g. Python
// `zipfile` with `ZIP_STORED` or `ZIP_DEFLATED`) all import.
//
// Inverse mapping (emitter construct -> what comes back):
//
// | OOXML construct | Import result |
// |---|---|
// | paragraph `w:pStyle` `Heading{L}` | heading block, L clamped to 1..=6 exactly as emit clamped it (a level above 6 was already lost at emit; it does not come back) |
// | paragraph `w:pStyle` `Quote` | quote block |
// | paragraph with no style | paragraph block |
// | paragraph with any other style | paragraph block + `UnknownStyle` warning (the style name is not a model field) |
// | runs `w:rPr` `w:b` / `w:i` / `w:u` | run bold / italic / underline (explicit `w:val="false"`/`"0"`/`"none"` honoured) |
// | `w:t` text, `w:br`, `w:tab` | run text, with `\n` for `w:br` and `\t` for `w:tab` |
// | `w:hyperlink` with `r:id` resolved in `word/_rels/document.xml.rels` | link run carrying the relationship target |
// | `w:hyperlink` with an unresolved `r:id`, or an internal `w:anchor` link | plain run (text preserved) + `UnresolvedHyperlink` warning |
// | paragraph whose runs are ALL monospace (`w:rFonts` Consolas) with no style and no run formatting/links | CODE block — consecutive such paragraphs coalesce into one code block, lines joined by `\n` (the emitter's one-paragraph-per-line shape, inverted). Two consequences are stated, not disguised: the boundary between two adjacent code blocks is not preserved (they coalesce), and an empty line inside a code block emits as `<w:p/>`, which is indistinguishable from an empty paragraph and comes back as one |
// | `w:tbl` | table block; each cell's content is its paragraphs' runs (multiple paragraphs in one cell are joined with a `\n` run + `MergedCellParagraphs` warning). The first row's `w:trPr` `w:tblHeader` marking is read and validated, but the model carries no header flag — exporters treat the first row as the header — so it has no separate model effect |
// | literal-prefix list paragraphs (the emitter's lossy list shape) | plain paragraphs, prefix text included — the list structure was lost at emit and is NOT reconstructed |
// | image placeholder paragraphs (the emitter's lossy image shape) | plain paragraphs carrying the placeholder text — the reference-only image block was lost at emit and is NOT reconstructed |
// | fields (`w:fldSimple`, `w:instrText`, `w:fldChar`), tracked changes (`w:ins`, `w:del`, `w:moveFrom`, `w:moveTo`), text boxes (`w:txbxContent`), embedded drawings/pictures/objects (`w:drawing`, `w:pict`, `w:object`), real numbering (`w:numPr`), content controls (`w:sdt`), footnote references, nested tables, spanned/merged cells (`w:gridSpan`, `w:vMerge`) | REFUSED: [`DocxImportError::UnsupportedConstruct`] naming the construct — each would change the document's meaning if guessed or dropped |
// | cosmetic unknowns: extra run properties (`w:color`, `w:sz`, non-Consolas `w:rFonts`, character styles, ...), extra paragraph properties, bookmarks, proofing marks, section properties, table properties/grid, package parts beyond `word/document.xml` + its rels (`word/styles.xml`, `docProps/*`, ...) | dropped, each named by a warning on the result |
//
// The imported [`Document`] carries NO identity: `id`, `owner` and
// `title` are empty and both timestamps are 0 — a `.docx` package
// in this emitter's shape carries none of them, and the importer
// invents none. The caller (the docs service) assigns identity,
// exactly as the ICS importer leaves calendar assignment to its
// caller.
// ---------------------------------------------------------------------------

/// The outcome of a successful [`from_docx`]: the imported document
/// plus every named, non-fatal loss the file carried that the model
/// does not (mirrors the ICS importer's report shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocxImport {
    pub document: Document,
    pub warnings: Vec<DocxImportWarning>,
}

/// A named, non-fatal loss recorded during `.docx` import: the
/// document WAS imported, and this is exactly what the file carried
/// that the model does not. A warning never changes imported text,
/// structure or link targets — it names data the model has no field
/// for. Warnings are deduplicated: the same loss is named once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocxImportWarning {
    /// A paragraph style other than `Heading1..6` / `Quote`: the
    /// paragraph imported as a plain paragraph.
    UnknownStyle { style: String },
    /// A hyperlink whose target could not be resolved (an `r:id`
    /// with no matching hyperlink relationship, or an internal
    /// `w:anchor` link): its runs imported unlinked, text preserved.
    UnresolvedHyperlink { rel_id: String },
    /// A run property the run model does not carry (font, size,
    /// colour, character style, ...). Dropped, and named here.
    DroppedRunProperty { property: String },
    /// A paragraph property beyond `w:pStyle` (spacing, alignment,
    /// indentation, ...). Dropped, and named here.
    DroppedParagraphProperty { property: String },
    /// A purely cosmetic element (bookmark, proofing mark, section
    /// properties, table property/grid, ...). Dropped, named here.
    DroppedElement { element: String },
    /// A table cell carried more than one paragraph: the model
    /// cell is a single run list, so the paragraphs were joined
    /// with a `\n` run. All text is preserved.
    MergedCellParagraphs,
    /// A package part the importer does not consume (styles,
    /// core properties, media, ...). Its content is not applied.
    IgnoredPart { part: String },
}

impl DocxImportWarning {
    /// Stable machine-readable code for this warning (the docs
    /// service surfaces it in its import response JSON).
    pub fn code(&self) -> &'static str {
        match self {
            DocxImportWarning::UnknownStyle { .. } => "unknown_style",
            DocxImportWarning::UnresolvedHyperlink { .. } => "unresolved_hyperlink",
            DocxImportWarning::DroppedRunProperty { .. } => "dropped_run_property",
            DocxImportWarning::DroppedParagraphProperty { .. } => {
                "dropped_paragraph_property"
            }
            DocxImportWarning::DroppedElement { .. } => "dropped_element",
            DocxImportWarning::MergedCellParagraphs => "merged_cell_paragraphs",
            DocxImportWarning::IgnoredPart { .. } => "ignored_part",
        }
    }
}

impl std::fmt::Display for DocxImportWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DocxImportWarning::UnknownStyle { style } => write!(
                f,
                "paragraph style {style} is not a heading/quote style: imported as a plain paragraph"
            ),
            DocxImportWarning::UnresolvedHyperlink { rel_id } => write!(
                f,
                "hyperlink target {rel_id} could not be resolved: runs imported unlinked, text preserved"
            ),
            DocxImportWarning::DroppedRunProperty { property } => {
                write!(f, "run property {property} dropped: the run model has no field for it")
            }
            DocxImportWarning::DroppedParagraphProperty { property } => write!(
                f,
                "paragraph property {property} dropped: the model has no field for it"
            ),
            DocxImportWarning::DroppedElement { element } => {
                write!(f, "element {element} dropped: it carries no model content")
            }
            DocxImportWarning::MergedCellParagraphs => write!(
                f,
                "table cell carried multiple paragraphs: joined with a newline run (the model cell is one run list)"
            ),
            DocxImportWarning::IgnoredPart { part } => {
                write!(f, "package part {part} not consumed by the importer: its content is not applied")
            }
        }
    }
}

/// Why a `.docx` package could not be imported at all. A failure
/// imports NOTHING: the package is too unreliable — or carries a
/// construct whose meaning cannot be guessed — to trust any of it.
#[derive(Debug, Error)]
pub enum DocxImportError {
    /// The ZIP layer refused the archive (not a ZIP, truncated,
    /// corrupt, CRC mismatch, a corrupt DEFLATE stream, or an
    /// entry compressed with a method other than STORED/DEFLATE;
    /// see [`ZipError`]).
    #[error("docx package could not be read: {0}")]
    Zip(#[from] ZipError),
    /// The package has no `word/document.xml` part.
    #[error("docx package has no word/document.xml part")]
    MissingDocumentXml,
    /// A consumed package part is not valid UTF-8.
    #[error("package part {part} is not valid UTF-8")]
    InvalidUtf8 { part: String },
    /// A consumed package part is not well-formed XML; `position`
    /// is the byte offset within the part where parsing failed.
    #[error("malformed XML in {part} at byte {position}: {message}")]
    MalformedXml { part: String, position: usize, message: String },
    /// Well-formed XML whose document structure the model cannot
    /// hold (no `w:body`, a ragged or empty table, ...).
    #[error("malformed document structure: {0}")]
    MalformedDocument(String),
    /// A construct outside the model that would CHANGE MEANING if
    /// guessed or dropped (field, tracked change, text box,
    /// embedded object, real numbering, ...). Named, never guessed.
    #[error("construct {construct} is not representable in the document model; refusing to guess its meaning")]
    UnsupportedConstruct { construct: String },
}

fn docx_push_warning(warnings: &mut Vec<DocxImportWarning>, warning: DocxImportWarning) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

// ---------------------------------------------------------------------------
// Hand-rolled XML pull parser (DOCX import only)
//
// Tokenizes into a small DOM: elements (qualified name, attributes,
// children) and text nodes. Supports exactly what OOXML parts use:
// start/end/empty elements, attributes with single or double
// quotes, text, CDATA sections, comments, processing instructions,
// DOCTYPE, the five predefined entities and numeric character
// references. Anything malformed — mismatched end tags, unclosed
// elements, bad entities, stray text outside the root — is a typed
// [`DocxImportError::MalformedXml`] carrying the byte position.
// Element/attribute matching in the consumer is by LOCAL name (the
// part after the last `:`), so any prefix bound to the
// WordprocessingML namespace parses; the emitter's own `w:` prefix
// is the common case.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XmlElement {
    /// Qualified name as written (e.g. `w:p`).
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

fn xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

impl XmlElement {
    fn local(&self) -> &str {
        xml_local_name(&self.name)
    }
    /// Attribute value by exact qualified name, falling back to a
    /// local-name match (e.g. `r:id` found via `id` is NOT used —
    /// callers pass the qualified name they mean; the fallback
    /// covers producers that write the unprefixed form).
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .or_else(|| self.attrs.iter().find(|(n, _)| xml_local_name(n) == xml_local_name(name)))
            .map(|(_, v)| v.as_str())
    }
    fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Element(e) => Some(e),
            XmlNode::Text(_) => None,
        })
    }
    /// Concatenated text-node children (used for `w:t`).
    fn text_content(&self) -> String {
        let mut out = String::new();
        for n in &self.children {
            if let XmlNode::Text(t) = n {
                out.push_str(t);
            }
        }
        out
    }
}

struct XmlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    part: String,
}

impl<'a> XmlParser<'a> {
    fn new(src: &'a str, part: &str) -> XmlParser<'a> {
        XmlParser { src, bytes: src.as_bytes(), pos: 0, part: part.to_string() }
    }

    fn err(&self, position: usize, message: impl Into<String>) -> DocxImportError {
        DocxImportError::MalformedXml {
            part: self.part.clone(),
            position,
            message: message.into(),
        }
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.src[self.pos..].starts_with(pat)
    }

    fn parse_document(&mut self) -> std::result::Result<XmlElement, DocxImportError> {
        self.skip_misc()?;
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'<' || self.starts_with("</") {
            return Err(self.err(self.pos, "no root element"));
        }
        let root = self.parse_element()?;
        self.skip_misc()?;
        if self.pos != self.bytes.len() {
            return Err(self.err(self.pos, "content after the root element"));
        }
        Ok(root)
    }

    /// Whitespace, `<?...?>`, `<!--...-->`, and `<!DOCTYPE...>`
    /// outside the root element.
    fn skip_misc(&mut self) -> std::result::Result<(), DocxImportError> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
            } else if self.starts_with("<!--") {
                self.skip_comment()?;
            } else if self.starts_with("<!") {
                self.skip_declaration()?;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_pi(&mut self) -> std::result::Result<(), DocxImportError> {
        let start = self.pos;
        match self.src[self.pos..].find("?>") {
            Some(off) => {
                self.pos += off + 2;
                Ok(())
            }
            None => Err(self.err(start, "unterminated processing instruction")),
        }
    }

    fn skip_comment(&mut self) -> std::result::Result<(), DocxImportError> {
        let start = self.pos;
        match self.src[self.pos..].find("-->") {
            Some(off) => {
                self.pos += off + 3;
                Ok(())
            }
            None => Err(self.err(start, "unterminated comment")),
        }
    }

    fn skip_declaration(&mut self) -> std::result::Result<(), DocxImportError> {
        // `<!DOCTYPE ...>` possibly carrying an internal subset in
        // brackets; scan to the closing `>` at bracket depth 0.
        let start = self.pos;
        let mut depth = 0i32;
        let mut i = self.pos;
        while i < self.bytes.len() {
            match self.bytes[i] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                b'>' if depth <= 0 => {
                    self.pos = i + 1;
                    return Ok(());
                }
                _ => {}
            }
            i += 1;
        }
        Err(self.err(start, "unterminated declaration"))
    }

    fn parse_name(&mut self) -> std::result::Result<String, DocxImportError> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.') || b >= 0x80 {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err(start, "expected an element or attribute name"));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn decode_entities(&self, raw: &str, base: usize) -> std::result::Result<String, DocxImportError> {
        if !raw.contains('&') {
            return Ok(raw.to_string());
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        let mut offset = 0usize;
        while let Some(amp) = rest.find('&') {
            out.push_str(&rest[..amp]);
            let Some(semi) = rest[amp..].find(';') else {
                return Err(self.err(base + offset + amp, "unterminated entity reference"));
            };
            let entity = &rest[amp + 1..amp + semi];
            let decoded = match entity {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let code = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                        u32::from_str_radix(hex, 16)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>()
                    } else {
                        return Err(self.err(
                            base + offset + amp,
                            format!("unknown entity reference &{entity};"),
                        ));
                    };
                    match code.ok().and_then(char::from_u32) {
                        Some(c) => c,
                        None => {
                            return Err(self.err(
                                base + offset + amp,
                                format!("invalid numeric character reference &{entity};"),
                            ))
                        }
                    }
                }
            };
            out.push(decoded);
            offset += amp + semi + 1;
            rest = &rest[amp + semi + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn parse_element(&mut self) -> std::result::Result<XmlElement, DocxImportError> {
        // Caller guarantees bytes[pos] == '<' and not an end tag.
        let elem_start = self.pos;
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs: Vec<(String, String)> = Vec::new();
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(self.err(elem_start, format!("unterminated element <{name}>")));
            }
            if self.starts_with("/>") {
                self.pos += 2;
                return Ok(XmlElement { name, attrs, children: Vec::new() });
            }
            if self.bytes[self.pos] == b'>' {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'=' {
                return Err(self.err(self.pos, format!("attribute {attr_name} has no value")));
            }
            self.pos += 1;
            self.skip_ws();
            if self.pos >= self.bytes.len() || !matches!(self.bytes[self.pos], b'"' | b'\'') {
                return Err(self.err(self.pos, format!("attribute {attr_name} value is not quoted")));
            }
            let quote = self.bytes[self.pos];
            self.pos += 1;
            let value_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != quote {
                if self.bytes[self.pos] == b'<' {
                    return Err(self.err(self.pos, "'<' in an attribute value"));
                }
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return Err(self.err(value_start, "unterminated attribute value"));
            }
            let raw = &self.src[value_start..self.pos];
            let value = self.decode_entities(raw, value_start)?;
            self.pos += 1; // closing quote
            if !attrs.iter().any(|(n, _)| n == &attr_name) {
                attrs.push((attr_name, value));
            }
        }
        // Content until the matching end tag.
        let mut children: Vec<XmlNode> = Vec::new();
        loop {
            if self.pos >= self.bytes.len() {
                return Err(self.err(elem_start, format!("element <{name}> is never closed")));
            }
            if self.starts_with("</") {
                let end_start = self.pos;
                self.pos += 2;
                let end_name = self.parse_name()?;
                self.skip_ws();
                if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'>' {
                    return Err(self.err(end_start, "malformed end tag"));
                }
                self.pos += 1;
                if end_name != name {
                    return Err(self.err(
                        end_start,
                        format!("end tag </{end_name}> does not match <{name}>"),
                    ));
                }
                return Ok(XmlElement { name, attrs, children });
            }
            if self.starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                let cdata_start = self.pos;
                self.pos += "<![CDATA[".len();
                match self.src[self.pos..].find("]]>") {
                    Some(off) => {
                        children.push(XmlNode::Text(self.src[self.pos..self.pos + off].to_string()));
                        self.pos += off + 3;
                    }
                    None => return Err(self.err(cdata_start, "unterminated CDATA section")),
                }
                continue;
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
                continue;
            }
            if self.bytes[self.pos] == b'<' {
                children.push(XmlNode::Element(self.parse_element()?));
                continue;
            }
            // Text run up to the next markup.
            let text_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'<' {
                self.pos += 1;
            }
            let text = self.decode_entities(&self.src[text_start..self.pos], text_start)?;
            if !text.is_empty() {
                children.push(XmlNode::Text(text));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DOCX import: document.xml walk
// ---------------------------------------------------------------------------

/// Elements that carry no model content and may appear inside
/// paragraphs / runs / hyperlinks: dropped with a named warning.
const DOCX_COSMETIC_INLINE: &[&str] = &[
    "bookmarkStart",
    "bookmarkEnd",
    "proofErr",
    "commentRangeStart",
    "commentRangeEnd",
    "moveFromRangeStart",
    "moveFromRangeEnd",
    "moveToRangeStart",
    "moveToRangeEnd",
    "customXmlInsRangeStart",
    "customXmlInsRangeEnd",
    "customXmlDelRangeStart",
    "customXmlDelRangeEnd",
    "customXmlMoveFromRangeStart",
    "customXmlMoveFromRangeEnd",
    "customXmlMoveToRangeStart",
    "customXmlMoveToRangeEnd",
];

/// Constructs that refuse the whole import wherever they appear:
/// guessing or dropping them would change the document's meaning.
fn docx_refuse(name: &str) -> DocxImportError {
    let construct = match xml_local_name(name) {
        "ins" => "w:ins (tracked-change insertion)".to_string(),
        "del" => "w:del (tracked-change deletion)".to_string(),
        "moveFrom" => "w:moveFrom (tracked move source)".to_string(),
        "moveTo" => "w:moveTo (tracked move destination)".to_string(),
        "fldSimple" => "w:fldSimple (field)".to_string(),
        "instrText" => "w:instrText (field instruction)".to_string(),
        "fldChar" => "w:fldChar (field)".to_string(),
        "txbxContent" => "w:txbxContent (text box)".to_string(),
        "drawing" => "w:drawing (embedded drawing or image)".to_string(),
        "pict" => "w:pict (embedded picture)".to_string(),
        "object" => "w:object (embedded object)".to_string(),
        "sdt" => "w:sdt (content control)".to_string(),
        "footnoteRef" => "w:footnoteRef (footnote reference)".to_string(),
        "endnoteRef" => "w:endnoteRef (endnote reference)".to_string(),
        other => format!("w:{other}"),
    };
    DocxImportError::UnsupportedConstruct { construct }
}

fn docx_is_refused(name: &str) -> bool {
    matches!(
        xml_local_name(name),
        "ins"
            | "del"
            | "moveFrom"
            | "moveTo"
            | "fldSimple"
            | "instrText"
            | "fldChar"
            | "txbxContent"
            | "drawing"
            | "pict"
            | "object"
            | "sdt"
            | "footnoteRef"
            | "endnoteRef"
    )
}

/// An on/off property value (`w:b`, `w:tblHeader`, ...): absent
/// `w:val` means on; `false` / `0` / `off` mean off.
fn docx_on_off(el: &XmlElement) -> bool {
    match el.attr("w:val") {
        None => true,
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "off" | "none"),
    }
}

/// One parsed run plus the monospace marker the code-block inverse
/// mapping needs (the emitter marks code runs with Consolas
/// `w:rFonts`).
struct DocxParsedRun {
    run: Run,
    monospace: bool,
}

struct DocxParsedPara {
    style: Option<String>,
    runs: Vec<DocxParsedRun>,
}

struct DocxImportCtx {
    /// Hyperlink relationship id -> target, from
    /// `word/_rels/document.xml.rels`.
    rels: std::collections::HashMap<String, String>,
    warnings: Vec<DocxImportWarning>,
}

impl DocxImportCtx {
    fn warn(&mut self, warning: DocxImportWarning) {
        docx_push_warning(&mut self.warnings, warning);
    }
}

fn docx_parse_run(
    el: &XmlElement,
    link: &Option<String>,
    ctx: &mut DocxImportCtx,
) -> std::result::Result<Option<DocxParsedRun>, DocxImportError> {
    let mut text = String::new();
    let (mut bold, mut italic, mut underline) = (false, false, false);
    let mut monospace = false;
    for child in el.child_elements() {
        match child.local() {
            "rPr" => {
                for prop in child.child_elements() {
                    match prop.local() {
                        "b" => bold = docx_on_off(prop),
                        "i" => italic = docx_on_off(prop),
                        "u" => underline = docx_on_off(prop),
                        "rFonts" => {
                            let consolas = ["w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"]
                                .iter()
                                .any(|a| prop.attr(a) == Some("Consolas"));
                            if consolas {
                                monospace = true;
                            } else {
                                ctx.warn(DocxImportWarning::DroppedRunProperty {
                                    property: prop.name.clone(),
                                });
                            }
                        }
                        // Complex-script bold/italic mirror `w:b` /
                        // `w:i` for scripts this model does not
                        // distinguish; not separate losses.
                        "bCs" | "iCs" => {}
                        _ => ctx.warn(DocxImportWarning::DroppedRunProperty {
                            property: prop.name.clone(),
                        }),
                    }
                }
            }
            "t" => text.push_str(&child.text_content()),
            "br" | "cr" => text.push('\n'),
            "tab" => text.push('\t'),
            "noBreakHyphen" => text.push('\u{2011}'),
            "commentRef" | "commentReference" => {
                ctx.warn(DocxImportWarning::DroppedElement { element: child.name.clone() })
            }
            "sym" => {
                ctx.warn(DocxImportWarning::DroppedElement { element: child.name.clone() })
            }
            name if docx_is_refused(name) => return Err(docx_refuse(name)),
            _ => ctx.warn(DocxImportWarning::DroppedElement { element: child.name.clone() }),
        }
    }
    if text.is_empty() {
        // The emitter skips empty runs; a foreign empty run carries
        // no content either.
        return Ok(None);
    }
    Ok(Some(DocxParsedRun {
        run: Run { text, bold, italic, underline, link: link.clone() },
        monospace,
    }))
}

/// Process the content children of a paragraph-shaped container
/// (a `w:p`, or a transparent `w:smartTag` / `w:customXml` wrapper)
/// into `para`.
fn docx_parse_para_nodes(
    nodes: &[XmlNode],
    para: &mut DocxParsedPara,
    ctx: &mut DocxImportCtx,
) -> std::result::Result<(), DocxImportError> {
    for node in nodes {
        match node {
            XmlNode::Text(t) => {
                if !t.trim().is_empty() {
                    return Err(DocxImportError::MalformedDocument(
                        "text appears directly inside a paragraph, outside any run".into(),
                    ));
                }
            }
            XmlNode::Element(el) => match el.local() {
                "pPr" => {
                    for prop in el.child_elements() {
                        match prop.local() {
                            "pStyle" => {
                                if let Some(v) = prop.attr("w:val") {
                                    para.style = Some(v.to_string());
                                }
                            }
                            "numPr" => {
                                return Err(DocxImportError::UnsupportedConstruct {
                                    construct:
                                        "w:numPr (numbered/bulleted list using numbering definitions)"
                                            .into(),
                                })
                            }
                            "sectPr" => ctx.warn(DocxImportWarning::DroppedElement {
                                element: prop.name.clone(),
                            }),
                            _ => ctx.warn(DocxImportWarning::DroppedParagraphProperty {
                                property: prop.name.clone(),
                            }),
                        }
                    }
                }
                "r" => {
                    if let Some(pr) = docx_parse_run(el, &None, ctx)? {
                        para.runs.push(pr);
                    }
                }
                "hyperlink" => {
                    let rel_id = el.attr("r:id").map(|s| s.to_string());
                    let anchor = el.attr("w:anchor").map(|s| s.to_string());
                    let link = match &rel_id {
                        Some(id) => match ctx.rels.get(id) {
                            Some(target) => Some(target.clone()),
                            None => {
                                ctx.warn(DocxImportWarning::UnresolvedHyperlink {
                                    rel_id: id.clone(),
                                });
                                None
                            }
                        },
                        None => None,
                    };
                    if let Some(a) = &anchor {
                        ctx.warn(DocxImportWarning::UnresolvedHyperlink {
                            rel_id: format!("#{a}"),
                        });
                    }
                    for sub in el.child_elements() {
                        match sub.local() {
                            "r" => {
                                if let Some(pr) = docx_parse_run(sub, &link, ctx)? {
                                    para.runs.push(pr);
                                }
                            }
                            name if DOCX_COSMETIC_INLINE.contains(&name) => {
                                ctx.warn(DocxImportWarning::DroppedElement {
                                    element: sub.name.clone(),
                                })
                            }
                            name if docx_is_refused(name) => return Err(docx_refuse(name)),
                            _ => ctx.warn(DocxImportWarning::DroppedElement {
                                element: sub.name.clone(),
                            }),
                        }
                    }
                }
                "smartTag" | "customXml" => {
                    // Transparent wrappers: their child runs are the
                    // paragraph's content; the wrapper itself is
                    // annotation metadata the model does not carry.
                    docx_parse_para_nodes(&el.children, para, ctx)?;
                }
                name if DOCX_COSMETIC_INLINE.contains(&name) => {
                    ctx.warn(DocxImportWarning::DroppedElement { element: el.name.clone() })
                }
                name if docx_is_refused(name) => return Err(docx_refuse(name)),
                _ => {
                    return Err(DocxImportError::UnsupportedConstruct {
                        construct: el.name.clone(),
                    })
                }
            },
        }
    }
    Ok(())
}

fn docx_parse_paragraph(
    el: &XmlElement,
    ctx: &mut DocxImportCtx,
) -> std::result::Result<DocxParsedPara, DocxImportError> {
    let mut para = DocxParsedPara { style: None, runs: Vec::new() };
    docx_parse_para_nodes(&el.children, &mut para, ctx)?;
    Ok(para)
}

/// A paragraph is the emitter's code-line shape iff it has no
/// style, at least one run, and every run is monospace with no
/// other formatting and no link.
fn docx_is_code_para(para: &DocxParsedPara) -> bool {
    para.style.is_none()
        && !para.runs.is_empty()
        && para.runs.iter().all(|pr| {
            pr.monospace
                && !pr.run.bold
                && !pr.run.italic
                && !pr.run.underline
                && pr.run.link.is_none()
        })
}

fn docx_warn_monospace_dropped(para: &DocxParsedPara, ctx: &mut DocxImportCtx) {
    if para.runs.iter().any(|pr| pr.monospace) {
        ctx.warn(DocxImportWarning::DroppedRunProperty { property: "w:rFonts".into() });
    }
}

fn docx_para_to_block(para: DocxParsedPara, ctx: &mut DocxImportCtx) -> Block {
    let runs: Vec<Run> = para.runs.into_iter().map(|pr| pr.run).collect();
    match para.style.as_deref() {
        None => Block::Paragraph { runs },
        Some(style) => {
            if let Some(level) = style
                .strip_prefix("Heading")
                .and_then(|rest| rest.parse::<u8>().ok())
            {
                Block::Heading { level: level.clamp(1, 6), runs }
            } else if style == "Quote" {
                Block::Quote { runs }
            } else {
                ctx.warn(DocxImportWarning::UnknownStyle { style: style.to_string() });
                Block::Paragraph { runs }
            }
        }
    }
}

fn docx_parse_table(
    el: &XmlElement,
    ctx: &mut DocxImportCtx,
) -> std::result::Result<Block, DocxImportError> {
    let mut rows: Vec<Vec<Vec<Run>>> = Vec::new();
    for child in el.child_elements() {
        match child.local() {
            "tblPr" => {
                for prop in child.child_elements() {
                    if prop.local() != "tblW" {
                        ctx.warn(DocxImportWarning::DroppedElement {
                            element: prop.name.clone(),
                        });
                    }
                }
            }
            "tblGrid" => {
                ctx.warn(DocxImportWarning::DroppedElement { element: child.name.clone() })
            }
            "tr" => {
                let mut row: Vec<Vec<Run>> = Vec::new();
                for cell_el in child.child_elements() {
                    match cell_el.local() {
                        "trPr" => {
                            for prop in cell_el.child_elements() {
                                // `w:tblHeader` is read (the first
                                // row's marking mirrors emit) but the
                                // model carries no header flag, so it
                                // has no separate effect and is not a
                                // loss. Everything else in `w:trPr`
                                // is cosmetic here.
                                if prop.local() != "tblHeader" {
                                    ctx.warn(DocxImportWarning::DroppedElement {
                                        element: prop.name.clone(),
                                    });
                                }
                            }
                        }
                        "tc" => {
                            let mut cell_paras: Vec<Vec<DocxParsedRun>> = Vec::new();
                            for part in cell_el.child_elements() {
                                match part.local() {
                                    "tcPr" => {
                                        for prop in part.child_elements() {
                                            match prop.local() {
                                                "gridSpan" => {
                                                    let span = prop
                                                        .attr("w:val")
                                                        .and_then(|v| v.parse::<u32>().ok())
                                                        .unwrap_or(1);
                                                    if span != 1 {
                                                        return Err(DocxImportError::UnsupportedConstruct {
                                                            construct: "w:gridSpan (table cell spanning columns)".into(),
                                                        });
                                                    }
                                                }
                                                "vMerge" => {
                                                    return Err(DocxImportError::UnsupportedConstruct {
                                                        construct: "w:vMerge (vertically merged table cell)".into(),
                                                    })
                                                }
                                                _ => ctx.warn(DocxImportWarning::DroppedElement {
                                                    element: prop.name.clone(),
                                                }),
                                            }
                                        }
                                    }
                                    "p" => {
                                        let para = docx_parse_paragraph(part, ctx)?;
                                        if let Some(style) = &para.style {
                                            ctx.warn(DocxImportWarning::UnknownStyle {
                                                style: style.clone(),
                                            });
                                        }
                                        docx_warn_monospace_dropped(&para, ctx);
                                        cell_paras.push(para.runs);
                                    }
                                    "tbl" => {
                                        return Err(DocxImportError::UnsupportedConstruct {
                                            construct: "w:tbl (nested table)".into(),
                                        })
                                    }
                                    name if docx_is_refused(name) => {
                                        return Err(docx_refuse(name))
                                    }
                                    _ => {
                                        return Err(DocxImportError::UnsupportedConstruct {
                                            construct: part.name.clone(),
                                        })
                                    }
                                }
                            }
                            if cell_paras.len() > 1 {
                                ctx.warn(DocxImportWarning::MergedCellParagraphs);
                            }
                            let mut runs: Vec<Run> = Vec::new();
                            for (i, para_runs) in cell_paras.into_iter().enumerate() {
                                if i > 0 {
                                    runs.push(Run::plain("\n"));
                                }
                                runs.extend(para_runs.into_iter().map(|pr| pr.run));
                            }
                            row.push(runs);
                        }
                        name if docx_is_refused(name) => return Err(docx_refuse(name)),
                        _ => {
                            return Err(DocxImportError::UnsupportedConstruct {
                                construct: cell_el.name.clone(),
                            })
                        }
                    }
                }
                rows.push(row);
            }
            name if docx_is_refused(name) => return Err(docx_refuse(name)),
            _ => {
                return Err(DocxImportError::UnsupportedConstruct {
                    construct: child.name.clone(),
                })
            }
        }
    }
    if rows.is_empty() {
        return Err(DocxImportError::MalformedDocument("w:tbl has no rows".into()));
    }
    let cols = rows[0].len();
    if cols == 0 {
        return Err(DocxImportError::MalformedDocument("table row has no cells".into()));
    }
    for (i, row) in rows.iter().enumerate() {
        if row.len() != cols {
            return Err(DocxImportError::MalformedDocument(format!(
                "ragged table: row {i} has {} cells, first row has {cols}",
                row.len()
            )));
        }
    }
    Ok(Block::Table { rows })
}

fn docx_parse_body(
    body: &XmlElement,
    ctx: &mut DocxImportCtx,
) -> std::result::Result<Vec<Block>, DocxImportError> {
    let mut blocks: Vec<Block> = Vec::new();
    let mut code_lines: Vec<String> = Vec::new();
    // `std::mem::take` in a closure-free flush: code lines coalesce
    // into one Code block, flushed before any non-code block.
    macro_rules! flush_code {
        () => {
            if !code_lines.is_empty() {
                blocks.push(Block::Code { text: code_lines.join("\n") });
                code_lines.clear();
            }
        };
    }
    for node in &body.children {
        match node {
            XmlNode::Text(t) => {
                if !t.trim().is_empty() {
                    return Err(DocxImportError::MalformedDocument(
                        "text appears directly inside w:body, outside any paragraph".into(),
                    ));
                }
            }
            XmlNode::Element(el) => match el.local() {
                "p" => {
                    let para = docx_parse_paragraph(el, ctx)?;
                    if docx_is_code_para(&para) {
                        code_lines.push(
                            para.runs.iter().map(|pr| pr.run.text.as_str()).collect::<String>(),
                        );
                    } else {
                        flush_code!();
                        docx_warn_monospace_dropped(&para, ctx);
                        blocks.push(docx_para_to_block(para, ctx));
                    }
                }
                "tbl" => {
                    flush_code!();
                    blocks.push(docx_parse_table(el, ctx)?);
                }
                "sectPr" => {
                    ctx.warn(DocxImportWarning::DroppedElement { element: el.name.clone() })
                }
                name if DOCX_COSMETIC_INLINE.contains(&name) => {
                    ctx.warn(DocxImportWarning::DroppedElement { element: el.name.clone() })
                }
                name if docx_is_refused(name) => return Err(docx_refuse(name)),
                _ => {
                    return Err(DocxImportError::UnsupportedConstruct {
                        construct: el.name.clone(),
                    })
                }
            },
        }
    }
    flush_code!();
    Ok(blocks)
}

/// Parse `word/_rels/document.xml.rels` into the hyperlink
/// relationship map (id -> target). Relationships of other types
/// are not the importer's business and are ignored.
fn docx_parse_rels(
    xml: &str,
) -> std::result::Result<std::collections::HashMap<String, String>, DocxImportError> {
    let root = XmlParser::new(xml, "word/_rels/document.xml.rels").parse_document()?;
    if root.local() != "Relationships" {
        return Err(DocxImportError::MalformedDocument(
            "word/_rels/document.xml.rels root is not Relationships".into(),
        ));
    }
    let mut rels = std::collections::HashMap::new();
    for rel in root.child_elements() {
        if rel.local() != "Relationship" {
            continue;
        }
        let is_hyperlink = rel.attr("Type").map(|t| t.ends_with("/hyperlink")).unwrap_or(false);
        if !is_hyperlink {
            continue;
        }
        if let (Some(id), Some(target)) = (rel.attr("Id"), rel.attr("Target")) {
            rels.insert(id.to_string(), target.to_string());
        }
    }
    Ok(rels)
}

/// Import a `.docx` package (spec row X-7) into the document
/// model: the inverse of [`to_docx`]. See the section docs above
/// for the full inverse mapping and the warning/refusal taxonomy.
/// STORED and DEFLATE packages import (DEFLATE is Word's default
/// output); other compression methods refuse typed, naming the
/// entry.
pub fn from_docx(bytes: &[u8]) -> std::result::Result<DocxImport, DocxImportError> {
    let parts = zip_read(bytes)?;
    let find = |name: &str| parts.iter().find(|(n, _)| n == name).map(|(_, d)| d.as_slice());
    let Some(document_bytes) = find("word/document.xml") else {
        return Err(DocxImportError::MissingDocumentXml);
    };
    let document_xml = std::str::from_utf8(document_bytes).map_err(|_| {
        DocxImportError::InvalidUtf8 { part: "word/document.xml".into() }
    })?;
    let mut ctx = DocxImportCtx { rels: Default::default(), warnings: Vec::new() };
    if let Some(rels_bytes) = find("word/_rels/document.xml.rels") {
        let rels_xml = std::str::from_utf8(rels_bytes).map_err(|_| {
            DocxImportError::InvalidUtf8 { part: "word/_rels/document.xml.rels".into() }
        })?;
        ctx.rels = docx_parse_rels(rels_xml)?;
    }
    let root = XmlParser::new(document_xml, "word/document.xml").parse_document()?;
    if root.local() != "document" {
        return Err(DocxImportError::MalformedDocument(
            "word/document.xml root is not w:document".into(),
        ));
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut saw_body = false;
    for child in root.child_elements() {
        if child.local() == "body" {
            saw_body = true;
            blocks = docx_parse_body(child, &mut ctx)?;
        } else {
            // e.g. `w:background`: display-only, no model content.
            ctx.warn(DocxImportWarning::DroppedElement { element: child.name.clone() });
        }
    }
    if !saw_body {
        return Err(DocxImportError::MalformedDocument(
            "word/document.xml has no w:body".into(),
        ));
    }
    // Every part the importer did not consume is named, never
    // silently passed over. Package plumbing ([Content_Types].xml,
    // the root rels) is structural, not content, and is not warned.
    for (name, _) in &parts {
        match name.as_str() {
            "word/document.xml" | "word/_rels/document.xml.rels" | "[Content_Types].xml"
            | "_rels/.rels" => {}
            _ => ctx.warn(DocxImportWarning::IgnoredPart { part: name.clone() }),
        }
    }
    let document = Document {
        id: String::new(),
        owner: String::new(),
        drive_node_id: None,
        title: String::new(),
        blocks,
        created_at: 0,
        updated_at: 0,
        version: 0,
    };
    Ok(DocxImport { document, warnings: ctx.warnings })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn para(text: &str) -> Block {
        Block::Paragraph { runs: vec![Run::plain(text)] }
    }

    fn fixture_doc() -> Document {
        let mut doc = Document::new("doc-1", "alice", "Fixture", 1_700_000_000);
        doc.blocks = vec![
            Block::Heading { level: 1, runs: vec![Run::plain("Title")] },
            Block::Paragraph {
                runs: vec![
                    Run::plain("Hello "),
                    Run { text: "bold".into(), bold: true, ..Run::plain("") },
                    Run::plain(" and "),
                    Run { text: "italic".into(), italic: true, ..Run::plain("") },
                    Run::plain(" "),
                    Run { text: "link".into(), link: Some("https://example.com".into()), ..Run::plain("") },
                ],
            },
            Block::List {
                ordered: false,
                items: vec![vec![Run::plain("one")], vec![Run::plain("two")]],
            },
            Block::Code { text: "fn main() {}".into() },
            Block::Quote { runs: vec![Run::plain("wise <words> & co")] },
        ];
        doc
    }

    fn base_doc() -> Document {
        let mut doc = Document::new("doc-2", "alice", "Base", 1_700_000_000);
        doc.blocks = vec![para("Hello world"), para("second block")];
        doc
    }

    fn block_text(doc: &Document, idx: usize) -> String {
        match &doc.blocks[idx] {
            Block::Paragraph { runs } | Block::Heading { runs, .. } | Block::Quote { runs } => {
                runs_plain_text(runs)
            }
            Block::Code { text } => text.clone(),
            Block::List { .. } => panic!("list has no single text"),
            Block::Table { .. } => panic!("table has no single text"),
            Block::Image { .. } => panic!("image has no text"),
        }
    }

    #[test]
    fn convergence_two_replicas_same_opset() {
        // Two concurrent streams over the same base document.
        let stream_a = vec![
            Op::InsertText { block: 0, offset: 5, text: "X".into(), actor: "alice".into(), lamport: 1 },
            Op::InsertText { block: 1, offset: 0, text: "A:".into(), actor: "alice".into(), lamport: 2 },
        ];
        let stream_b = vec![
            Op::InsertText { block: 0, offset: 5, text: "Y".into(), actor: "bob".into(), lamport: 1 },
            Op::DeleteText { block: 1, offset: 0, len: 3, actor: "bob".into(), lamport: 2 },
        ];
        // Replica 1: A first, then B transformed against A.
        let mut r1 = base_doc();
        for op in &stream_a {
            apply(&mut r1, op).unwrap();
        }
        for op in &stream_b {
            let t = transform_against_stream(op, &stream_a);
            apply(&mut r1, &t).unwrap();
        }
        // Replica 2: B first, then A transformed against B.
        let mut r2 = base_doc();
        for op in &stream_b {
            apply(&mut r2, op).unwrap();
        }
        for op in &stream_a {
            let t = transform_against_stream(op, &stream_b);
            apply(&mut r2, &t).unwrap();
        }
        assert_eq!(r1.blocks, r2.blocks, "replicas diverged:\n{r1:?}\n{r2:?}");
        assert_eq!(block_text(&r1, 0), "HelloXY world");
        assert_eq!(block_text(&r1, 1), "A:ond block");
    }

    #[test]
    fn transform_concurrent_inserts_same_offset() {
        let a = Op::InsertText { block: 0, offset: 5, text: "A".into(), actor: "alice".into(), lamport: 1 };
        let b = Op::InsertText { block: 0, offset: 5, text: "B".into(), actor: "bob".into(), lamport: 1 };
        // (lamport, actor) tie-break: alice sorts before bob, so bob's
        // insert shifts right of alice's; alice's does not move.
        match transform(&a, &b) {
            Op::InsertText { offset, .. } => assert_eq!(offset, 6),
            other => panic!("unexpected {other:?}"),
        }
        match transform(&b, &a) {
            Op::InsertText { offset, .. } => assert_eq!(offset, 5),
            other => panic!("unexpected {other:?}"),
        }
        let mut d1 = base_doc();
        apply(&mut d1, &a).unwrap();
        apply(&mut d1, &transform(&a, &b)).unwrap();
        let mut d2 = base_doc();
        apply(&mut d2, &b).unwrap();
        apply(&mut d2, &transform(&b, &a)).unwrap();
        assert_eq!(d1.blocks, d2.blocks);
        assert_eq!(block_text(&d1, 0), "HelloAB world");
    }

    #[test]
    fn delete_vs_insert_transform() {
        let del = Op::DeleteText { block: 0, offset: 0, len: 5, actor: "alice".into(), lamport: 1 };
        // Insert strictly inside the deleted range is consumed (NoOp),
        // and the delete expands to cover it in the other order.
        let ins_inside = Op::InsertText { block: 0, offset: 3, text: "X".into(), actor: "bob".into(), lamport: 1 };
        assert_eq!(transform(&del, &ins_inside), Op::NoOp);
        match transform(&ins_inside, &del) {
            Op::DeleteText { offset, len, .. } => {
                assert_eq!(offset, 0);
                assert_eq!(len, 6);
            }
            other => panic!("unexpected {other:?}"),
        }
        let mut d1 = base_doc();
        apply(&mut d1, &del).unwrap();
        apply(&mut d1, &transform(&del, &ins_inside)).unwrap();
        let mut d2 = base_doc();
        apply(&mut d2, &ins_inside).unwrap();
        apply(&mut d2, &transform(&ins_inside, &del)).unwrap();
        assert_eq!(d1.blocks, d2.blocks);
        assert_eq!(block_text(&d1, 0), " world");
        // Insert at the delete start survives, before the remaining text.
        let ins_start = Op::InsertText { block: 0, offset: 0, text: "X".into(), actor: "bob".into(), lamport: 1 };
        let mut d3 = base_doc();
        apply(&mut d3, &del).unwrap();
        apply(&mut d3, &transform(&del, &ins_start)).unwrap();
        let mut d4 = base_doc();
        apply(&mut d4, &ins_start).unwrap();
        apply(&mut d4, &transform(&ins_start, &del)).unwrap();
        assert_eq!(d3.blocks, d4.blocks);
        assert_eq!(block_text(&d3, 0), "X world");
    }

    #[test]
    fn snapshot_at_version_replays() {
        let mut h = DocHistory::new(base_doc());
        let v0 = h.snapshot_at(0).unwrap();
        assert_eq!(block_text(&v0, 0), "Hello world");
        h.apply_op(Op::InsertText { block: 0, offset: 5, text: "X".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        h.apply_op(Op::DeleteText { block: 1, offset: 0, len: 3, actor: "alice".into(), lamport: 2 }).unwrap();
        let v1 = h.snapshot_at(1).unwrap();
        assert_eq!(block_text(&v1, 0), "HelloX world");
        assert_eq!(block_text(&v1, 1), "second block");
        let v2 = h.snapshot_at(2).unwrap();
        assert_eq!(block_text(&v2, 0), "HelloX world");
        assert_eq!(block_text(&v2, 1), "ond block");
        assert_eq!(v2.blocks, h.document().blocks);
        assert!(matches!(h.snapshot_at(3), Err(DocsError::VersionOutOfRange { .. })));
    }

    #[test]
    fn undo_insert_and_delete() {
        let mut h = DocHistory::new(base_doc());
        h.apply_op(Op::InsertText { block: 0, offset: 5, text: " brave".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        assert_eq!(block_text(h.document(), 0), "Hello brave world");
        let inv = h.undo_last("alice", 2).unwrap();
        assert!(matches!(inv, Op::DeleteText { len: 6, .. }));
        assert_eq!(block_text(h.document(), 0), "Hello world");
        // Delete, then undo restores the exact deleted text.
        h.apply_op(Op::DeleteText { block: 0, offset: 0, len: 5, actor: "alice".into(), lamport: 3 }).unwrap();
        assert_eq!(block_text(h.document(), 0), " world");
        let inv2 = h.undo_last("alice", 4).unwrap();
        match inv2 {
            Op::InsertText { text, .. } => assert_eq!(text, "Hello"),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(block_text(h.document(), 0), "Hello world");
        // Undo of a block op is a typed error, not a silent no-op.
        h.apply_op(Op::InsertBlock { index: 2, block: para("tail"), actor: "alice".into(), lamport: 5 }).unwrap();
        assert_eq!(h.undo_last("alice", 6), Err(DocsError::UnsupportedUndo));
        assert_eq!(h.document().blocks.len(), 3);
    }

    #[test]
    fn format_range_applies() {
        let mut doc = base_doc();
        apply(
            &mut doc,
            &Op::FormatRange { block: 0, start: 0, end: 5, attrs: FormatAttrs::bold(), actor: "alice".into(), lamport: 1 },
        )
        .unwrap();
        match &doc.blocks[0] {
            Block::Paragraph { runs } => {
                assert_eq!(runs.len(), 2);
                assert_eq!(runs[0].text, "Hello");
                assert!(runs[0].bold);
                assert_eq!(runs[1].text, " world");
                assert!(!runs[1].bold);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Formatting a code block is a typed error.
        let mut doc2 = Document::new("d", "o", "t", 0);
        doc2.blocks = vec![Block::Code { text: "x".into() }];
        assert_eq!(
            apply(&mut doc2, &Op::FormatRange { block: 0, start: 0, end: 1, attrs: FormatAttrs::bold(), actor: "a".into(), lamport: 1 }),
            Err(DocsError::UnsupportedForBlock)
        );
    }

    #[test]
    fn comment_anchor_and_resolve() {
        let mut store = CommentStore::new();
        let id = store.add(Comment {
            id: "c-1".into(),
            doc_id: "doc-1".into(),
            block: 1,
            range: Some((0, 5)),
            author: "bob".into(),
            text: "check this".into(),
            at: 1_700_000_100,
            resolved: false,
            replies: vec![],
        });
        store.reply(&id, Reply { author: "alice".into(), text: "on it".into(), at: 1_700_000_200 }).unwrap();
        let c = store.get(&id).unwrap();
        assert_eq!(c.block, 1);
        assert_eq!(c.range, Some((0, 5)));
        assert_eq!(c.replies.len(), 1);
        assert!(!c.resolved);
        store.resolve(&id).unwrap();
        assert!(store.get(&id).unwrap().resolved);
        assert_eq!(store.for_doc("doc-1").len(), 1);
        assert_eq!(store.resolve("missing"), Err(DocsError::CommentNotFound("missing".into())));
    }

    #[test]
    fn export_markdown_exact() {
        let doc = fixture_doc();
        let expected = "# Title\n\nHello **bold** and *italic* [link](https://example.com)\n\n- one\n- two\n\n```\nfn main() {}\n```\n\n> wise <words> & co\n";
        assert_eq!(to_markdown(&doc), expected);
    }

    #[test]
    fn export_html_escapes() {
        let doc = fixture_doc();
        let expected = "<h1>Title</h1>\n<p>Hello <strong>bold</strong> and <em>italic</em> <a href=\"https://example.com\">link</a></p>\n<ul>\n<li>one</li>\n<li>two</li>\n</ul>\n<pre><code>fn main() {}</code></pre>\n<blockquote>wise &lt;words&gt; &amp; co</blockquote>\n";
        assert_eq!(to_html(&doc), expected);
        // A script payload in text is escaped, never emitted raw.
        let mut evil = Document::new("d", "o", "t", 0);
        evil.blocks = vec![para("<script>alert(1)</script>")];
        let html = to_html(&evil);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn malformed_op_typed_errors() {
        let mut doc = base_doc();
        let before = doc.clone();
        assert!(matches!(
            apply(&mut doc, &Op::InsertText { block: 0, offset: 999, text: "x".into(), actor: "a".into(), lamport: 1 }),
            Err(DocsError::OffsetOutOfRange { .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::DeleteText { block: 0, offset: 8, len: 999, actor: "a".into(), lamport: 1 }),
            Err(DocsError::RangeOutOfRange { .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::InsertText { block: 42, offset: 0, text: "x".into(), actor: "a".into(), lamport: 1 }),
            Err(DocsError::BlockOutOfRange { .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::DeleteBlock { index: 42, actor: "a".into(), lamport: 1 }),
            Err(DocsError::BlockOutOfRange { .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::FormatRange { block: 0, start: 9, end: 2, attrs: FormatAttrs::bold(), actor: "a".into(), lamport: 1 }),
            Err(DocsError::RangeOutOfRange { .. })
        ));
        // Every rejected op left the document untouched; nothing panicked.
        assert_eq!(doc.blocks, before.blocks);
        assert_eq!(doc.version, before.version);
    }

    fn suggestion(id: &str, author: &str, base: u64, ops: Vec<Op>) -> Suggestion {
        Suggestion::new(id, "doc-2", author, base, ops, 1_700_000_500)
    }

    #[test]
    fn propose_never_mutates_document() {
        let mut h = DocHistory::new(base_doc());
        h.apply_op(Op::InsertText { block: 0, offset: 5, text: "X".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        let before_doc = h.document().clone();
        let before_log = h.log();
        let mut store = SuggestionStore::new();
        let id = propose_suggestion(
            &h,
            &mut store,
            suggestion("s-1", "bob", 1, vec![
                Op::InsertText { block: 0, offset: 0, text: "Dear ".into(), actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        assert_eq!(id, "s-1");
        // Document, version and op log are exactly as before.
        assert_eq!(h.document(), &before_doc);
        assert_eq!(h.log(), before_log);
        assert_eq!(h.version(), 1);
        let s = store.get("s-1").unwrap();
        assert_eq!(s.state, SuggestionState::Pending);
        assert_eq!(s.author, "bob");
        assert_eq!(s.base_revision, 1);
        // An invalid proposal (bad offset at its base) is a typed
        // error and is not stored.
        assert!(matches!(
            propose_suggestion(
                &h,
                &mut store,
                suggestion("s-bad", "bob", 1, vec![
                    Op::InsertText { block: 0, offset: 999, text: "x".into(), actor: "bob".into(), lamport: 1 },
                ]),
            ),
            Err(DocsError::OffsetOutOfRange { .. })
        ));
        assert!(store.get("s-bad").is_none());
        // A base revision in the future is a typed error too.
        assert!(matches!(
            propose_suggestion(&h, &mut store, suggestion("s-future", "bob", 99, vec![
                Op::InsertText { block: 0, offset: 0, text: "x".into(), actor: "bob".into(), lamport: 1 },
            ])),
            Err(DocsError::VersionOutOfRange { .. })
        ));
    }

    #[test]
    fn accept_transforms_against_later_ops_and_attributes() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        // Bob proposes, at base revision 0, an insert at offset 5.
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-1", "bob", 0, vec![
                Op::InsertText { block: 0, offset: 5, text: "Y".into(), actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        // Alice edits the same spot directly first (revision 1).
        h.apply_op(Op::InsertText { block: 0, offset: 5, text: "X".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        // Alice (the accepter) accepts: the proposal is transformed
        // against her op — same (lamport, actor) tie-break as the
        // convergence tests puts bob's Y after alice's X.
        let applied = accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_600).unwrap();
        assert_eq!(block_text(h.document(), 0), "HelloXY world");
        assert_eq!(h.version(), 2);
        // The accept is an ordinary logged op: the log's second entry
        // is exactly the applied op, actor = accepter.
        assert_eq!(applied.len(), 1);
        match &applied[0] {
            Op::InsertText { offset, text, actor, .. } => {
                assert_eq!(*offset, 6);
                assert_eq!(text, "Y");
                assert_eq!(actor, "alice");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(h.log()[1], applied[0]);
        // Authorship is preserved in the suggestion record.
        let s = store.get("s-1").unwrap();
        assert_eq!(s.state, SuggestionState::Accepted);
        assert_eq!(s.author, "bob");
        assert_eq!(s.resolved_by.as_deref(), Some("alice"));
        assert_eq!(s.resolved_at, Some(1_700_000_600));
        assert_eq!(s.applied_ops, applied);
        // Double-accept is impossible: typed error, nothing changes.
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_700),
            Err(DocsError::SuggestionAlreadyResolved("s-1".into()))
        );
        assert_eq!(h.version(), 2);
        assert_eq!(block_text(h.document(), 0), "HelloXY world");
    }

    #[test]
    fn accept_multi_op_sequence_transforms_as_a_sequence() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        // A two-op sequence: insert "A" at 0, then "B" right after it
        // (offset 1 only makes sense once the first op has applied).
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-seq", "bob", 0, vec![
                Op::InsertText { block: 0, offset: 0, text: "A".into(), actor: "bob".into(), lamport: 1 },
                Op::InsertText { block: 0, offset: 1, text: "B".into(), actor: "bob".into(), lamport: 2 },
            ]),
        )
        .unwrap();
        // A concurrent direct insert at offset 0 lands first.
        h.apply_op(Op::InsertText { block: 0, offset: 0, text: "Z".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        let applied = accept_suggestion(&mut h, &mut store, "s-seq", "alice", 1_700_000_600).unwrap();
        assert_eq!(applied.len(), 2);
        assert_eq!(block_text(h.document(), 0), "ZABHello world");
        assert_eq!(store.get("s-seq").unwrap().state, SuggestionState::Accepted);
    }

    #[test]
    fn accept_conflict_when_target_consumed_by_later_delete() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        // Bob proposes deleting "Hello" at base 0.
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-1", "bob", 0, vec![
                Op::DeleteText { block: 0, offset: 0, len: 5, actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        // Alice deletes exactly that range directly first.
        h.apply_op(Op::DeleteText { block: 0, offset: 0, len: 5, actor: "alice".into(), lamport: 1 }).unwrap();
        assert_eq!(block_text(h.document(), 0), " world");
        let log_before = h.log();
        // The accept must NOT silently apply nothing and claim
        // success: typed conflict error, suggestion Conflicted, and
        // the document/log are exactly as the direct delete left them.
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_600),
            Err(DocsError::SuggestionConflict("s-1".into()))
        );
        let s = store.get("s-1").unwrap();
        assert_eq!(s.state, SuggestionState::Conflicted);
        assert!(s.conflict_reason.is_some());
        assert!(s.applied_ops.is_empty());
        assert_eq!(h.log(), log_before);
        assert_eq!(block_text(h.document(), 0), " world");
        // Conflicted is terminal: a retry is already-resolved.
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_700),
            Err(DocsError::SuggestionAlreadyResolved("s-1".into()))
        );
        assert_eq!(
            reject_suggestion(&mut store, "s-1", "alice", 1_700_000_700),
            Err(DocsError::SuggestionAlreadyResolved("s-1".into()))
        );
    }

    #[test]
    fn accept_conflict_when_insert_target_block_deleted() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-1", "bob", 0, vec![
                Op::InsertText { block: 1, offset: 0, text: "note ".into(), actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        // The anchored block is deleted directly before the accept.
        h.apply_op(Op::DeleteBlock { index: 1, actor: "alice".into(), lamport: 1 }).unwrap();
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_600),
            Err(DocsError::SuggestionConflict("s-1".into()))
        );
        assert_eq!(store.get("s-1").unwrap().state, SuggestionState::Conflicted);
        assert_eq!(h.document().blocks.len(), 1);
        assert_eq!(h.version(), 1);
    }

    #[test]
    fn reject_never_touches_document_and_is_terminal() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-1", "bob", 0, vec![
                Op::InsertText { block: 0, offset: 0, text: "Nope ".into(), actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        let before_doc = h.document().clone();
        let before_log = h.log();
        reject_suggestion(&mut store, "s-1", "alice", 1_700_000_600).unwrap();
        assert_eq!(h.document(), &before_doc);
        assert_eq!(h.log(), before_log);
        let s = store.get("s-1").unwrap();
        assert_eq!(s.state, SuggestionState::Rejected);
        assert_eq!(s.resolved_by.as_deref(), Some("alice"));
        // Accept after reject, and a second reject, are typed errors.
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "s-1", "alice", 1_700_000_700),
            Err(DocsError::SuggestionAlreadyResolved("s-1".into()))
        );
        assert_eq!(
            reject_suggestion(&mut store, "s-1", "alice", 1_700_000_700),
            Err(DocsError::SuggestionAlreadyResolved("s-1".into()))
        );
        // Unknown ids are typed not-found on both paths.
        assert_eq!(
            accept_suggestion(&mut h, &mut store, "nope", "alice", 1_700_000_700),
            Err(DocsError::SuggestionNotFound("nope".into()))
        );
        assert_eq!(
            reject_suggestion(&mut store, "nope", "alice", 1_700_000_700),
            Err(DocsError::SuggestionNotFound("nope".into()))
        );
    }

    #[test]
    fn view_marks_pending_and_exports_stay_clean() {
        let mut h = DocHistory::new(base_doc());
        let mut store = SuggestionStore::new();
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-ins", "bob", 0, vec![
                Op::InsertText { block: 0, offset: 5, text: " brave".into(), actor: "bob".into(), lamport: 1 },
            ]),
        )
        .unwrap();
        propose_suggestion(
            &h,
            &mut store,
            suggestion("s-del", "bob", 0, vec![
                Op::DeleteText { block: 0, offset: 6, len: 5, actor: "bob".into(), lamport: 2 },
            ]),
        )
        .unwrap();
        let view = view_with_suggestions(&h, &store);
        assert_eq!(view.doc_id, "doc-2");
        assert_eq!(view.revision, 0);
        let segs = &view.blocks[0].segments;
        // Original text, the proposed insert (with its id), and the
        // proposed delete of "world" (with its id) are all present
        // as distinctly tagged segments.
        assert!(segs.iter().any(|s| s.kind == SegmentKind::Original && s.text.contains("Hello")));
        assert!(segs.iter().any(|s| s.kind == SegmentKind::ProposedInsert
            && s.text == " brave"
            && s.suggestion_id.as_deref() == Some("s-ins")));
        assert!(segs.iter().any(|s| s.kind == SegmentKind::ProposedDelete
            && s.text == "world"
            && s.suggestion_id.as_deref() == Some("s-del")));
        // The stored document is unchanged by the projection, and
        // the clean exporters never leak pending suggestions: the
        // proposed insert is absent, the proposed-deleted text is
        // still exported (it is still the document's text).
        assert_eq!(block_text(h.document(), 0), "Hello world");
        let md = to_markdown(h.document());
        assert!(!md.contains("brave"), "pending insert leaked into markdown: {md}");
        assert!(md.contains("Hello world"));
        let html = to_html(h.document());
        assert!(!html.contains("brave"), "pending insert leaked into html: {html}");
        // Once rejected, a suggestion no longer marks the view.
        reject_suggestion(&mut store, "s-ins", "alice", 1_700_000_600).unwrap();
        let view2 = view_with_suggestions(&h, &store);
        assert!(!view2.blocks[0]
            .segments
            .iter()
            .any(|s| s.kind == SegmentKind::ProposedInsert));
    }

    // -----------------------------------------------------------------
    // Lane L-131: tables + images (spec row X-1)
    // -----------------------------------------------------------------

    fn cell(text: &str) -> Vec<Run> {
        vec![Run::plain(text)]
    }

    fn table_block() -> Block {
        Block::Table {
            rows: vec![
                vec![cell("Name"), cell("Score")],
                vec![cell("Ann"), cell("10")],
                vec![cell("Bob"), cell("20")],
            ],
        }
    }

    fn table_doc() -> Document {
        let mut doc = Document::new("doc-t", "alice", "Table", 1_700_000_000);
        doc.blocks = vec![para("intro"), table_block()];
        doc
    }

    fn image_block() -> Block {
        Block::Image {
            reference: "drive:img-1?x=1&y=2".into(),
            alt: "a | <cat>".into(),
            width: Some(640),
            height: Some(480),
        }
    }

    fn cell_text(doc: &Document, block: usize, row: usize, col: usize) -> String {
        match &doc.blocks[block] {
            Block::Table { rows } => runs_plain_text(&rows[row][col]),
            other => panic!("not a table: {other:?}"),
        }
    }

    fn grid_text(doc: &Document, block: usize) -> Vec<Vec<String>> {
        match &doc.blocks[block] {
            Block::Table { rows } => rows
                .iter()
                .map(|row| row.iter().map(|c| runs_plain_text(c)).collect())
                .collect(),
            other => panic!("not a table: {other:?}"),
        }
    }

    fn two_replicas(base: &Document, stream_a: &[Op], stream_b: &[Op]) -> (Document, Document) {
        let mut r1 = base.clone();
        for op in stream_a {
            apply(&mut r1, op).unwrap();
        }
        for op in stream_b {
            let t = transform_against_stream(op, stream_a);
            apply(&mut r1, &t).unwrap();
        }
        let mut r2 = base.clone();
        for op in stream_b {
            apply(&mut r2, op).unwrap();
        }
        for op in stream_a {
            let t = transform_against_stream(op, stream_b);
            apply(&mut r2, &t).unwrap();
        }
        assert_eq!(r1.blocks, r2.blocks, "replicas diverged:\n{r1:?}\n{r2:?}");
        (r1, r2)
    }

    #[test]
    fn table_cell_text_and_structure_ops() {
        let mut doc = table_doc();
        // Cell text insert/delete behave like block text, in the cell.
        apply(&mut doc, &Op::InsertCellText { block: 1, row: 1, col: 0, offset: 3, text: "a".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        assert_eq!(cell_text(&doc, 1, 1, 0), "Anna");
        apply(&mut doc, &Op::DeleteCellText { block: 1, row: 1, col: 0, offset: 3, len: 1, actor: "alice".into(), lamport: 2 }).unwrap();
        assert_eq!(cell_text(&doc, 1, 1, 0), "Ann");
        // Cell formatting goes through the run model.
        apply(&mut doc, &Op::FormatCellRange { block: 1, row: 0, col: 0, start: 0, end: 4, attrs: FormatAttrs::bold(), actor: "alice".into(), lamport: 3 }).unwrap();
        match &doc.blocks[1] {
            Block::Table { rows } => {
                assert!(rows[0][0][0].bold);
                assert_eq!(rows[0][0][0].text, "Name");
            }
            other => panic!("unexpected {other:?}"),
        }
        // Structure ops: insert a row, insert a column, delete both.
        apply(&mut doc, &Op::InsertTableRow { block: 1, row: 2, cells: vec![cell("Cy"), cell("30")], actor: "alice".into(), lamport: 4 }).unwrap();
        assert_eq!(grid_text(&doc, 1).len(), 4);
        assert_eq!(cell_text(&doc, 1, 2, 0), "Cy");
        assert_eq!(cell_text(&doc, 1, 3, 0), "Bob");
        apply(&mut doc, &Op::InsertTableColumn { block: 1, col: 2, cells: vec![cell("Rank"), cell("1"), cell("3"), cell("2")], actor: "alice".into(), lamport: 5 }).unwrap();
        assert_eq!(cell_text(&doc, 1, 0, 2), "Rank");
        assert_eq!(cell_text(&doc, 1, 2, 2), "3");
        apply(&mut doc, &Op::DeleteTableColumn { block: 1, col: 2, actor: "alice".into(), lamport: 6 }).unwrap();
        apply(&mut doc, &Op::DeleteTableRow { block: 1, row: 2, actor: "alice".into(), lamport: 7 }).unwrap();
        assert_eq!(
            grid_text(&doc, 1),
            vec![vec!["Name", "Score"], vec!["Ann", "10"], vec!["Bob", "20"]]
        );
        // The block-level text ops do not address tables, cell ops do
        // not address paragraphs, and coordinates are typed errors.
        assert_eq!(
            apply(&mut doc, &Op::InsertText { block: 1, offset: 0, text: "x".into(), actor: "a".into(), lamport: 8 }),
            Err(DocsError::UnsupportedForBlock)
        );
        assert_eq!(
            apply(&mut doc, &Op::InsertCellText { block: 0, row: 0, col: 0, offset: 0, text: "x".into(), actor: "a".into(), lamport: 8 }),
            Err(DocsError::UnsupportedForBlock)
        );
        assert!(matches!(
            apply(&mut doc, &Op::InsertCellText { block: 1, row: 9, col: 0, offset: 0, text: "x".into(), actor: "a".into(), lamport: 8 }),
            Err(DocsError::CellOutOfRange { rows: 3, cols: 2, .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::DeleteTableRow { block: 1, row: 9, actor: "a".into(), lamport: 8 }),
            Err(DocsError::RowOutOfRange { rows: 3, .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::DeleteTableColumn { block: 1, col: 9, actor: "a".into(), lamport: 8 }),
            Err(DocsError::ColumnOutOfRange { cols: 2, .. })
        ));
        assert!(matches!(
            apply(&mut doc, &Op::InsertCellText { block: 1, row: 0, col: 0, offset: 99, text: "x".into(), actor: "a".into(), lamport: 8 }),
            Err(DocsError::OffsetOutOfRange { .. })
        ));
    }

    #[test]
    fn table_and_image_validation_typed_errors() {
        let mut doc = table_doc();
        let before = doc.clone();
        // A ragged table block is rejected, never silently padded.
        let ragged = Block::Table { rows: vec![vec![cell("a"), cell("b")], vec![cell("c")]] };
        assert!(matches!(
            apply(&mut doc, &Op::InsertBlock { index: 2, block: ragged, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        // Empty grid axes are rejected too.
        assert!(matches!(
            apply(&mut doc, &Op::InsertBlock { index: 2, block: Block::Table { rows: vec![] }, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(matches!(
            apply(&mut doc, &Op::InsertBlock { index: 2, block: Block::Table { rows: vec![vec![]] }, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        // A ragged inserted row / column is rejected the same way.
        assert!(matches!(
            apply(&mut doc, &Op::InsertTableRow { block: 1, row: 1, cells: vec![cell("only")], actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(matches!(
            apply(&mut doc, &Op::InsertTableColumn { block: 1, col: 1, cells: vec![cell("only")], actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        // Images: empty reference and zero dimensions are typed errors.
        assert!(matches!(
            apply(&mut doc, &Op::InsertBlock { index: 2, block: Block::Image { reference: "  ".into(), alt: "x".into(), width: None, height: None }, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(matches!(
            apply(&mut doc, &Op::InsertBlock { index: 2, block: Block::Image { reference: "blob:1".into(), alt: "x".into(), width: Some(0), height: None }, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        // Every rejection left the document exactly as it was.
        assert_eq!(doc.blocks, before.blocks);
        assert_eq!(doc.version, before.version);
        // The last row / column of a table cannot be deleted away.
        let mut one = Document::new("doc-1x1", "alice", "One", 1_700_000_000);
        one.blocks = vec![Block::Table { rows: vec![vec![cell("only")]] }];
        assert!(matches!(
            apply(&mut one, &Op::DeleteTableRow { block: 0, row: 0, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(matches!(
            apply(&mut one, &Op::DeleteTableColumn { block: 0, col: 0, actor: "a".into(), lamport: 1 }),
            Err(DocsError::InvalidOperation(_))
        ));
        // A valid image block inserts cleanly and is reference-only
        // data: reference, alt, dimensions — no byte payload field.
        apply(&mut doc, &Op::InsertBlock { index: 2, block: image_block(), actor: "a".into(), lamport: 2 }).unwrap();
        assert_eq!(doc.blocks.len(), 3);
        // Reference-only, by construction: the variant's fields are
        // exactly reference + alt + optional dimensions (the serde
        // shape of this is pinned in the service's X-1 tests, where
        // serde_json is available; this crate does not depend on it).
        match &doc.blocks[2] {
            Block::Image { reference, alt, width, height } => {
                assert_eq!(reference, "drive:img-1?x=1&y=2");
                assert_eq!(alt, "a | <cat>");
                assert_eq!(*width, Some(640));
                assert_eq!(*height, Some(480));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn convergence_table_cells_different_and_same() {
        let base = table_doc();
        // Concurrent edits in DIFFERENT cells are independent.
        let a = vec![Op::InsertCellText { block: 1, row: 1, col: 0, offset: 3, text: "a".into(), actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertCellText { block: 1, row: 2, col: 1, offset: 2, text: "5".into(), actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(cell_text(&r1, 1, 1, 0), "Anna");
        assert_eq!(cell_text(&r1, 1, 2, 1), "205");
        // Concurrent edits in the SAME cell follow the text rules:
        // same offset + lamport, (lamport, actor) orders alice first.
        let a = vec![Op::InsertCellText { block: 1, row: 1, col: 0, offset: 0, text: "A".into(), actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertCellText { block: 1, row: 1, col: 0, offset: 0, text: "B".into(), actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(cell_text(&r1, 1, 1, 0), "ABAnn");
        // A cell insert strictly inside a concurrent cell delete is
        // consumed, symmetrically, exactly like block text.
        let a = vec![Op::DeleteCellText { block: 1, row: 1, col: 0, offset: 0, len: 3, actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertCellText { block: 1, row: 1, col: 0, offset: 1, text: "X".into(), actor: "bob".into(), lamport: 1 }];
        assert_eq!(transform(&a[0], &b[0]), Op::NoOp);
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(cell_text(&r1, 1, 1, 0), "");
        // Concurrent format + insert in one cell also converges.
        let a = vec![Op::FormatCellRange { block: 1, row: 0, col: 1, start: 0, end: 5, attrs: FormatAttrs::bold(), actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertCellText { block: 1, row: 0, col: 1, offset: 5, text: "!".into(), actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(cell_text(&r1, 1, 0, 1), "Score!");
    }

    #[test]
    fn convergence_structure_vs_cell_and_insert_ties() {
        let base = table_doc();
        // A cell edit whose row was concurrently deleted is consumed
        // (NoOp in that order); in the other order the row delete
        // still lands — the grid is never corrupted either way.
        let a = vec![Op::DeleteTableRow { block: 1, row: 1, actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertCellText { block: 1, row: 1, col: 0, offset: 0, text: "X".into(), actor: "bob".into(), lamport: 1 }];
        assert_eq!(transform(&a[0], &b[0]), Op::NoOp);
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(grid_text(&r1, 1), vec![vec!["Name", "Score"], vec!["Bob", "20"]]);
        // A cell edit in a row BELOW the deleted row shifts up.
        let b2 = vec![Op::InsertCellText { block: 1, row: 2, col: 0, offset: 3, text: "by".into(), actor: "bob".into(), lamport: 1 }];
        match transform(&a[0], &b2[0]) {
            Op::InsertCellText { row, .. } => assert_eq!(row, 1),
            other => panic!("unexpected {other:?}"),
        }
        let (r1, _) = two_replicas(&base, &a, &b2);
        assert_eq!(cell_text(&r1, 1, 1, 0), "Bobby");
        // A cell edit whose COLUMN was concurrently deleted is
        // consumed the same way.
        let a = vec![Op::DeleteTableColumn { block: 1, col: 0, actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::DeleteCellText { block: 1, row: 1, col: 0, offset: 0, len: 1, actor: "bob".into(), lamport: 1 }];
        assert_eq!(transform(&a[0], &b[0]), Op::NoOp);
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(grid_text(&r1, 1), vec![vec!["Score"], vec!["10"], vec!["20"]]);
        // Concurrent row inserts at the same position tie-break by
        // (lamport, actor): alice's row lands before bob's.
        let a = vec![Op::InsertTableRow { block: 1, row: 1, cells: vec![cell("A1"), cell("A2")], actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertTableRow { block: 1, row: 1, cells: vec![cell("B1"), cell("B2")], actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(
            grid_text(&r1, 1),
            vec![
                vec!["Name", "Score"],
                vec!["A1", "A2"],
                vec!["B1", "B2"],
                vec!["Ann", "10"],
                vec!["Bob", "20"],
            ]
        );
        // Concurrent column inserts at the same position tie-break
        // the same way.
        let a = vec![Op::InsertTableColumn { block: 1, col: 0, cells: vec![cell("a"), cell("b"), cell("c")], actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertTableColumn { block: 1, col: 0, cells: vec![cell("x"), cell("y"), cell("z")], actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(grid_text(&r1, 1)[0], vec!["a", "x", "Name", "Score"]);
        // A row insert crossing a column insert: the crossing cell
        // is empty in both orders and the grid stays rectangular.
        let a = vec![Op::InsertTableRow { block: 1, row: 1, cells: vec![cell("X"), cell("Y")], actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertTableColumn { block: 1, col: 1, cells: vec![cell("c0"), cell("c1"), cell("c2")], actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(
            grid_text(&r1, 1),
            vec![
                vec!["Name", "c0", "Score"],
                vec!["X", "", "Y"],
                vec!["Ann", "c1", "10"],
                vec!["Bob", "c2", "20"],
            ]
        );
        // A row delete crossing a column insert removes the deleted
        // row's payload cell from the insert, in both orders.
        let a = vec![Op::DeleteTableRow { block: 1, row: 1, actor: "alice".into(), lamport: 1 }];
        let b = vec![Op::InsertTableColumn { block: 1, col: 1, cells: vec![cell("c0"), cell("c1"), cell("c2")], actor: "bob".into(), lamport: 1 }];
        let (r1, _) = two_replicas(&base, &a, &b);
        assert_eq!(
            grid_text(&r1, 1),
            vec![vec!["Name", "c0", "Score"], vec!["Bob", "c2", "20"]]
        );
    }

    #[test]
    fn export_markdown_table_and_image_exact() {
        let mut doc = Document::new("doc-x1", "alice", "X1", 1_700_000_000);
        doc.blocks = vec![
            Block::Table {
                rows: vec![
                    vec![
                        vec![Run { text: "Name".into(), bold: true, ..Run::plain("") }],
                        cell("A|B"),
                    ],
                    vec![cell("a<b"), cell("x|y")],
                ],
            },
            image_block(),
        ];
        // Markdown escaping rule: `|` in a cell or in image alt text
        // becomes `\|` (and cell runs keep their body formatting —
        // the bold header cell proves the shared run formatter);
        // `<` is not special in Markdown and passes through, exactly
        // as it does in body text.
        assert_eq!(
            to_markdown(&doc),
            "| **Name** | A\\|B |\n| --- | --- |\n| a<b | x\\|y |\n\n![a \\| <cat>](drive:img-1?x=1&y=2)\n"
        );
        // HTML escaping rule: cell and alt text go through the body
        // HTML escaper — `<` becomes `&lt;`, `&` in an attribute
        // becomes `&amp;`, quotes cannot break out of attributes —
        // while `|` is not special in HTML and stays literal.
        assert_eq!(
            to_html(&doc),
            "<table>\n<tr><th><strong>Name</strong></th><th>A|B</th></tr>\n<tr><td>a&lt;b</td><td>x|y</td></tr>\n</table>\n<img src=\"drive:img-1?x=1&amp;y=2\" alt=\"a | &lt;cat&gt;\" width=\"640\" height=\"480\">\n"
        );
    }

    #[test]
    fn history_snapshot_replay_with_table_ops() {
        let mut h = DocHistory::new(table_doc());
        h.apply_op(Op::InsertCellText { block: 1, row: 1, col: 1, offset: 2, text: "0".into(), actor: "alice".into(), lamport: 1 }).unwrap();
        h.apply_op(Op::InsertTableRow { block: 1, row: 3, cells: vec![cell("Cy"), cell("30")], actor: "alice".into(), lamport: 2 }).unwrap();
        let v1 = h.snapshot_at(1).unwrap();
        assert_eq!(cell_text(&v1, 1, 1, 1), "100");
        assert_eq!(grid_text(&v1, 1).len(), 3);
        let v2 = h.snapshot_at(2).unwrap();
        assert_eq!(v2.blocks, h.document().blocks);
        assert_eq!(cell_text(&v2, 1, 3, 0), "Cy");
        // Undo of a cell op is a typed UnsupportedUndo, like block
        // and format ops — never a silent no-op.
        assert_eq!(h.undo_last("alice", 3), Err(DocsError::UnsupportedUndo));
    }

    #[test]
    fn suggestions_over_table_content_rejected_view_renders_tables() {
        let mut h = DocHistory::new(table_doc());
        let mut store = SuggestionStore::new();
        // A suggestion carrying a cell op is rejected, typed, at
        // propose time — and is not stored.
        assert!(matches!(
            propose_suggestion(
                &h,
                &mut store,
                suggestion("s-cell", "bob", 0, vec![
                    Op::InsertCellText { block: 1, row: 0, col: 0, offset: 0, text: "x".into(), actor: "bob".into(), lamport: 1 },
                ]),
            ),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(store.get("s-cell").is_none());
        // A structure op in a suggestion is rejected the same way.
        assert!(matches!(
            propose_suggestion(
                &h,
                &mut store,
                suggestion("s-row", "bob", 0, vec![
                    Op::DeleteTableRow { block: 1, row: 1, actor: "bob".into(), lamport: 1 },
                ]),
            ),
            Err(DocsError::InvalidOperation(_))
        ));
        assert!(store.get("s-row").is_none());
        // But a whole-block suggestion (insert an image block) is
        // proposable, and accepting it applies through the log.
        propose_suggestion(
            &h,
            &mut store,
            Suggestion::new("s-img", "doc-t", "bob", 0, vec![
                Op::InsertBlock { index: 2, block: image_block(), actor: "bob".into(), lamport: 1 },
            ], 1_700_000_500),
        )
        .unwrap();
        // The view renders the stored table as its content and the
        // proposed image block as a proposed insert carrying its alt.
        let view = view_with_suggestions(&h, &store);
        let table_view = view.blocks.iter().find(|b| b.kind == "table").unwrap();
        assert!(table_view.segments.iter().any(|s| s.kind == SegmentKind::Original && s.text.contains("Name")));
        let img_view = view.blocks.iter().find(|b| b.kind == "image").unwrap();
        assert_eq!(img_view.inserted_by.as_deref(), Some("s-img"));
        assert!(img_view.segments.iter().any(|s| s.kind == SegmentKind::ProposedInsert && s.text == "a | <cat>"));
        let applied = accept_suggestion(&mut h, &mut store, "s-img", "alice", 1_700_000_600).unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(h.document().blocks.len(), 3);
        assert!(matches!(h.document().blocks[2], Block::Image { .. }));
    }

    // -----------------------------------------------------------------
    // DOCX export (Lane L-132): CRC/ZIP pins + OOXML mapping pins.
    // The reader below is independent of the writer: it parses the
    // end-of-central-directory and the central directory, walks each
    // local header, and checks every stored CRC against a recomputed
    // one (crc32 itself is pinned to known vectors by the first test).
    // -----------------------------------------------------------------

    fn zip_read(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        fn u16le(b: &[u8], off: usize) -> u16 {
            u16::from_le_bytes([b[off], b[off + 1]])
        }
        fn u32le(b: &[u8], off: usize) -> u32 {
            u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
        }
        assert!(bytes.len() >= 22);
        let eocd = bytes.len() - 22; // the writer emits no archive comment
        assert_eq!(u32le(bytes, eocd), 0x0605_4b50, "EOCD signature");
        let count = u16le(bytes, eocd + 10) as usize;
        let cd_offset = u32le(bytes, eocd + 16) as usize;
        let mut out = Vec::new();
        let mut p = cd_offset;
        for _ in 0..count {
            assert_eq!(u32le(bytes, p), 0x0201_4b50, "central directory signature");
            assert_eq!(u16le(bytes, p + 10), 0, "method must be STORED");
            let crc = u32le(bytes, p + 16);
            let size = u32le(bytes, p + 20) as usize;
            assert_eq!(u32le(bytes, p + 24) as usize, size, "STORED sizes are equal");
            let name_len = u16le(bytes, p + 28) as usize;
            let extra_len = u16le(bytes, p + 30) as usize;
            let comment_len = u16le(bytes, p + 32) as usize;
            let local_offset = u32le(bytes, p + 42) as usize;
            let name = String::from_utf8(bytes[p + 46..p + 46 + name_len].to_vec()).unwrap();
            assert_eq!(u32le(bytes, local_offset), 0x0403_4b50, "local header signature");
            let lname_len = u16le(bytes, local_offset + 26) as usize;
            let lextra_len = u16le(bytes, local_offset + 28) as usize;
            assert_eq!(&bytes[local_offset + 30..local_offset + 30 + lname_len], name.as_bytes());
            let data_start = local_offset + 30 + lname_len + lextra_len;
            let data = bytes[data_start..data_start + size].to_vec();
            assert_eq!(crc32(&data), crc, "CRC mismatch for {name}");
            out.push((name, data));
            p += 46 + name_len + extra_len + comment_len;
        }
        out
    }

    fn zip_part<'a>(parts: &'a [(String, Vec<u8>)], name: &str) -> &'a str {
        let (_, data) = parts
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("part {name} missing from {:?}", parts.iter().map(|(n, _)| n).collect::<Vec<_>>()));
        std::str::from_utf8(data).unwrap()
    }

    #[test]
    fn crc32_known_vectors() {
        // The ISO 3309 standard check value, plus two more vectors.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
    }

    #[test]
    fn zip_stored_round_trip_via_independent_reader() {
        let binary: Vec<u8> = (0u8..=255).collect();
        let bytes = zip_stored(&[
            ("a.txt", b"hello"),
            ("empty.bin", b""),
            ("bin.dat", &binary),
        ]);
        let parts = zip_read(&bytes);
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "empty.bin", "bin.dat"]);
        assert_eq!(parts[0].1, b"hello");
        assert!(parts[1].1.is_empty());
        assert_eq!(parts[2].1, binary);
    }

    fn docx_fixture_doc() -> Document {
        let mut doc = Document::new("doc-docx", "alice", "Docx", 1_700_000_000);
        doc.blocks = vec![
            Block::Heading { level: 2, runs: vec![Run::plain("Head")] },
            Block::Heading { level: 9, runs: vec![Run::plain("Deep")] },
            Block::Paragraph {
                runs: vec![
                    Run::plain("Hello "),
                    Run { text: "bold".into(), bold: true, ..Run::plain("") },
                    Run { text: "ital".into(), italic: true, ..Run::plain("") },
                    Run { text: "under".into(), underline: true, ..Run::plain("") },
                    Run { text: "site".into(), link: Some("https://example.com".into()), ..Run::plain("") },
                    Run { text: "again".into(), link: Some("https://example.com".into()), ..Run::plain("") },
                    Run { text: "other".into(), link: Some("https://other.example/x".into()), ..Run::plain("") },
                ],
            },
            Block::List { ordered: true, items: vec![vec![Run::plain("first")], vec![Run::plain("second")]] },
            Block::List { ordered: false, items: vec![vec![Run::plain("bullet")]] },
            Block::Code { text: "let x = 1;\nlet y = 2;".into() },
            Block::Quote { runs: vec![Run::plain("quoted")] },
            Block::Table {
                rows: vec![
                    vec![vec![Run::plain("Name")], vec![Run::plain("Score")]],
                    vec![vec![Run::plain("Ann")], vec![Run { text: "10".into(), bold: true, ..Run::plain("") }]],
                ],
            },
            image_block(),
        ];
        doc
    }

    #[test]
    fn docx_parts_and_feature_mapping() {
        let bytes = to_docx(&docx_fixture_doc());
        assert_eq!(&bytes[..2], b"PK");
        let parts = zip_read(&bytes);
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels"]
        );
        let content_types = zip_part(&parts, "[Content_Types].xml");
        assert!(content_types.contains("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"));
        assert!(content_types.contains("PartName=\"/word/document.xml\""));
        let root_rels = zip_part(&parts, "_rels/.rels");
        assert!(root_rels.contains("relationships/officeDocument"));
        assert!(root_rels.contains("Target=\"word/document.xml\""));

        let xml = zip_part(&parts, "word/document.xml");
        // Headings: style ids, with level 9 clamped to Heading6.
        assert!(xml.contains("<w:pStyle w:val=\"Heading2\"/>"));
        assert!(xml.contains("<w:pStyle w:val=\"Heading6\"/>"));
        assert!(!xml.contains("Heading9"));
        // Runs: bold / italic / underline properties.
        assert!(xml.contains("<w:b/>"));
        assert!(xml.contains("<w:i/>"));
        assert!(xml.contains("<w:u w:val=\"single\"/>"));
        // Whitespace rule: the trailing-space run is preserved.
        assert!(xml.contains("<w:t xml:space=\"preserve\">Hello </w:t>"));
        assert!(xml.contains("<w:t>bold</w:t>"));
        // Links: three hyperlink elements, two distinct relationships.
        assert_eq!(xml.matches("<w:hyperlink ").count(), 3);
        assert!(xml.contains("<w:hyperlink r:id=\"rId1\">"));
        assert!(xml.contains("<w:hyperlink r:id=\"rId2\">"));
        assert!(!xml.contains("rId3"));
        // Lists: literal prefixes (the stated lossy mapping).
        assert!(xml.contains("<w:t xml:space=\"preserve\">1. </w:t>"));
        assert!(xml.contains("<w:t xml:space=\"preserve\">2. </w:t>"));
        assert!(xml.contains("<w:t xml:space=\"preserve\">• </w:t>"));
        // Code: monospace run property, one paragraph per line.
        assert!(xml.contains("w:ascii=\"Consolas\""));
        assert!(xml.contains("<w:t>let x = 1;</w:t>"));
        assert!(xml.contains("<w:t>let y = 2;</w:t>"));
        // Quote style.
        assert!(xml.contains("<w:pStyle w:val=\"Quote\"/>"));
        // Table: header row marked exactly once; cell runs keep attrs.
        assert!(xml.contains("<w:tbl>"));
        assert_eq!(xml.matches("<w:tblHeader").count(), 1);
        assert!(xml.contains("<w:t>Ann</w:t>"));
        // Image: the reference-only placeholder, escaped like body text.
        assert!(xml.contains("[Image: a | &lt;cat&gt; (drive:img-1?x=1&amp;y=2)]"));

        let rels = zip_part(&parts, "word/_rels/document.xml.rels");
        assert_eq!(rels.matches("<Relationship ").count(), 2);
        assert!(rels.contains("Id=\"rId1\""));
        assert!(rels.contains("Target=\"https://example.com\""));
        assert!(rels.contains("Id=\"rId2\""));
        assert!(rels.contains("Target=\"https://other.example/x\""));
        assert!(rels.contains("TargetMode=\"External\""));
    }

    #[test]
    fn docx_no_links_has_no_document_rels_part() {
        let mut doc = Document::new("doc-nolinks", "alice", "Plain", 1_700_000_000);
        doc.blocks = vec![
            Block::Paragraph { runs: vec![Run::plain("no links here")] },
            Block::List { ordered: false, items: vec![vec![Run::plain("item")]] },
            Block::Table { rows: vec![vec![vec![Run::plain("cell")]]] },
        ];
        let parts = zip_read(&to_docx(&doc));
        let names: Vec<&str> = parts.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["[Content_Types].xml", "_rels/.rels", "word/document.xml"]);
        assert!(!zip_part(&parts, "word/document.xml").contains("hyperlink"));
    }

    #[test]
    fn docx_empty_document_is_a_valid_minimum_package() {
        let doc = Document::new("doc-empty", "alice", "Empty", 1_700_000_000);
        let parts = zip_read(&to_docx(&doc));
        assert_eq!(parts.len(), 3);
        assert!(zip_part(&parts, "word/document.xml").contains("<w:body></w:body>"));
    }

    #[test]
    fn docx_export_is_byte_deterministic() {
        let doc = docx_fixture_doc();
        assert_eq!(to_docx(&doc), to_docx(&doc));
        assert_eq!(to_docx(&doc), to_docx(&docx_fixture_doc()));
    }

    // --- DOCX import (Lane L-152) --------------------------------

    /// A document exercising the full emit vocabulary the brief
    /// pins for the emit->import round-trip.
    fn docx_round_trip_doc() -> Document {
        let mut doc = Document::new("doc-rt", "alice", "RT", 1_700_000_000);
        doc.blocks = vec![
            Block::Heading { level: 1, runs: vec![Run::plain("One")] },
            Block::Heading { level: 2, runs: vec![Run::plain("Two")] },
            Block::Heading { level: 3, runs: vec![Run::plain("Three")] },
            Block::Heading { level: 4, runs: vec![Run::plain("Four")] },
            Block::Heading { level: 5, runs: vec![Run::plain("Five")] },
            Block::Heading { level: 6, runs: vec![Run::plain("Six")] },
            // Level 9 clamps to Heading6 at emit; import returns 6.
            Block::Heading { level: 9, runs: vec![Run::plain("Deep")] },
            Block::Paragraph {
                runs: vec![
                    Run::plain("plain "),
                    Run { text: "bold".into(), bold: true, ..Run::plain("") },
                    Run { text: "ital".into(), italic: true, ..Run::plain("") },
                    Run { text: "under".into(), underline: true, ..Run::plain("") },
                    Run {
                        text: "all".into(),
                        bold: true,
                        italic: true,
                        underline: true,
                        ..Run::plain("")
                    },
                    Run { text: "multi\nline".into(), ..Run::plain("") },
                    Run::plain(" trail "),
                ],
            },
            Block::Paragraph {
                runs: vec![
                    Run {
                        text: "site".into(),
                        link: Some("https://example.com".into()),
                        ..Run::plain("")
                    },
                    Run::plain(" and "),
                    Run {
                        text: "again".into(),
                        link: Some("https://example.com".into()),
                        ..Run::plain("")
                    },
                    Run {
                        text: "other".into(),
                        link: Some("https://other.example/x".into()),
                        ..Run::plain("")
                    },
                ],
            },
            Block::Code { text: "let x = 1;\nlet y = 2;".into() },
            Block::Quote { runs: vec![Run::plain("quoted <&>")] },
            Block::Table {
                rows: vec![
                    vec![vec![Run::plain("Name")], vec![Run::plain("Score")]],
                    vec![
                        vec![Run::plain("Ann")],
                        vec![Run { text: "10".into(), bold: true, ..Run::plain("") }],
                    ],
                ],
            },
            Block::Paragraph { runs: vec![] },
        ];
        doc
    }

    #[test]
    fn docx_import_round_trip_full_vocabulary() {
        let doc = docx_round_trip_doc();
        let imported = from_docx(&to_docx(&doc)).unwrap();
        // A pure emit package imports with NO warnings: nothing the
        // emitter writes is a named loss on the way back.
        assert_eq!(imported.warnings, Vec::<DocxImportWarning>::new());
        // Equality on every model field emit carries: the blocks,
        // with the single stated exception that heading level 9 was
        // clamped to 6 at emit and comes back 6.
        let mut expected = doc.blocks.clone();
        expected[6] = Block::Heading { level: 6, runs: vec![Run::plain("Deep")] };
        assert_eq!(imported.document.blocks, expected);
        // Identity is NOT carried by the package and NOT invented:
        // empty id/owner/title, zero timestamps, version 0.
        assert_eq!(imported.document.id, "");
        assert_eq!(imported.document.owner, "");
        assert_eq!(imported.document.title, "");
        assert_eq!(imported.document.created_at, 0);
        assert_eq!(imported.document.updated_at, 0);
        assert_eq!(imported.document.version, 0);
        assert_eq!(imported.document.drive_node_id, None);
    }

    #[test]
    fn docx_import_round_trip_rels_less_document() {
        // No links -> the package has no word/_rels/document.xml.rels
        // part at all; import must not depend on it.
        let mut doc = Document::new("doc-nl", "alice", "NL", 1_700_000_000);
        doc.blocks = vec![
            Block::Paragraph { runs: vec![Run::plain("no links here")] },
            Block::Heading { level: 3, runs: vec![Run::plain("Head")] },
            Block::Table { rows: vec![vec![vec![Run::plain("cell")]]] },
        ];
        let imported = from_docx(&to_docx(&doc)).unwrap();
        assert_eq!(imported.warnings, Vec::<DocxImportWarning>::new());
        assert_eq!(imported.document.blocks, doc.blocks);
    }

    #[test]
    fn docx_import_list_and_image_come_back_as_plain_paragraphs() {
        // The stated emit losses are not reversed and not disguised:
        // list items return as literal-prefix paragraphs and the
        // image returns as its placeholder-text paragraph.
        let mut doc = Document::new("doc-loss", "alice", "Loss", 1_700_000_000);
        doc.blocks = vec![
            Block::List {
                ordered: true,
                items: vec![vec![Run::plain("first")], vec![Run::plain("second")]],
            },
            Block::List { ordered: false, items: vec![vec![Run::plain("bullet")]] },
            image_block(),
        ];
        let imported = from_docx(&to_docx(&doc)).unwrap();
        assert_eq!(imported.warnings, Vec::<DocxImportWarning>::new());
        assert_eq!(
            imported.document.blocks,
            vec![
                Block::Paragraph { runs: vec![Run::plain("1. "), Run::plain("first")] },
                Block::Paragraph { runs: vec![Run::plain("2. "), Run::plain("second")] },
                Block::Paragraph { runs: vec![Run::plain("• "), Run::plain("bullet")] },
                Block::Paragraph {
                    runs: vec![Run::plain("[Image: a | <cat> (drive:img-1?x=1&y=2)]")]
                },
            ]
        );
    }

    #[test]
    fn docx_import_foreign_python_fixture() {
        // A .docx built with Python zipfile (ZIP_STORED) whose
        // document.xml was authored by hand in Word/LibreOffice
        // shape — NOT produced by to_docx. Fixture generated with
        // python3's zipfile module; see tests/fixtures/.
        let bytes = include_bytes!("../tests/fixtures/foreign.docx");
        let imported = from_docx(bytes).unwrap();
        assert_eq!(
            imported.document.blocks,
            vec![
                Block::Heading { level: 1, runs: vec![Run::plain("Foreign Title")] },
                Block::Paragraph {
                    runs: vec![
                        Run::plain("Hello "),
                        Run { text: "bold".into(), bold: true, ..Run::plain("") },
                        Run {
                            text: "site".into(),
                            link: Some("https://foreign.example/?a=1&b=2".into()),
                            ..Run::plain("")
                        },
                    ],
                },
                Block::Paragraph { runs: vec![Run::plain("Sub heading text")] },
                Block::Table {
                    rows: vec![
                        vec![vec![Run::plain("Name")], vec![Run::plain("Score")]],
                        vec![vec![Run::plain("Ann")], vec![Run::plain("10")]],
                    ],
                },
            ]
        );
        // Every cosmetic unknown in the fixture is named exactly
        // once; the hyperlink resolved through the rels part, with
        // its entity-escaped target decoded.
        let mut codes: Vec<&str> = imported.warnings.iter().map(|w| w.code()).collect();
        codes.sort();
        assert_eq!(
            codes,
            vec![
                // bookmarkStart, bookmarkEnd, proofErr, tblStyle,
                // tblGrid, sectPr.
                "dropped_element",
                "dropped_element",
                "dropped_element",
                "dropped_element",
                "dropped_element",
                "dropped_element",
                "dropped_paragraph_property",
                "dropped_run_property",
                "dropped_run_property",
                "ignored_part",
                "ignored_part",
                "unknown_style",
            ]
        );
        assert!(imported
            .warnings
            .contains(&DocxImportWarning::UnknownStyle { style: "Subtitle".into() }));
        assert!(imported
            .warnings
            .contains(&DocxImportWarning::IgnoredPart { part: "word/styles.xml".into() }));
        assert!(imported
            .warnings
            .contains(&DocxImportWarning::IgnoredPart { part: "docProps/core.xml".into() }));
    }

    #[test]
    fn docx_import_deflated_word_default_imports_like_stored_twin() {
        // Word's default output is DEFLATE; since Lane L-155 the
        // DEFLATED foreign fixture imports to the SAME document as
        // its STORED twin. (The DEFLATED fixture carries only the
        // four parts it shares with the STORED one — it omits
        // word/styles.xml and docProps/core.xml — so its warnings
        // are the twin's minus those two parts' IgnoredPart
        // warnings; the imported document is identical.)
        let stored = from_docx(include_bytes!("../tests/fixtures/foreign.docx")).unwrap();
        let deflated =
            from_docx(include_bytes!("../tests/fixtures/foreign-deflated.docx")).unwrap();
        assert_eq!(deflated.document, stored.document);
        let expected_warnings: Vec<DocxImportWarning> = stored
            .warnings
            .iter()
            .filter(|w| {
                !matches!(
                    w,
                    DocxImportWarning::IgnoredPart { part }
                    if part == "word/styles.xml" || part == "docProps/core.xml"
                )
            })
            .cloned()
            .collect();
        assert_eq!(deflated.warnings, expected_warnings);
        assert_eq!(deflated.warnings.len(), stored.warnings.len() - 2);
    }

    /// Build a package by hand (via the shared STORED writer) with
    /// the given document.xml body content.
    fn docx_package_with_body(body: &str) -> Vec<u8> {
        let document_xml = format!(
            "{DOCX_XML_DECL}<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><w:body>{body}</w:body></w:document>"
        );
        zip_stored(&[("word/document.xml", document_xml.as_bytes())])
    }

    #[test]
    fn docx_import_tracked_change_refuses_typed() {
        let bytes = docx_package_with_body(
            "<w:p><w:r><w:t>keep</w:t></w:r><w:ins><w:r><w:t>added</w:t></w:r></w:ins></w:p>",
        );
        match from_docx(&bytes) {
            Err(DocxImportError::UnsupportedConstruct { construct }) => {
                assert!(construct.contains("w:ins"), "{construct}");
            }
            other => panic!("unexpected {other:?}"),
        }
        // A field refuses the same way.
        let bytes = docx_package_with_body(
            "<w:p><w:fldSimple w:instr=\"PAGE\"><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p>",
        );
        match from_docx(&bytes) {
            Err(DocxImportError::UnsupportedConstruct { construct }) => {
                assert!(construct.contains("w:fldSimple"), "{construct}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn docx_import_unknown_style_warns_and_imports_plain() {
        let bytes = docx_package_with_body(
            "<w:p><w:pPr><w:pStyle w:val=\"Subtitle\"/></w:pPr><w:r><w:t>sub</w:t></w:r></w:p>",
        );
        let imported = from_docx(&bytes).unwrap();
        assert_eq!(
            imported.document.blocks,
            vec![Block::Paragraph { runs: vec![Run::plain("sub")] }]
        );
        assert_eq!(
            imported.warnings,
            vec![DocxImportWarning::UnknownStyle { style: "Subtitle".into() }]
        );
    }

    #[test]
    fn docx_import_unresolved_hyperlink_warns_and_imports_plain() {
        // r:id with NO rels part at all: text preserved, link dropped,
        // warning named.
        let bytes = docx_package_with_body(
            "<w:p><w:hyperlink r:id=\"rId99\"><w:r><w:t>site</w:t></w:r></w:hyperlink></w:p>",
        );
        let imported = from_docx(&bytes).unwrap();
        assert_eq!(
            imported.document.blocks,
            vec![Block::Paragraph { runs: vec![Run::plain("site")] }]
        );
        assert_eq!(
            imported.warnings,
            vec![DocxImportWarning::UnresolvedHyperlink { rel_id: "rId99".into() }]
        );
    }

    #[test]
    fn docx_import_missing_document_xml_refuses_typed() {
        let bytes = zip_stored(&[("[Content_Types].xml", b"<Types/>")]);
        assert!(matches!(
            from_docx(&bytes),
            Err(DocxImportError::MissingDocumentXml)
        ));
        // And a non-ZIP input fails at the ZIP layer, typed.
        assert!(matches!(
            from_docx(b"definitely not a zip"),
            Err(DocxImportError::Zip(ZipError::NotAZip))
        ));
    }

    #[test]
    fn docx_import_malformed_xml_is_typed_with_position() {
        let bytes = docx_package_with_body("<w:p><w:r><w:t>oops</w:p>");
        match from_docx(&bytes) {
            Err(DocxImportError::MalformedXml { part, message, .. }) => {
                assert_eq!(part, "word/document.xml");
                assert!(message.contains("does not match"), "{message}");
            }
            other => panic!("unexpected {other:?}"),
        }
        // An unknown entity is malformed too, never guessed.
        let bytes = docx_package_with_body("<w:p><w:r><w:t>a &nbsp; b</w:t></w:r></w:p>");
        assert!(matches!(
            from_docx(&bytes),
            Err(DocxImportError::MalformedXml { .. })
        ));
        // Numeric character references and the predefined entities
        // decode exactly.
        let bytes = docx_package_with_body(
            "<w:p><w:r><w:t>&lt;&#65;&#x42;&amp;&gt;</w:t></w:r></w:p>",
        );
        let imported = from_docx(&bytes).unwrap();
        assert_eq!(
            imported.document.blocks,
            vec![Block::Paragraph { runs: vec![Run::plain("<AB&>")] }]
        );
    }

    #[test]
    fn docx_xml_hostile_content_is_escaped() {
        let mut doc = Document::new("doc-evil", "alice", "Evil", 1_700_000_000);
        doc.blocks = vec![Block::Paragraph {
            runs: vec![
                Run::plain("<a> & \"b\" 'c'"),
                Run {
                    text: "x".into(),
                    link: Some("https://e.example/?a=1&b=\"2\"".into()),
                    ..Run::plain("")
                },
            ],
        }];
        let parts = zip_read(&to_docx(&doc));
        let xml = zip_part(&parts, "word/document.xml");
        assert!(xml.contains("&lt;a&gt; &amp; &quot;b&quot; 'c'"));
        assert!(!xml.contains("<a>"));
        let rels = zip_part(&parts, "word/_rels/document.xml.rels");
        assert!(rels.contains("Target=\"https://e.example/?a=1&amp;b=&quot;2&quot;\""));
    }

    // -----------------------------------------------------------------
    // PDF export (Lane L-154): structural parse-back, no external
    // tools — the tests read the xref table the emitter wrote and
    // check every offset against the bytes themselves.
    // -----------------------------------------------------------------

    /// Byte-preserving view of a PDF as text: byte `b` becomes the
    /// char U+00(b), so string indices are byte offsets (a lossy
    /// UTF-8 conversion would shift them at the binary header
    /// comment and at octal-escaped content bytes).
    fn pdf_text(bytes: &[u8]) -> String {
        bytes.iter().map(|&b| b as char).collect()
    }

    /// Extract the (uncompressed) content streams of a PDF as text.
    fn pdf_streams(bytes: &[u8]) -> Vec<String> {
        let text = pdf_text(bytes);
        let mut out = Vec::new();
        let mut rest = text.as_str();
        while let Some(i) = rest.find("\nstream\n") {
            let after = &rest[i + "\nstream\n".len()..];
            let end = after.find("\nendstream").expect("stream must end");
            out.push(after[..end].to_string());
            rest = &after[end + "\nendstream".len()..];
        }
        out
    }

    fn pdf_fixture_doc() -> Document {
        let mut doc = fixture_doc();
        doc.blocks.push(Block::Table {
            rows: vec![
                vec![vec![Run::plain("Name")], vec![Run::plain("Score")]],
                vec![vec![Run::plain("Ann")], vec![Run::plain("10")]],
            ],
        });
        doc.blocks.push(Block::Image {
            reference: "blob:9".into(),
            alt: "nine".into(),
            width: None,
            height: None,
        });
        doc
    }

    fn pdf_multi_page_doc() -> Document {
        let mut doc = Document::new("doc-pdf-multi", "alice", "Multi", 1_700_000_000);
        let sentence = "The quick brown fox jumps over the lazy dog while the \
                        printer lays out line after line of wrapped text. ";
        for i in 0..40 {
            doc.blocks.push(Block::Paragraph {
                runs: vec![Run::plain(format!("Paragraph {i}. {}", sentence.repeat(3)))],
            });
        }
        doc
    }

    #[test]
    fn pdf_xref_offsets_point_exactly_at_their_objects() {
        let bytes = to_pdf(&pdf_multi_page_doc());
        assert!(bytes.starts_with(b"%PDF-1.4\n"), "PDF 1.4 header");
        let text = pdf_text(&bytes);
        assert!(text.contains("trailer"), "trailer present");
        // startxref points exactly at the xref keyword.
        let sx = text.rfind("startxref\n").expect("startxref present");
        let xref_pos: usize = text[sx + "startxref\n".len()..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(&bytes[xref_pos..xref_pos + 4], b"xref", "startxref must point at xref");
        // Parse the xref table and verify every in-use entry.
        // (The xref/trailer region is pure ASCII, so converting
        // just this slice keeps its indices byte-exact.)
        let xref_owned = pdf_text(&bytes[xref_pos..]);
        let xref = xref_owned.as_str();
        let mut lines = xref.lines();
        assert_eq!(lines.next(), Some("xref"));
        let header = lines.next().unwrap();
        let count: usize = header.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut checked = 0;
        for n in 0..count {
            let entry = lines.next().unwrap_or_else(|| panic!("xref entry {n} missing"));
            let offset: usize = entry[0..10].parse().unwrap();
            let kind = entry[17..].trim();
            if n == 0 {
                assert_eq!(kind, "f", "object 0 is the free entry");
                continue;
            }
            assert_eq!(kind, "n", "object {n} in use");
            let expect = format!("{n} 0 obj");
            assert_eq!(
                &bytes[offset..offset + expect.len()],
                expect.as_bytes(),
                "xref offset for object {n} must point exactly at its header"
            );
            checked += 1;
        }
        assert!(checked >= 10, "catalog/pages/pages+contents/fonts/info checked: {checked}");
        // Page count in the Pages object matches the footers' M.
        let count_pos = text.find("/Count ").unwrap();
        let declared: usize = text[count_pos + "/Count ".len()..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let page_objs = text.matches("/Type /Page /Parent").count();
        assert_eq!(declared, page_objs, "/Count matches the Page objects");
        assert!(declared >= 3, "multi-page fixture spans several pages: {declared}");
        let streams = pdf_streams(&bytes);
        assert_eq!(streams.len(), declared, "one content stream per page");
        let all = streams.join("\n");
        assert!(all.contains(&format!("(Page 1 of {declared})")));
        assert!(all.contains(&format!("(Page {declared} of {declared})")));
    }

    #[test]
    fn pdf_content_streams_carry_the_fixture_text() {
        let bytes = to_pdf(&pdf_fixture_doc());
        let all = pdf_streams(&bytes).join("\n");
        for needle in [
            "(Title)",              // heading
            "(bold)",               // bold run
            "(italic)",             // italic run
            "( link \\(https://example.com\\))", // link run + target in escaped parens
            "(one)",                    // list item
            "(fn main\\(\\) {})",       // code, parens escaped
            "(wise <words> & co)",      // quote
            "(Name)",                   // table header cell
            "(Score)",
            "(Ann)", // table body cell
            "(10)",
            "[Image: nine \\(blob:9\\)]", // image placeholder text
        ] {
            assert!(all.contains(needle), "content streams must contain {needle}");
        }
        // Bold and italic runs selected the variant fonts.
        assert!(all.contains("/F2 "), "Helvetica-Bold used");
        assert!(all.contains("/F3 "), "Helvetica-Oblique used");
        // The image placeholder is a drawn rectangle.
        assert!(all.contains(" re S"), "image placeholder box drawn");
        // The table is a ruled grid (stroke ops present).
        assert!(all.contains(" l S"), "table rules drawn");
    }

    #[test]
    fn pdf_escapes_parens_and_backslash_in_literal_strings() {
        let mut doc = Document::new("doc-pdf-esc", "alice", "Esc", 1_700_000_000);
        doc.blocks = vec![para("a(b) c\\d (e)")];
        let all = pdf_streams(&to_pdf(&doc)).join("\n");
        assert!(all.contains("(a\\(b\\) c\\\\d \\(e\\))"), "escaped literal: {all}");
    }

    #[test]
    fn pdf_substitutes_out_of_winansi_and_reports_the_characters() {
        let mut doc = Document::new("doc-pdf-sub", "alice", "Sub", 1_700_000_000);
        doc.blocks = vec![
            Block::Paragraph {
                runs: vec![Run::plain("Hello \u{4e16}\u{754c} \u{1F600} caf\u{00e9}")],
            },
        ];
        // The policy is countable: exactly the three out-of-WinAnsi
        // characters, sorted; é is WinAnsi and is NOT substituted.
        assert_eq!(
            pdf_substituted_characters(&doc),
            vec!['\u{4e16}', '\u{754c}', '\u{1F600}']
        );
        let all = pdf_streams(&to_pdf(&doc)).join("\n");
        assert!(all.contains("(Hello ?? ? caf\\351)"), "substituted + octal-escaped: {all}");
        // A purely WinAnsi document substitutes nothing.
        assert!(pdf_substituted_characters(&pdf_fixture_doc()).is_empty());
    }

    #[test]
    fn pdf_wrap_never_exceeds_the_measure() {
        // A long prose line wraps into several lines, each within
        // the 468 pt measure, losing no words.
        let sentence = "alpha bravo charlie delta echo foxtrot golf hotel india juliet ";
        let text = sentence.repeat(6);
        let chars = runs_to_pdf_chars(&[Run::plain(text.clone())], false);
        let lines = wrap_pdf_chars(&chars, PDF_BODY_SIZE, false, PDF_TEXT_W);
        assert!(lines.len() >= 3, "long line wraps: {} lines", lines.len());
        for line in &lines {
            assert!(line.width <= PDF_TEXT_W + 0.01, "line width {} within measure", line.width);
        }
        // A single word longer than the measure is hard-split,
        // never overflowing and never looping.
        let long_word = "x".repeat(400);
        let chars = runs_to_pdf_chars(&[Run::plain(long_word)], false);
        let lines = wrap_pdf_chars(&chars, PDF_BODY_SIZE, false, PDF_TEXT_W);
        assert!(lines.len() >= 4, "long word hard-splits: {} lines", lines.len());
        for line in &lines {
            assert!(line.width <= PDF_TEXT_W + 0.01);
        }
        let total: usize = lines
            .iter()
            .flat_map(|l| &l.spans)
            .map(|s| s.bytes.len())
            .sum();
        assert_eq!(total, 400, "no characters lost in the split");
        // And in the emitted file the long paragraph occupies
        // several text lines (the emitted line breaks pin).
        let mut doc = Document::new("doc-pdf-wrap", "alice", "Wrap", 1_700_000_000);
        doc.blocks = vec![Block::Paragraph { runs: vec![Run::plain(text)] }];
        let all = pdf_streams(&to_pdf(&doc)).join("\n");
        assert!(all.matches(" Tj ").count() >= 3, "emitted across multiple lines");
        assert!(all.contains("(alpha bravo"), "first emitted line is the text's start");
    }

    #[test]
    fn pdf_output_is_byte_deterministic() {
        let doc = pdf_fixture_doc();
        assert_eq!(to_pdf(&doc), to_pdf(&doc), "same document, identical bytes");
        let multi = pdf_multi_page_doc();
        assert_eq!(to_pdf(&multi), to_pdf(&multi));
        let bytes = to_pdf(&doc);
        let text = pdf_text(&bytes);
        assert!(text.contains("/Producer (Prism Docs PDF export - il-docs-core)"));
        assert!(!text.contains("/ID"), "no random document ID");
        assert!(!text.contains("CreationDate"), "no timestamps");
    }
}
