//! `il-sheets-service` — Interstitium Sheets (spec §2.7, register
//! G-X2, row X-6): the service layer over `il-sheets-core` (Lane
//! L-33, 2026-11-17). The core (Lane L-17) is a real spreadsheet
//! engine; this crate is its HTTP service wrapper, built on the
//! house pattern of `il-writer-service` (lib + thin main, Bearer
//! auth, typed `{error, code}` JSON, `il-platform` `JsonStore`,
//! per-owner isolation by 404).
//!
//! # What this service adds over the core
//!
//! - **Workbook lifecycle** — create (title plus an optional initial
//!   sheet set, built from the core's `Sheet::new` / `Workbook`
//!   model; the default is the core's own one-sheet `Workbook::new`),
//!   get (metadata + sheet list), list (the owner's workbooks only),
//!   delete. Records persist in the JSON store and survive restarts.
//! - **Cell editing through the core ONLY** — `POST
//!   .../sheets/{sheet}/cells/{ref}` takes a raw spreadsheet input
//!   string. The service classifies the input (a leading `=` means a
//!   formula; `TRUE`/`FALSE` a boolean; a full-string finite `f64` a
//!   number; an empty string clears the cell; anything else is text)
//!   and hands the resulting `il_sheets_core::Cell` to
//!   `Workbook::set_cell`. The service NEVER parses or evaluates a
//!   formula itself: parsing, evaluation, dependency tracking and
//!   cycle detection are the core's, exclusively.
//! - **Reads** — one cell (raw input + computed value + error state),
//!   and rectangular ranges of computed values.
//! - **Sheets** — add a sheet (`Workbook::add_sheet`). The core has
//!   NO rename-sheet or remove-sheet operation, so this service
//!   exposes NO rename/remove-sheet endpoint; inventing one by
//!   mutating the core's public fields behind its back would break
//!   the "through the core only" rule this layer is built on.
//! - **Export** — `GET .../sheets/{sheet}/export` returns CSV of the
//!   sheet's computed values, produced by the core's own
//!   `export_csv` (RFC-4180-style quoting, CRLF records). XLSX
//!   (Lane L-133): `GET .../workbooks/{id}/export/xlsx` (or
//!   `?format=xlsx` on `.../workbooks/{id}/export`) returns the
//!   WHOLE workbook as the core's own `.xlsx` package
//!   (`il_sheets_core::to_xlsx`) in the house binary envelope
//!   `{format, content_type, size_bytes, data_base64}` — the
//!   platform response body is text-only, so the package bytes
//!   travel base64-encoded and decode byte-identically to the
//!   core export, exactly as the docs service's docx export does.
//!   The XLSX route's ACL is the CSV route's ACL (any access
//!   holder, Viewers included; a non-grantee is 404).
//! - **Import (row X-7, Lane L-153)** — `POST
//!   /api/v1/workbooks/import` with the export envelope's mirror
//!   image, `{format: "xlsx", data_base64}` (plus optional
//!   `owner` / `title`: the package carries neither, the title
//!   defaults to `Imported workbook`, the id to a fresh UUID).
//!   The core's importer (`il_sheets_core::from_xlsx`) parses the
//!   package; the imported workbook is stored as a new record
//!   owned by the named owner. The `201` response is the created
//!   workbook's metadata view plus `format` and the import
//!   `warnings` verbatim (`{code, message}` entries — the
//!   calendar/docs services' import-report shape). STORED and
//!   DEFLATE packages import (DEFLATE is Excel's default; the
//!   core decodes it via `il-zip`'s hand-rolled inflater, Lane
//!   L-155). Refusals are typed and store **nothing**: a
//!   meaning-changing construct the model cannot carry → `422`
//!   `unsupported_construct` / `unsupported_cell_type`; a package
//!   compressed with a method other than STORED/DEFLATE (e.g.
//!   bzip2) → `422` `unsupported_compression`; a corrupt DEFLATE
//!   stream → `400` `corrupt_deflate`; malformed packages/XML →
//!   `400`. Auth is the create gate: any
//!   authenticated account imports into its own ownership; no
//!   token is `401`.
//! - **Sharing** — record-level grants `{workbook_id, grantee,
//!   role}` with `role: Viewer | Editor`, enforced on every path:
//!   a Viewer may read but any write attempt is 403; an Editor may
//!   read and edit cells/sheets but may not delete the workbook or
//!   manage grants (owner-only, 403); a non-grantee is 404, exactly
//!   like a stranger to an unshared workbook, so existence is not
//!   leaked. This is a service-level ACL over stored records — it is
//!   NOT end-to-end-encrypted sharing, and is not described as such.
//!
//! # Recalculation honesty
//!
//! Evaluation happens ON WRITE, in the core: `Workbook::set_cell`
//! re-evaluates the edited cell plus its transitive dependents (in
//! topological order, with global cycle detection) and caches each
//! formula's computed value in the cell. Reads in this service —
//! get cell, get range, CSV export — serve those cached computed
//! values via `Sheet::value` / `Cell::effective_value` and trigger
//! NO evaluation of their own. There is no calculation engine in
//! this crate to invent semantics for; the core's semantics (its
//! 12 supported functions, its coercion rules, its error values)
//! are the service's semantics, verbatim.
//!
//! # Error honesty
//!
//! A spreadsheet error reported by the core is DATA, surfaced
//! verbatim: an unsupported function evaluates (in the core) to the
//! value `#NAME?`, a dependency cycle to `#CYCLE!`, division by
//! zero to `#DIV/0!`, and so on. Cell and range responses carry the
//! code in their `computed` value (`{"kind":"error","value":...}`)
//! and again in a top-level `error` field on single-cell reads.
//! Errors are never hidden, swallowed, or converted to 0.
//!
//! # Per-row accounting (spec row X-6)
//!
//! X-6 asks for "Spreadsheets (Sheets): grid, formulas, formatting"
//! via a Sheets module whose formula engine is its own build. The
//! CORE half is real (L-17): grid model, the formula engine (12
//! functions: SUM, AVERAGE, MIN, MAX, COUNT, COUNTA, IF, AND, OR,
//! NOT, ABS, ROUND), recalculation, CSV. THIS lane adds the service
//! layer: authenticated workbook CRUD, cell/range APIs over the
//! core, sheet creation, CSV export over HTTP, and service-level
//! sharing grants. XLSX export landed later (Lane L-133, core
//! `to_xlsx` + the workbook export route above; spec row X-7).
//! What remains, honestly: the UI grid (no client surface exists
//! in this crate), real-time collaboration (no
//! presence/OT/CRDT anywhere), XLSX import for compression
//! methods beyond STORED/DEFLATE (those packages refuse typed,
//! naming the entry), formatting RENDERING (the core stores
//! per-cell format strings but never renders them, and this service
//! does not expose formats), and every function beyond the core's
//! 12 (an unsupported function is `#NAME?`, by design).
//!
//! Auth: Bearer tokens, the suite pattern — validated against the
//! auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service
//! tokens injected via configuration (`IL_SHEETS_SERVICE_TOKENS`,
//! comma-separated; tests inject theirs directly). Missing/invalid
//! token -> 401 on every API route. The owner is named at creation
//! and on `?owner=` / body `owner` for the other routes (the house
//! convention); another owner's workbook is 404, not 403.

use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use il_sheets_core::{
    export_csv, format_a1, format_number, from_xlsx, parse_a1, parse_range, to_xlsx, A1Ref, Cell,
    Sheet, SheetsError, Value, Workbook, XlsxImportError, XlsxImportWarning, ZipError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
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
        ServiceAuth {
            token_hashes: tokens.iter().map(|t| session_hash(t)).collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let tokens: Vec<String> = std::env::var("IL_SHEETS_SERVICE_TOKENS")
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
    let value: JsonValue = serde_json::from_str(body_text).ok()?;
    if value["active"].as_bool() == Some(true) {
        value["identity_id"].as_str().map(|s| s.to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct SheetsConfig {
    pub auth: ServiceAuth,
}

impl SheetsConfig {
    pub fn from_env() -> SheetsConfig {
        SheetsConfig { auth: ServiceAuth::from_env() }
    }

    pub fn new(auth: ServiceAuth) -> SheetsConfig {
        SheetsConfig { auth }
    }
}

// ---------------------------------------------------------------------------
// Records: workbook + sharing grants
// ---------------------------------------------------------------------------

/// A sharing role on one workbook (service-level ACL — see lib docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareRole {
    Viewer,
    Editor,
}

impl ShareRole {
    pub fn parse(s: &str) -> Option<ShareRole> {
        match s {
            "Viewer" | "viewer" => Some(ShareRole::Viewer),
            "Editor" | "editor" => Some(ShareRole::Editor),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ShareRole::Viewer => "Viewer",
            ShareRole::Editor => "Editor",
        }
    }
}

/// One record-level sharing grant: `{workbook_id, grantee, role}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub workbook_id: String,
    pub grantee: String,
    pub role: ShareRole,
}

impl Grant {
    fn json(&self) -> JsonValue {
        json!({
            "workbook_id": self.workbook_id,
            "grantee": self.grantee,
            "role": self.role.as_str(),
        })
    }
}

/// How a named owner stands towards a workbook record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Owner,
    Editor,
    Viewer,
}

impl Access {
    fn as_str(&self) -> &'static str {
        match self {
            Access::Owner => "Owner",
            Access::Editor => "Editor",
            Access::Viewer => "Viewer",
        }
    }
    fn can_write(&self) -> bool {
        matches!(self, Access::Owner | Access::Editor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkbookRecord {
    pub id: String,
    pub owner: String,
    pub title: String,
    /// The spreadsheet itself — the core's model, stored as-is.
    pub workbook: Workbook,
    #[serde(default)]
    pub grants: Vec<Grant>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl WorkbookRecord {
    fn access_for(&self, owner: &str) -> Option<Access> {
        if self.owner == owner {
            return Some(Access::Owner);
        }
        self.grants.iter().find(|g| g.grantee == owner).map(|g| match g.role {
            ShareRole::Editor => Access::Editor,
            ShareRole::Viewer => Access::Viewer,
        })
    }

    fn metadata_json(&self, access: Access) -> JsonValue {
        json!({
            "id": self.id,
            "owner": self.owner,
            "title": self.title,
            "sheets": self.workbook.sheets.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
            "sheet_count": self.workbook.sheets.len(),
            "access": access.as_str(),
            "grants": self.grants.iter().map(|g| g.json()).collect::<Vec<_>>(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    workbooks: Vec<WorkbookRecord>,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn workbook_not_found() -> Response {
    typed_response(404, "workbook_not_found", "workbook not found")
}

fn sheet_not_found() -> Response {
    typed_response(404, "sheet_not_found", "sheet not found in this workbook")
}

fn forbidden(message: &str) -> Response {
    typed_response(403, "forbidden", message)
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

fn find_record(store: &Store, id: &str) -> Option<WorkbookRecord> {
    store.workbooks.iter().find(|w| w.id == id).cloned()
}

/// Resolve a record plus the requester's access. `None` (→ 404) for
/// a missing workbook AND for a requester who is neither owner nor
/// grantee — the two are indistinguishable by design.
fn resolve(store: &Shared, id: &str, owner: &str) -> Option<(WorkbookRecord, Access)> {
    store.read(|s| {
        let rec = find_record(s, id)?;
        let access = rec.access_for(owner)?;
        Some((rec, access))
    })
}

/// Read access: owner or any grantee; otherwise 404.
fn require_read(store: &Shared, id: &str, owner: &str) -> Result<(WorkbookRecord, Access), Response> {
    resolve(store, id, owner).ok_or_else(workbook_not_found)
}

/// Write access (cell edits, adding sheets): owner or Editor;
/// a Viewer is 403, a non-grantee is 404.
fn require_write(store: &Shared, id: &str, owner: &str) -> Result<(WorkbookRecord, Access), Response> {
    let (rec, access) = require_read(store, id, owner)?;
    if access.can_write() {
        Ok((rec, access))
    } else {
        Err(forbidden("a Viewer grant is read-only; editing requires an Editor grant or ownership"))
    }
}

/// Owner-only access (delete, grant management): a grantee of any
/// role is 403, a non-grantee is 404.
fn require_owner(store: &Shared, id: &str, owner: &str) -> Result<WorkbookRecord, Response> {
    let (rec, access) = require_read(store, id, owner)?;
    if access == Access::Owner {
        Ok(rec)
    } else {
        Err(forbidden("only the workbook owner may perform this operation"))
    }
}

fn replace_record(store: &Shared, rec: &WorkbookRecord) -> Result<(), PlatformError> {
    let stored = rec.clone();
    store.mutate(|s| {
        if let Some(existing) = s.workbooks.iter_mut().find(|w| w.id == stored.id) {
            *existing = stored;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Value / cell JSON (the core's values, verbatim)
// ---------------------------------------------------------------------------

/// A core `Value` as JSON. An error value carries the core's code
/// verbatim (`#NAME?`, `#CYCLE!`, ...) — never rewritten.
fn value_json(v: &Value) -> JsonValue {
    match v {
        Value::Empty => json!({ "kind": "empty" }),
        Value::Number(n) => json!({ "kind": "number", "value": n }),
        Value::Text(s) => json!({ "kind": "text", "value": s }),
        Value::Bool(b) => json!({ "kind": "bool", "value": b }),
        Value::Error(e) => json!({ "kind": "error", "value": e }),
    }
}

/// The raw input a cell was set with, reconstructed from the core's
/// `Cell`: formula source for a formula, the literal for a literal,
/// `null` for an empty (absent) cell.
fn raw_input(cell: Option<&Cell>) -> JsonValue {
    match cell {
        None | Some(Cell::Empty) => JsonValue::Null,
        Some(Cell::Number(n)) => json!(format_number(*n)),
        Some(Cell::Text(s)) => json!(s.clone()),
        Some(Cell::Bool(b)) => json!(if *b { "TRUE" } else { "FALSE" }),
        Some(Cell::Formula(src, _)) => json!(src.clone()),
        Some(Cell::Error(e)) => json!(e.clone()),
    }
}

fn cell_json(rec: &WorkbookRecord, sheet_name: &str, row: u32, col: u32) -> JsonValue {
    let sheet = rec.workbook.sheet(sheet_name);
    let cell = sheet.and_then(|s| s.get(row, col));
    // The computed value as the core last calculated it (on write).
    let value = sheet.map(|s| s.value(row, col)).unwrap_or(Value::Empty);
    let error = match &value {
        Value::Error(e) => json!(e.clone()),
        _ => JsonValue::Null,
    };
    json!({
        "workbook_id": rec.id,
        "sheet": sheet_name,
        "ref": format_a1(&A1Ref { sheet: None, row, col, row_abs: false, col_abs: false }),
        "row": row,
        "col": col,
        "input": raw_input(cell),
        "computed": value_json(&value),
        "error": error,
    })
}

/// Classify a raw input string into the core's `Cell`. This is
/// input classification only — a formula string is stored via
/// `Cell::formula` and is parsed/evaluated by the core inside
/// `Workbook::set_cell`, never here.
fn cell_from_input(input: &str) -> Cell {
    if input.starts_with('=') {
        Cell::formula(input.to_string())
    } else if input.is_empty() {
        Cell::Empty
    } else if input.eq_ignore_ascii_case("TRUE") {
        Cell::Bool(true)
    } else if input.eq_ignore_ascii_case("FALSE") {
        Cell::Bool(false)
    } else if let Ok(n) = input.parse::<f64>() {
        if n.is_finite() {
            Cell::Number(n)
        } else {
            Cell::Text(input.to_string())
        }
    } else {
        Cell::Text(input.to_string())
    }
}

fn sheets_error_response(e: SheetsError) -> Response {
    match e {
        SheetsError::SheetNotFound(_) => sheet_not_found(),
        SheetsError::InvalidRef(m) | SheetsError::InvalidRange(m) => {
            typed_response(400, "invalid_ref", &m)
        }
        other => typed_response(400, "bad_request", &other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Sheets</title></head>
<body>
<h1>Interstitium Sheets</h1>
<p>Workbooks with a real formula engine (12 functions), computed
cell and range reads, CSV export per sheet, and XLSX export and
import of the whole workbook, over the il-sheets-core
engine. An Interstitium Labs product. Formulas are evaluated by
the core on write; spreadsheet errors such as #NAME? and #CYCLE!
are surfaced verbatim as data.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct CreateWorkbookRequest {
    #[serde(default)]
    owner: Option<String>,
    title: String,
    #[serde(default)]
    sheets: Option<Vec<String>>,
}

fn create_workbook(store: &Shared, config: &SheetsConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateWorkbookRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.title.trim().is_empty() {
        return typed_response(400, "bad_request", "a workbook title is required");
    }
    // The initial sheet set, per the core's model: the core's own
    // default (one sheet named "Sheet1") when none is named, else
    // one core `Sheet::new` per named sheet, in order.
    let workbook = match &req.sheets {
        None => Workbook::new(),
        Some(names) if names.is_empty() => Workbook::new(),
        Some(names) => {
            let mut seen: Vec<&str> = Vec::new();
            for name in names {
                if name.trim().is_empty() {
                    return typed_response(400, "bad_sheet_name", "sheet names must be non-empty");
                }
                if seen.contains(&name.as_str()) {
                    return typed_response(409, "duplicate_sheet", "sheet names must be unique");
                }
                seen.push(name.as_str());
            }
            Workbook { sheets: names.iter().map(|n| Sheet::new(n.clone())).collect() }
        }
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_OWNER.to_string());
    let now = now_unix();
    let rec = WorkbookRecord {
        id: Uuid::new_v4().to_string(),
        owner,
        title: req.title.clone(),
        workbook,
        grants: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let body = rec.metadata_json(Access::Owner);
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.workbooks.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

/// List: the owner's own workbooks only (shared-to-them workbooks
/// are reachable by id, per their grant, but are not listed here).
fn list_workbooks(store: &Shared, config: &SheetsConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    store.read(|s| {
        let books: Vec<JsonValue> = s
            .workbooks
            .iter()
            .filter(|w| w.owner == owner)
            .map(|w| w.metadata_json(Access::Owner))
            .collect();
        Response::json(200, json!(books))
    })
}

fn get_workbook(store: &Shared, config: &SheetsConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    match require_read(store, id, &owner) {
        Ok((rec, access)) => Response::json(200, rec.metadata_json(access)),
        Err(resp) => resp,
    }
}

fn delete_workbook(store: &Shared, config: &SheetsConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    if let Err(resp) = require_owner(store, id, &owner) {
        return resp;
    }
    let result = store.mutate(|s| {
        s.workbooks.retain(|w| w.id != id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "id": id, "deleted": true })),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AddSheetRequest {
    #[serde(default)]
    owner: Option<String>,
    name: String,
}

/// Add a sheet through the core's `Workbook::add_sheet`. (Rename
/// and remove have no core operation and no endpoint — see lib docs.)
fn add_sheet(store: &Shared, config: &SheetsConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AddSheetRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| owner_param(request));
    let (mut rec, access) = match require_write(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_sheet_name", "a sheet name is required");
    }
    if rec.workbook.sheet(&req.name).is_some() {
        return typed_response(409, "duplicate_sheet", "a sheet with that name already exists");
    }
    rec.workbook.add_sheet(req.name.clone());
    rec.updated_at = now_unix();
    let body = rec.metadata_json(access);
    match replace_record(store, &rec) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct SetCellRequest {
    #[serde(default)]
    owner: Option<String>,
    input: String,
}

/// Set one cell from a raw input string, through the core only:
/// the classified `Cell` goes to `Workbook::set_cell`, which parses,
/// evaluates and recalcs dependents in the core. The response is
/// the edited cell's post-recalc state plus the core's changed set
/// (the cells whose effective value actually changed).
fn set_cell(
    store: &Shared,
    config: &SheetsConfig,
    request: &Request,
    id: &str,
    sheet_name: &str,
    ref_text: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: SetCellRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| owner_param(request));
    let (mut rec, _access) = match require_write(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let a1 = match parse_a1(ref_text) {
        Ok(r) => r,
        Err(e) => return sheets_error_response(e),
    };
    if let Some(s) = &a1.sheet {
        if s != sheet_name {
            return typed_response(400, "invalid_ref", "the reference's sheet does not match the path sheet");
        }
    }
    let cell = cell_from_input(&req.input);
    let changed = match rec.workbook.set_cell(sheet_name, a1.row, a1.col, cell) {
        Ok(changed) => changed,
        Err(e) => return sheets_error_response(e),
    };
    rec.updated_at = now_unix();
    let mut body = cell_json(&rec, sheet_name, a1.row, a1.col);
    body["changed"] = json!(changed
        .iter()
        .map(|addr| json!({ "sheet": addr.sheet, "ref": addr.a1() }))
        .collect::<Vec<_>>());
    match replace_record(store, &rec) {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_cell(
    store: &Shared,
    config: &SheetsConfig,
    request: &Request,
    id: &str,
    sheet_name: &str,
    ref_text: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let (rec, _access) = match require_read(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if rec.workbook.sheet(sheet_name).is_none() {
        return sheet_not_found();
    }
    let a1 = match parse_a1(ref_text) {
        Ok(r) => r,
        Err(e) => return sheets_error_response(e),
    };
    Response::json(200, cell_json(&rec, sheet_name, a1.row, a1.col))
}

/// A rectangular block of computed values, row-major, read from the
/// core's cached values (evaluation happened on write — see docs).
fn get_range(
    store: &Shared,
    config: &SheetsConfig,
    request: &Request,
    id: &str,
    sheet_name: &str,
    range_text: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let (rec, _access) = match require_read(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let sheet = match rec.workbook.sheet(sheet_name) {
        Some(s) => s,
        None => return sheet_not_found(),
    };
    let range = match parse_range(range_text) {
        Ok(r) => r,
        Err(e) => return sheets_error_response(e),
    };
    if let Some(s) = &range.sheet {
        if s != sheet_name {
            return typed_response(400, "invalid_ref", "the range's sheet does not match the path sheet");
        }
    }
    let mut rows: Vec<JsonValue> = Vec::new();
    for r in range.start_row..=range.end_row {
        let mut row: Vec<JsonValue> = Vec::new();
        for c in range.start_col..=range.end_col {
            row.push(value_json(&sheet.value(r, c)));
        }
        rows.push(json!(row));
    }
    Response::json(
        200,
        json!({
            "workbook_id": rec.id,
            "sheet": sheet_name,
            "range": range_text,
            "values": rows,
        }),
    )
}

/// The OOXML spreadsheet content type a `.xlsx` body carries. It
/// travels as a field of the export envelope (see
/// [`export_workbook`]), because the transport body is the base64
/// envelope, not the package bytes themselves.
const XLSX_CONTENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (with padding), hand-rolled: this service's
/// dependency set has no base64 crate and none may be added. Used
/// only for the xlsx export envelope below. (The docs service
/// hand-rolls the identical encoder for its docx envelope.)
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

/// Standard base64 decoding, the encoder's strict inverse, for
/// the xlsx import envelope: the input must be a multiple of 4 in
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

/// XLSX export of the WHOLE workbook (every sheet), via the
/// core's own `to_xlsx`. Binary body over a text-only transport:
/// the platform `Response` carries bodies as text, so — following
/// the docs service's docx export precedent — this route returns
/// the JSON envelope `{workbook_id, format, content_type,
/// size_bytes, data_base64}` whose `data_base64` decodes to
/// exactly the core exporter's bytes. The ACL is the CSV export
/// route's ACL: any access holder (owner or grantee, Viewers
/// included) may export; a non-grantee is 404.
fn export_workbook(
    store: &Shared,
    config: &SheetsConfig,
    request: &Request,
    id: &str,
    format_segment: Option<&str>,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let format = format_segment
        .map(|s| s.to_string())
        .or_else(|| query_param(&request.query, "format"))
        .unwrap_or_else(|| "xlsx".to_string());
    if format != "xlsx" {
        return typed_response(
            400,
            "unsupported_format",
            &format!("workbook export format '{format}' is not supported (xlsx)"),
        );
    }
    let owner = owner_param(request);
    let (rec, _access) = match require_read(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let bytes = to_xlsx(&rec.workbook);
    Response::json(
        200,
        json!({
            "workbook_id": rec.id,
            "format": "xlsx",
            "content_type": XLSX_CONTENT_TYPE,
            "size_bytes": bytes.len(),
            "data_base64": base64_encode(&bytes),
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: import (spec row X-7, Lane L-153)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ImportWorkbookRequest {
    format: String,
    data_base64: String,
    /// The package carries no owner; named exactly as on create
    /// (the default owner when absent or blank).
    #[serde(default)]
    owner: Option<String>,
    /// The package carries no title either; defaults to
    /// `Imported workbook` when absent or blank.
    #[serde(default)]
    title: Option<String>,
}

/// One import warning in the response JSON: the core warning's
/// stable code plus its message, verbatim (the calendar/docs
/// services' import-report shape).
fn import_warning_json(warning: &XlsxImportWarning) -> JsonValue {
    json!({ "code": warning.code(), "message": warning.to_string() })
}

/// Map a core import refusal onto this service's typed errors. A
/// refusal always stores nothing (the handler returns before any
/// store mutation).
fn xlsx_import_error_response(err: &XlsxImportError) -> Response {
    let (status, code) = match err {
        XlsxImportError::Zip(ZipError::UnsupportedCompression { .. }) => {
            (422, "unsupported_compression")
        }
        // DEFLATE itself is supported (Lane L-155): a stream that
        // fails to inflate is a corrupt package, not an unsupported
        // one — 400-class, distinct from the 422 above.
        XlsxImportError::Zip(ZipError::Inflate { .. }) => (400, "corrupt_deflate"),
        XlsxImportError::Zip(ZipError::CrcMismatch { .. }) => (400, "zip_crc_mismatch"),
        XlsxImportError::Zip(_) => (400, "invalid_zip"),
        XlsxImportError::MissingWorkbookXml => (400, "missing_workbook_xml"),
        XlsxImportError::MissingWorksheetPart { .. } => (400, "missing_worksheet_part"),
        XlsxImportError::InvalidUtf8 { .. } => (400, "invalid_utf8"),
        XlsxImportError::MalformedXml { .. } => (400, "malformed_xml"),
        XlsxImportError::MalformedWorkbook(_) => (400, "malformed_workbook"),
        XlsxImportError::UnsupportedConstruct { .. } => (422, "unsupported_construct"),
        XlsxImportError::UnsupportedCellType { .. } => (422, "unsupported_cell_type"),
    };
    typed_response(status, code, &err.to_string())
}

/// XLSX import: the export envelope's mirror image. The core
/// importer is all-or-nothing — on a typed refusal nothing below
/// runs and nothing is stored. On success the imported workbook
/// becomes a new record (fresh UUID, no grants) owned by the
/// named owner, and the response is its metadata view plus
/// `format` and the import warnings verbatim.
fn import_workbook(store: &Shared, config: &SheetsConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ImportWorkbookRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.format != "xlsx" {
        return typed_response(
            400,
            "unsupported_format",
            &format!("import format '{}' is not supported (xlsx)", req.format),
        );
    }
    let bytes = match base64_decode(&req.data_base64) {
        Ok(b) => b,
        Err(()) => {
            return typed_response(400, "invalid_base64", "data_base64 is not valid standard base64")
        }
    };
    let imported = match from_xlsx(&bytes) {
        Ok(imported) => imported,
        Err(e) => return xlsx_import_error_response(&e),
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_OWNER.to_string());
    let title = req
        .title
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| "Imported workbook".to_string());
    let now = now_unix();
    let rec = WorkbookRecord {
        id: Uuid::new_v4().to_string(),
        owner,
        title,
        workbook: imported.workbook,
        grants: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let mut body = rec.metadata_json(Access::Owner);
    body["format"] = json!("xlsx");
    body["warnings"] =
        json!(imported.warnings.iter().map(import_warning_json).collect::<Vec<_>>());
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.workbooks.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

/// CSV export of one sheet's computed values, via the core's own
/// `export_csv` (RFC-4180-style quoting, CRLF records). CSV only.
fn export_sheet(
    store: &Shared,
    config: &SheetsConfig,
    request: &Request,
    id: &str,
    sheet_name: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    let (rec, _access) = match require_read(store, id, &owner) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    match rec.workbook.sheet(sheet_name) {
        Some(sheet) => Response {
            status: 200,
            content_type: "text/csv; charset=utf-8",
            body: export_csv(sheet),
        },
        None => sheet_not_found(),
    }
}

#[derive(Deserialize)]
struct ShareRequest {
    #[serde(default)]
    owner: Option<String>,
    grantee: String,
    role: String,
}

/// Create or update a grant on a workbook. Owner-only. This is a
/// service-level ACL record (see lib docs), not E2EE sharing.
fn create_share(store: &Shared, config: &SheetsConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ShareRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let owner = req
        .owner
        .filter(|o| !o.trim().is_empty())
        .unwrap_or_else(|| owner_param(request));
    let mut rec = match require_owner(store, id, &owner) {
        Ok(rec) => rec,
        Err(resp) => return resp,
    };
    if req.grantee.trim().is_empty() {
        return typed_response(400, "bad_request", "a grantee is required");
    }
    if req.grantee == rec.owner {
        return typed_response(400, "bad_request", "the owner already has full access; grants are for other identities");
    }
    let role = match ShareRole::parse(&req.role) {
        Some(r) => r,
        None => return typed_response(400, "bad_role", "role must be Viewer or Editor"),
    };
    let grant = Grant { workbook_id: rec.id.clone(), grantee: req.grantee.clone(), role };
    if let Some(existing) = rec.grants.iter_mut().find(|g| g.grantee == grant.grantee) {
        existing.role = role;
    } else {
        rec.grants.push(grant.clone());
    }
    rec.updated_at = now_unix();
    let body = grant.json();
    match replace_record(store, &rec) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_shares(store: &Shared, config: &SheetsConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let owner = owner_param(request);
    match require_owner(store, id, &owner) {
        Ok(rec) => Response::json(
            200,
            json!(rec.grants.iter().map(|g| g.json()).collect::<Vec<_>>()),
        ),
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &SheetsConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-sheets-service", "Interstitium Sheets", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "workbooks"]) => create_workbook(store, config, request),
        ("POST", ["api", "v1", "workbooks", "import"]) => import_workbook(store, config, request),
        ("GET", ["api", "v1", "workbooks"]) => list_workbooks(store, config, request),
        ("GET", ["api", "v1", "workbooks", id]) => get_workbook(store, config, request, id),
        ("DELETE", ["api", "v1", "workbooks", id]) => delete_workbook(store, config, request, id),
        ("POST", ["api", "v1", "workbooks", id, "sheets"]) => add_sheet(store, config, request, id),
        ("POST", ["api", "v1", "workbooks", id, "shares"]) => create_share(store, config, request, id),
        ("GET", ["api", "v1", "workbooks", id, "shares"]) => list_shares(store, config, request, id),
        ("GET", ["api", "v1", "workbooks", id, "sheets", sheet, "cells", cell_ref]) => {
            get_cell(store, config, request, id, sheet, cell_ref)
        }
        ("POST", ["api", "v1", "workbooks", id, "sheets", sheet, "cells", cell_ref]) => {
            set_cell(store, config, request, id, sheet, cell_ref)
        }
        ("GET", ["api", "v1", "workbooks", id, "sheets", sheet, "range", range]) => {
            get_range(store, config, request, id, sheet, range)
        }
        ("GET", ["api", "v1", "workbooks", id, "sheets", sheet, "export"]) => {
            export_sheet(store, config, request, id, sheet)
        }
        ("GET", ["api", "v1", "workbooks", id, "export"]) => {
            export_workbook(store, config, request, id, None)
        }
        ("GET", ["api", "v1", "workbooks", id, "export", format]) => {
            export_workbook(store, config, request, id, Some(format))
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: SheetsConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Sheets", "il-sheets-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_classification_is_core_cells_only() {
        assert!(matches!(cell_from_input("=SUM(A1:A2)"), Cell::Formula(_, None)));
        assert_eq!(cell_from_input("42"), Cell::Number(42.0));
        assert_eq!(cell_from_input("-1.5"), Cell::Number(-1.5));
        assert_eq!(cell_from_input("TRUE"), Cell::Bool(true));
        assert_eq!(cell_from_input("false"), Cell::Bool(false));
        assert_eq!(cell_from_input("hello"), Cell::Text("hello".to_string()));
        assert_eq!(cell_from_input(""), Cell::Empty);
        // A non-finite literal is text, never a NaN/inf number cell.
        assert_eq!(cell_from_input("inf"), Cell::Text("inf".to_string()));
    }

    #[test]
    fn base64_encode_known_vectors() {
        // RFC 4648 test vectors, plus a non-ASCII byte triple.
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
        // RFC 4648 vectors, the decoder's strict-inverse pins.
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(base64_decode("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("AP/+").unwrap(), vec![0x00, 0xff, 0xfe]);
        // It inverts the encoder on arbitrary binary data.
        let binary: Vec<u8> = (0..=255u8).collect();
        assert_eq!(base64_decode(&base64_encode(&binary)).unwrap(), binary);
        // Garbage is rejected, never best-effort decoded: bad
        // length, bad characters, misplaced or excess padding.
        for bad in ["Zg=", "Z===", "Zm9v!", "Zm=v", "====", "Zm9vYg=", " Zg=="] {
            assert_eq!(base64_decode(bad), Err(()), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn share_role_parse_is_exact() {
        assert_eq!(ShareRole::parse("Viewer"), Some(ShareRole::Viewer));
        assert_eq!(ShareRole::parse("Editor"), Some(ShareRole::Editor));
        assert_eq!(ShareRole::parse("Owner"), None);
        assert_eq!(ShareRole::parse("admin"), None);
    }
}
