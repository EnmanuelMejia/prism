# Lane brief L-153 — X-7 slice 2: .xlsx IMPORT (il-sheets-core parser + il-sheets-service endpoint)

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,518 passed /
  0 failed (evidence/test-workspace-accel-20261118-l152.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND the package tests for
  every crate you touch, green. If you change a shared public type, fix
  every constructor site the compiler finds, no assertion changes.
- Scope: `crates/il-sheets-core`, `servers/il-sheets-service` (+ their
  tests). Add NO new crates (Cargo.lock must stay byte-identical).
  Check mtimes before editing; re-read anything that changed under you.

## What exists (verified by the coordinator)
- xlsx EMIT landed L-133: `il_sheets_core::to_xlsx` (crates/il-sheets-
  core/src/lib.rs ~line 2615) + the service export route
  (`GET .../workbooks/{id}/export/xlsx`, house binary envelope). The
  emit mapping table is documented in the core at ~lines 2432–2460:
  parts = [Content_Types].xml, _rels/.rels, xl/workbook.xml,
  xl/_rels/workbook.xml.rels, xl/worksheets/sheetN.xml,
  xl/sharedStrings.xml (deduplicated, first-appearance order),
  xl/styles.xml (custom numFmts from id 164); Cell::Text → t="s" with
  the shared-string index. SURVEY that table and the emitter in full
  before designing — the importer is its mirror.
- Model: `Workbook { sheets: Vec<Sheet> }`, `Sheet { name, cells:
  BTreeMap<(u32,u32), Cell>, formats: BTreeMap<(u32,u32), String> }`,
  `Value` enum ~line 132, `Cell` with formula support (Cell::formula,
  effective_value). Survey how formulas are stored (source text) — an
  imported `<f>` must land in the same representation emit reads.
- il-zip HAS the reader now (L-152): `zip_read_stored` + `ZipError`
  (STORED only; DEFLATE → typed UnsupportedCompression naming the
  entry — the same limitation applies here: Excel's default output is
  DEFLATE and refuses typed until the inflate slice; state it plainly
  in the docs, do not soften it).
- il-docs-core has a hand-rolled XML pull parser (L-152) but it is
  PRIVATE to that crate. Do NOT refactor il-docs-core in this lane:
  write the small parser il-sheets-core needs inside il-sheets-core,
  modeled on the same pattern, with a code note saying the two exist
  and why (crate-boundary discipline). If you judge a shared parser
  crate is clearly right, STOP and say so in your report instead of
  building it — that decision is the coordinator's.
- Import honesty pattern (L-123/L-152): whole-file failures import
  nothing; meaning-changing unknowns REFUSE typed; model-external
  losses import with named, deduplicated warnings on the result.

## Build (this lane)
1. **`from_xlsx` in il-sheets-core**: `from_xlsx(bytes) -> Result<
   XlsxImport, XlsxImportError>`, `XlsxImport { workbook, warnings:
   Vec<XlsxImportWarning> }`. Steps: il-zip read; require
   xl/workbook.xml (missing → typed); resolve sheet order/names +
   r:id → worksheet parts via xl/_rels/workbook.xml.rels; parse
   xl/sharedStrings.xml when present (rich-text runs inside <si>:
   concatenate <t> descendants — state the rule); parse xl/styles.xml
   numFmts + cellXfs so a cell's `s` index maps back to the model's
   format string (the inverse of emit's registry: built-in ids emit
   uses + custom ids from 164; an unmapped style → warning + no
   format, never a guess). Per sheet XML: rows/cells by r attribute
   (missing r → sequential position, the spreadsheet convention);
   cell types: t="s" shared string, t="str" formula-string, t="b"
   boolean, t="e" error (→ the model's error Value, survey it),
   numeric <v>, inline <is> strings if emit can produce them (check),
   <f> formulas → the model's formula representation (a formula cell
   whose cached <v> disagrees with the model's own evaluation is NOT
   an import error — the model recomputes; state the rule).
   Refusals (typed, whole import): merged cells that would change
   meaning? — decide by the model: if the model has no merge concept,
   a mergeCells entry is a named WARNING with values read at their
   anchor cells only if that loses nothing the model could hold;
   anything that would silently drop cell VALUES refuses. Charts,
   drawings, images, pivot tables → IgnoredPart-style warnings (they
   hold no cell values). External links / defined names with no model
   home → warnings. Data validations / conditional formatting →
   warnings (presentation/rules, no values). A worksheet part listed
   in workbook.xml but missing from the package → typed refusal.
2. **Service endpoint in il-sheets-service**: an import route mirroring
   the xlsx export envelope (survey its exact path/auth shape; the
   docs service's L-152 import is the sibling pattern) — POST the
   {format: "xlsx", data_base64} envelope, returning the created
   workbook's view + warnings verbatim; typed refusal mapping in the
   L-152 style; a refused import stores nothing.
3. **Docs**: il-sheets-core header gains the import bullet with the
   STORED-only / DEFLATE remainder stated plainly and the inverse
   mapping notes (shared strings, styles, formulas, merges).

## Tests
- Core: emit→import round-trip over the emit vocabulary (multiple
  sheets incl. sheet order + names, text/number/bool/error cells,
  formulas, formatted cells incl. a custom numFmt, empty cells/sheets)
  — workbook equality on every field emit carries, zero warnings;
  a FOREIGN fixture (Python zipfile ZIP_STORED, worksheet XML authored
  by hand in Excel shape — NOT produced by to_xlsx: e.g. inline
  strings, a shared string with rich-text runs, a cell without r
  attributes) imports to the expected workbook; the DEFLATED variant
  → typed refusal; missing worksheet part → typed refusal; unknown
  style index → warning + unformatted cell; mergeCells fixture →
  your documented behavior pinned.
- Service: import stores + returns workbook with warnings; refused
  import stores nothing; export→import through the service returns an
  equal workbook; import requires auth.

## Report back with
- Files changed, per-crate counts before/after, new test names,
  --no-run result, Cargo.lock byte-identical confirmation (sha256
  before/after), the warning/refusal taxonomy, the parser-duplication
  note (or your stop-and-ask on a shared parser), and anything scoped
  OUT (PDF is slice 3; DEFLATE/inflate is its own named follow-on).
  Do not edit DISTILLATION-QA.md or reports — the coordinator files
  those after verifying on canonical.
