# Lane brief L-152 — X-7 slice 1: .docx IMPORT (il-zip reader + il-docs-core parser + il-docs-service endpoint)

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,497 passed /
  0 failed (evidence/test-workspace-accel-20261118-l151.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND the package tests for
  every crate you touch, green. If you change a shared public type, fix
  every constructor site the compiler finds, no assertion changes.
- Scope: `crates/il-zip`, `crates/il-docs-core`, `servers/il-docs-service`
  (+ their tests). Add NO new crates (Cargo.lock must stay
  byte-identical). Check mtimes before editing; re-read anything that
  changed under you.

## What exists (verified by the coordinator)
- X-7 partial: .docx EMIT landed L-132 — `il_docs_core::to_docx`
  (crates/il-docs-core/src/lib.rs ~line 2436): hand-rolled STORED ZIP +
  CRC-32, minimum OOXML package ([Content_Types].xml, _rels/.rels,
  word/document.xml; word/_rels/document.xml.rels only when links
  exist), byte-deterministic. Its mapping table (in the L-132 record,
  DISTILLATION-QA §2.7) names the losses: lists are literal-prefix
  paragraphs; images are placeholder-text paragraphs; no styles.xml.
- `crates/il-zip` (116 lines) now owns the ZIP writer: `crc32` +
  `zip_stored`. It has NO reader.
- The docs service serves export incl. the docx envelope
  ({format, content_type, size_bytes, data_base64}) — see
  servers/il-docs-service/src/lib.rs ~line 983.
- Document model: `Document` / `Block` / `Run` in il-docs-core (~lines
  66–148). Survey `to_docx`'s exact output vocabulary before designing
  the parser — the importer's first job is to be its mirror.
- The tree's import honesty pattern (ICS importer, L-123): whole-file
  failures import nothing; per-construct outcomes are typed — meaning-
  changing unknowns REFUSE typed, model-external losses import with
  named warnings carried on the result.

## Build (this lane)
1. **ZIP reader in il-zip**: `zip_read_stored(bytes) -> Result<Vec<(String,
   Vec<u8>)>, ZipError>` — End-Of-Central-Directory scan, central-
   directory walk, per-entry CRC-32 verification against the stored
   bytes. STORED entries only: a DEFLATE (method 8) entry is a typed
   `ZipError::UnsupportedCompression` naming the entry — this tree has
   no inflate implementation and this slice does not add one; that is
   a named remainder (Word's default output is DEFLATE — state this
   plainly in the docs, do not soften it). Truncated/corrupt archives,
   bad signatures, and CRC mismatches are all typed errors. Entry
   order = central-directory order.
2. **docx parser in il-docs-core**: `from_docx(bytes) -> Result<
   DocxImport, DocxImportError>` where `DocxImport { document,
   warnings: Vec<DocxImportWarning> }` (shape mirrors the ICS
   importer). Steps: read the package via il-zip; require
   `word/document.xml` (missing → typed); parse
   `word/_rels/document.xml.rels` when present (hyperlink targets);
   tokenize document.xml with a small hand-rolled XML pull parser
   owned by the docs core (elements, attributes, text, the 5
   predefined entities + numeric character references; malformed XML
   → typed error with position). Mapping (the emit table's inverse):
   - paragraph pStyle `Heading{L}` (clamp 1..=6 as in emit) → heading
     block; `Quote` → quote block; no/other style → paragraph block
     (an unknown style is a named warning, not a refusal);
   - runs: rPr b/i/u → run formatting; `w:t` text (xml:space rules);
     `w:br` → `\n` in the run text; `w:hyperlink` (r:id resolved via
     rels; an unresolved id → warning + plain run) → link runs;
   - `w:tbl` → table block (first row header iff its cells carry
     tblHeader, mirroring emit); cell content = paragraph text runs;
   - reference-only image placeholders come back as the plain-text
     paragraphs emit made of them (the emit loss is not reversible —
     stated, not disguised);
   - literal-prefix list paragraphs come back as plain paragraphs
     (same statement);
   - constructs outside the model that would CHANGE MEANING on a
     guess (e.g. fields, tracked-change insertions/deletions,
     text boxes) → typed refusal naming the construct; purely
     cosmetic unknowns (extra run properties, bookmarks, proofing
     marks) → dropped with named warnings.
3. **Service endpoint in il-docs-service**: an import route mirroring
   the export envelope — POST the {format: "docx", data_base64}
   envelope (survey the export route's exact path/auth shape and sit
   beside it), returning the created document's view + the warnings
   list verbatim. Refusals surface as the service's typed errors;
   nothing is stored on a refused import.
4. **Docs**: il-zip + il-docs-core headers gain the import bullets
   with the STORED-only / DEFLATE remainder stated plainly, and the
   mapping table's inverse column (what comes back, what is lost,
   what refuses).

## Tests
- il-zip: round-trip (zip_stored → zip_read_stored equality incl.
  multi-entry + empty entry), CRC mismatch typed, truncated archive
  typed, DEFLATE entry typed naming the entry (build the fixture with
  raw bytes or Python zipfile ZIP_DEFLATED — python3 is available).
- il-docs-core: emit→import round-trip over the emit vocabulary
  (headings 1..6 clamp case, b/i/u runs, links incl. the rels-less
  document, code paragraphs, quote, a table with header row) —
  document equality on every model field emit carries; a FOREIGN
  fixture (a .docx built with Python zipfile ZIP_STORED whose
  document.xml you author by hand in Word/LibreOffice shape — NOT
  produced by to_docx) imports to the expected document; tracked-
  change construct → typed refusal; unknown style → warning + plain
  paragraph; missing document.xml → typed refusal.
- il-docs-service: import endpoint stores + returns the document with
  warnings; a refused import stores nothing; export→import through
  the service returns an equal document.

## Report back with
- Files changed, per-crate test counts before/after, new test names,
  --no-run result, Cargo.lock byte-identical confirmation (sha256
  before/after), the warning/refusal taxonomy you implemented, and
  anything scoped OUT with reasons (PDF + xlsx are later X-7 slices —
  do not start them). Do not edit DISTILLATION-QA.md or reports — the
  coordinator files those after verifying on canonical.
