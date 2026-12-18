# Lane brief L-154 — X-7 slice 3: PDF export via the print pipeline (il-docs-core + il-docs-service)

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,529 passed /
  0 failed (evidence/test-workspace-accel-20261118-l153.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND the package tests for
  every crate you touch, green.
- Scope: `crates/il-docs-core`, `servers/il-docs-service` (+ tests).
  Add NO new crates (Cargo.lock byte-identical). Check mtimes before
  editing; re-read anything that changed under you.

## Scope decision (already made by the coordinator — do not relitigate)
Spec X-7 frames PDF "via print pipeline": this slice is PDF **export**
only. PDF *import* is OUT — arbitrary PDF text extraction needs font /
ToUnicode machinery disproportionate to a print pipeline, and it will be
recorded as a named remainder, never faked. Do not build any PDF reader.

## What exists (verified by the coordinator)
- The Document/Block/Run model and the emitters `to_docx` / markdown /
  text / html live in crates/il-docs-core (survey the model + at least
  the markdown emitter for how each block kind and run format is
  rendered; the docx section at ~line 2436 shows the house emitter
  style: section comment with the mapping table, byte-determinism).
- il-docs-service export route already serves formats in the house
  binary envelope {format, content_type, size_bytes, data_base64}
  (survey its format dispatch + the export tests in tests/, incl. the
  L-152 x7_import_flow.rs sibling patterns).
- DEFLATE does not exist in this tree: PDF content streams are written
  UNCOMPRESSED (valid PDF; state it in the code docs). No zlib.

## Build (this lane)
1. **`to_pdf` in il-docs-core** — a hand-rolled PDF 1.4 writer:
   - Objects: Catalog → Pages → one Page per sheet + one content
     stream per page + font objects for the standard Type1 fonts
     (Helvetica, Helvetica-Bold, Helvetica-Oblique,
     Helvetica-BoldOblique, Courier, Courier-Bold) — the 14 standard
     fonts need no embedding. Hand-computed xref table + trailer;
     byte-deterministic output (fixed Producer string, no timestamps
     or random IDs — two runs over the same document produce identical
     bytes; pin it).
   - Page: US Letter, 72pt margins (document the choice). Layout from
     the block model: headings at descending sizes (H1 largest),
     paragraphs word-wrapped to the text measure, quotes indented,
     lists with their bullet/number prefixes as text, code in Courier
     (hard-wrap or clip — pick one, document, pin), tables as a ruled
     grid with wrapped cell text (column widths from the model's
     columns if it carries them, else equal shares), page breaks when
     content overflows (a block that doesn't fit moves on; a single
     block taller than a page splits by lines — never an infinite
     loop), a page-number footer ("Page N of M" needs a two-pass or a
     placeholder pass — do the simple correct thing: build all pages,
     then stamp numbers, since you generate the bytes yourself).
   - Runs: bold/italic via font selection; underline as a drawn line
     under the run's text (or documented text-state equivalent);
     links render their text (add a link annotation only if it stays
     simple and correct — otherwise render text + the URL in
     parentheses for print, the print-pipeline-honest choice; document
     which you did).
   - Text encoding: WinAnsiEncoding. Characters outside WinAnsi are
     substituted — the policy must be DOCUMENTED in the emitter's
     section comment and PINNED by a test (e.g. a CJK/emoji run): pick
     '?' substitution and count distinct substituted characters in a
     `pub fn` the service could surface later, or an equivalent honest
     mechanism of your design — silent loss is the one unacceptable
     option. PDF literal-string escaping for ( ) \ and non-printables
     (octal) must be correct.
   - Images: the model holds image references, not bytes — render a
     bordered placeholder box with the alt text, exactly as honest as
     the docx emitter's placeholder posture. Document it.
   - Wrapping must use real Helvetica AFM widths (a compact width
     table for the printable ASCII range is fine — hand-author it
     from the standard metrics) so wrapped lines never overflow the
     measure; Courier is fixed-pitch. A test must pin that a long
     word/line wraps inside the margins.
2. **Service**: `format=pdf` (or the route's equivalent dispatch) on
   the docs export route returns the core's bytes in the envelope
   with content_type `application/pdf`; unknown formats keep their
   existing typed refusal.
3. **Docs**: il-docs-core header — PDF export bullet with the
   uncompressed-streams + WinAnsi + image-placeholder + no-import
   remainders stated; service header likewise.

## Tests
- Core: structural parse-back in the test itself (no external tools):
  header/trailer present; EVERY xref offset points exactly at its
  "N 0 obj"; startxref points at the xref; page count matches a
  multi-page fixture document; content streams contain the expected
  escaped text runs for a fixture exercising headings, formatted runs
  (bold/italic), a list, code, a table (cell text present), a quote;
  escaping fixture (parens/backslash in text); substitution fixture
  (out-of-WinAnsi char → documented behavior); wrap fixture (long
  line stays in measure — assert by the emitted line breaks);
  byte-determinism (two calls, identical bytes).
- Service: export pdf returns the envelope with application/pdf and
  bytes equal to the core emitter's for the same document; an
  existing format (docx) still works; unknown format typed refusal.

## Report back with
- Files changed, per-crate counts before/after, new test names,
  --no-run result, Cargo.lock byte-identical confirmation (sha256
  before/after), the layout/encoding/substitution decisions you made
  and where they're documented, and the scoped-out list (PDF import;
  DEFLATE-compressed streams; embedded images/fonts). Do not edit
  DISTILLATION-QA.md or reports — the coordinator files those after
  verifying on canonical.
