# Prism Coordinator Report #155 — L-153 (X-7 slice 2: .xlsx import) VERIFIED

Date: 2026-11-18 · Coordinator: replacement coordinator (Reports #149–#154)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). Queue
item X-7, slice 2 of 3 (xlsx import; PDF follows as slice 3).
SUBSTITUTION-DISCLOSED: None. All code is original Rust (il-sheets-core,
il-sheets-service); no new crates — Cargo.lock byte-identical (sha256
7712ee7fb61232ded03c71dd75eabecd7e384edd7366498120436bd76e75f468,
confirmed in my verification run).

## What was verified

- **`from_xlsx` in il-sheets-core**, the mirror of L-133's `to_xlsx`:
  workbook structure via rels, shared strings (rich-text runs
  concatenated, phonetic subtrees excluded), the styles/numFmt inverse
  (unmapped ids warn, never guessed), all cell types, and formulas in
  the model's own representation. Stated rules: the importer never
  evaluates (cached formula values preserved verbatim; the model
  recomputes on edit), styled-empty cells keep their format in
  `Sheet::formats`, sheet-name sanitization is not reversed.
- **Honesty taxonomy**: meaning-changing unknowns refuse typed —
  including a merge whose non-anchor cell holds a value (importing
  would silently drop it) — while merges with empty non-anchors,
  defined names, external links, validations, and non-cell parts
  import with named deduplicated warnings.
- **Service**: `POST /api/v1/workbooks/import` in the xlsx export
  envelope; refused imports store nothing.
- **Parser note (coordinator decision recorded)**: il-sheets-core
  carries a second implementation of the L-152 pull-parser pattern
  with a code note (neither core may depend on the other). The lane
  flagged that a third OOXML importer would make an `il-xml`
  extraction the natural follow-on; no third OOXML importer is
  queued (PDF is not OOXML), so no extraction is ordered now.

## The limitation — unchanged from L-152, stated plainly

STORED-entry packages only; DEFLATE packages (Excel's default) refuse
typed naming the entry. Inflate remains the named follow-on slice.

## BUILD-EVIDENCE

- Coordinator's canonical run, 2026-11-18 ~18:52 UTC:
  `cargo test --workspace` **exit 0 — 1,529 passed / 0 failed**
  (1,518 + the lane's 11; il-sheets-core **33 → 39**,
  il-sheets-service **13 → 18**; all other packages at L-152 counts).
  All six new core tests and the four service flow tests are present
  by name in the log (full-vocabulary round-trip with Workbook
  equality and zero warnings; foreign Python fixture; DEFLATE
  refusal; merge-with-value refusal; export→import byte-identical
  re-export through the service).
- Evidence log: `evidence/test-workspace-accel-20261118-l153.log`
  (tree `evidence/` + program copy).
- Scope hashes stable across my run; Cargo.lock unchanged.

## Ledger effect (DISTILLATION-QA.md) — incl. a disclosed filing error

- §2.7 X-7 text updated (xlsx import landed L-153); dated L-153 entry
  appended. Row counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 ·
  ABSENT 0 = 232; §2.7 stays PARTIAL (remainders: PDF slice 3,
  DEFLATE/inflate follow-on). il-mobile-ffi untouched, still STUB.
- **Filing error, disclosed**: my first edit for this filing clipped
  the head of the L-152 ledger entry. I detected it on read-back,
  repaired it in place, verified both entries line-by-line, and only
  then appended the L-153 entry; the L-153 entry itself carries a
  note of the incident. No ledger content was lost.

## Next

X-7 slice 3 (lane L-154 → Report #156): PDF via the print pipeline —
`to_pdf` in il-docs-core (hand-rolled PDF writer: standard Type1
fonts, uncompressed content streams, hand-computed xref; tests verify
xref offsets + extracted text) + `format=pdf` on the docs service
export route. PDF *import* is scoped out as a named remainder: the
spec frames PDF through the print pipeline (export), and arbitrary
PDF text extraction (font/ToUnicode machinery) is a separate program
item if ever ordered — it will not be faked. After slice 3: the
DEFLATE/inflate follow-on, F-1 fax rendering, Meet T-1/T-4, P-14.
