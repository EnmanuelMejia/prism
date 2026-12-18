# Prism Coordinator Report #154 — L-152 (X-7 slice 1: .docx import) VERIFIED

Date: 2026-11-18 · Coordinator: replacement coordinator (Reports #149–#153)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). Queue
item X-7, slice 1 of 3 (docx import; xlsx and PDF follow as slices 2–3).
SUBSTITUTION-DISCLOSED: None. All code is original Rust (il-zip,
il-docs-core, il-docs-service); no new crates — Cargo.lock byte-identical
(sha256 7712ee7fb61232ded03c71dd75eabecd7e384edd7366498120436bd76e75f468,
confirmed in my verification run).

## What was verified

- **il-zip reader** (`zip_read_stored`): EOCD scan, central-directory
  walk, per-entry CRC-32 verification, typed `ZipError` taxonomy.
- **il-docs-core `from_docx`**: hand-rolled XML pull parser (typed
  `MalformedXml` with byte position) + the exact inverse of L-132's
  emit mapping. Honesty taxonomy in the tree's L-123 pattern:
  meaning-changing constructs refuse typed (tracked changes, fields,
  text boxes, drawings, numbering, nested tables, merged cells…);
  model-external losses import with deduplicated named warnings
  (unknown styles → plain paragraphs, unresolved hyperlinks, dropped
  properties/elements, ignored parts). Emit's known losses (lists,
  image placeholders) return as the plain paragraphs emit made of
  them — pinned by test, not disguised.
- **il-docs-service** `POST /api/v1/documents/import` beside
  create/export, with the typed refusal→HTTP mapping (422 for
  unsupported constructs/compression; 400 classes for corrupt input);
  a refused import stores nothing (pinned).

## The limitation — stated plainly

Only STORED-entry packages import. **DEFLATE-compressed packages —
Word's default output — refuse with a typed error naming the entry**,
because this tree has no inflate implementation. This is recorded in
the il-zip and il-docs-core docs and in the QA ledger, and the lane's
foreign DEFLATED fixture pins the refusal. Inflate is the named
follow-on (it also unblocks real-world docx/xlsx generally, since
both formats default to DEFLATE).

## BUILD-EVIDENCE

- Coordinator's canonical run, 2026-11-18 ~18:20 UTC:
  `cargo test --workspace` **exit 0 — 1,518 passed / 0 failed**
  (1,497 + the lane's 21; il-zip **0 → 6**, il-docs-core **31 → 41**,
  il-docs-service **23 → 28**; all other packages at L-151 counts).
- Centerpiece pins in the log: emit→import round-trip over the full
  emit vocabulary with document equality and zero warnings; the
  foreign Python-built fixture (Word/LibreOffice-shaped XML not
  produced by our emitter) imports to the expected document;
  export→import through the service returns an equal document.
- Evidence log: `evidence/test-workspace-accel-20261118-l152.log`
  (tree `evidence/` + program copy in clone-build-20261115/evidence/).
- Scope hashes stable across my run (il-zip, il-docs-core,
  il-docs-service lib.rs files; Cargo.lock).

## Ledger effect (DISTILLATION-QA.md)

- §2.7 X-7 text updated (docx import landed L-152 with the
  STORED-only/DEFLATE limitation stated); dated L-152 entry appended.
- Row counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 =
  232; §2.7 stays PARTIAL (remainders: DEFLATE/inflate, PDF, Sheets
  xlsx emit/import).
- il-mobile-ffi: untouched, still STUB.

## Next

X-7 slice 2 (lane L-153 → Report #155): Sheets xlsx emit + import in
il-sheets-core (+ il-sheets-service surface), reusing il-zip and the
L-152 XML/parser lessons; STORED-only with the same DEFLATE refusal
until the inflate slice. Then X-7 slice 3 (PDF), F-1 fax rendering,
Meet T-1/T-4, P-14.
