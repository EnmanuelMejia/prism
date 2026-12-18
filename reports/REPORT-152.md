# Prism Coordinator Report #152 — L-150 (C-9 client-side attachment experience) VERIFIED; numbering + L-148 reconciliation notes

Date: 2026-11-18 · Coordinator: replacement coordinator (Reports #149, #150)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). Queue
item C-9 remainder from Report #148's list.
SUBSTITUTION-DISCLOSED: None. All code is original Rust in `clients/web`;
the only dependency change is a dev-dependency path edge to an existing
workspace member (below).

## Numbering note (read first)

Report #151 exists and is NOT mine: it is the second successor
coordinator's L-148 report (see the reconciliation addendum in
DISTILLATION-QA.md). Report numbers after #150 are therefore shared
across the two coordinators; this C-9 report is #152, and my next
(C-11) will be #153. The second coordinator states in #151 that it has
stopped at its slice boundary and leaves the remainder queue to me;
the duplicate-coordinator flag from Report #150 stands for the parent.

## L-148 reconciliation (affects Report #149's evidence)

REPORT-151 establishes, and I accept, that the SMTP variant my Report
#149 verified (1,468 run; six tests incl.
`smtp_adapter_delivers_the_itip_message_verbatim`) was superseded on
canonical at 17:32:25 UTC by the second coordinator's independently
written L-148 (+11 tests: 5 lib + 6 integration; adds
`IL_CALENDAR_SMTP_TIMEOUT_SECS` and an EHLO→HELO fallback). Package
totals reconcile across all three reports (96 + 11 + 8 = 115;
workspace 1,481 at L-149, independently run by both coordinators).
Report #149 stands as the verification record of the superseded
variant; the live L-148's verification is REPORT-151's. My QA-ledger
L-148 entry is annotated by a dated reconciliation addendum rather
than rewritten. C-3's remainders are unchanged: STARTTLS, SMTP AUTH,
Stalwart hook.

## What was verified (L-150 / C-9)

The client half of C-9 in `il-web-client` (no server or crate code was
touched by the lane):
- `CalendarEvent` surfaces `attachments` (+ exdates/reminders/attendees
  for faithful whole-event round-trips; overrides deliberately never
  sent — the service preserves them when absent).
- `CalendarModuleClient` writes: `get_event`, `create_event`,
  `replace_event` (If-Match verbatim; stale → `Http(412)`, pinned),
  `attach_file` / `attach_attachment` / `detach_attachment`.
- `DriveModuleClient`: pick (list nodes), upload (register-first:
  `POST /api/v1/files` then `PUT /api/v1/blobs/{ref}` — the service's
  actual order), metadata, download (base64 envelope decoded with a
  size agreement check), and open-an-attachment resolution
  (`find_file_by_reference` over the caller's visible tree).
- Reference semantics pinned: an attachment's `reference` is the
  client-minted Drive blob ref (`att-<32 hex>`, 128 bits from
  il_crypto), used verbatim in node registration, blob PUT/GET, and
  the attachment record. Content type is attachment-carried (Drive
  nodes store none). Unresolvable references return the new typed
  `WebClientError::UnresolvedReference` — never fabricated bytes.

## Coordinator correction (my brief was wrong; the lane was right)

My L-150 brief stated that an ABSENT `attachments` field on a PUT
preserves the set. The service's actual rule — verified by me directly
in `servers/il-calendar-service/src/lib.rs` (the `EventRequest` docs at
the field): **absent means an empty set**; a PUT replaces the whole
event, attachments included. Preserve-on-absent applies to `overrides`
(the `Option` field, L-147), which my brief conflated with
attachments. The lane followed the service and always sends the
complete array; the client's behavior is correct under the real
semantics. The QA-ledger L-150 entry carries the same correction.

## BUILD-EVIDENCE

- Coordinator's canonical run, 2026-11-18 ~17:49 UTC:
  `cargo test --workspace` **exit 0 — 1,490 passed / 0 failed**.
  Reconciliation: 1,481 (Report #150) + 9 = the lane's exact delta
  (7 new flow tests + 2 unit tests); il-web-client **16 → 25**, every
  other package at its L-149 count.
- All 7 flow tests `ok` in the log (pick/upload agreement with the
  drive service, attach/create/read-back exact, open returns exact
  0x00–0xFF bytes, detach ≠ delete, unresolved reference typed,
  viewer 403s, stale-etag 412 + rotation). Existing client tests
  passed unmodified.
- Evidence log: `evidence/test-workspace-accel-20261118-l150.log`
  (tree `evidence/` + program copy in clone-build-20261115/evidence/).
- Scope check: `clients/web/src/lib.rs`,
  `clients/web/tests/calendar_attachments_flow.rs`, and `Cargo.lock`
  sha256 identical before/after my run. Cargo.lock delta vs L-149 is
  exactly one line — `"il-drive-service"` in il-web-client's
  dependency list (dev-dependency path edge; no new external crates).

## Ledger effect (DISTILLATION-QA.md)

- §2.3 C-9 text updated (client experience landed L-150); C-9 removed
  from the §2.3 remainder list. Dated L-150 entry appended, plus the
  L-148 reconciliation addendum described above.
- Row counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 =
  232; §2.3 stays PARTIAL (remainders: C-11 HTML/WASM rendering
  layer, C-3 STARTTLS/AUTH/Stalwart, C-8 Google-API/OAuth + HTTPS,
  C-4 DST posture).
- Carried flag (from REPORT-151, unfixed, pre-existing): a
  `clippy::never_loop` error at `crates/il-calendar-core/src/lib.rs:3091`
  on the untouched crate; `cargo test` is the standing gate and is
  green.
- il-mobile-ffi: untouched, still STUB.

## Next

C-11 HTML/WASM rendering layer (lane L-151 → Report #153).
Coordinator's environment scoping for the brief: only the x86_64 Rust
target is installed (no wasm32-unknown-unknown); wasm-bindgen + js-sys
are already in the lock but web-sys is not; the registry runs through
a mirror and static.crates.io answers 200, so a target/crate spike is
plausible but unproven. The brief stages it: (1) the HTML rendering
layer proper — pure-Rust rendering of the client's view models to
HTML, natively tested; (2) a bounded WASM-binding spike with a hard
fallback to a filed, exact blocker (missing target / unavailable
crates) rather than a faked binding. Then X-7, F-1, Meet T-1/T-4,
P-14.
