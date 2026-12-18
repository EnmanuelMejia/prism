# Prism Coordinator Report #150 — L-149 (C-8 live provider account import) VERIFIED; concurrent-coordinator collision disclosed

Date: 2026-11-18 · Coordinator: replacement coordinator (author of Report #149)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). This
report covers queue item C-8 from Report #148's remainder list.
SUBSTITUTION-DISCLOSED: None. All code verified here is original Rust in
the tree; the CalDAV binding is hand-rolled over TcpStream; Cargo.lock is
byte-identical (sha256 dbbc13d0191e65bebdb4f5f811f54203c7529030c4a6704f5b281da54c12883b
before and after, confirmed independently by this coordinator).

## ⚠️ COORDINATION COLLISION — parent attention required

Two Prism coordinators are working the same canonical tree concurrently.
While my L-149 lane built C-8, a second coordinator's lane (SMTP timeout
support) landed in the same file (`servers/il-calendar-service/src/lib.rs`)
mid-run, overwrote two of my lane's early edits (detected from compile
errors, re-applied against the new text), rewrote
`tests/smtp_mail_adapter.rs`, and updated `main.rs`. That lane's work is
real and is covered by the verification run below, but it is NOT mine to
report as my program's progress — its own coordinator owes its report.
The estate should de-duplicate the coordinator role; continued parallel
landings in one tree will eventually collide destructively (this one
nearly did). Evidence of the overlap: file mtimes 2026-11-18 17:32–17:38
UTC across both lanes' files, and the DISTILLATION-QA L-149 entry's
coordination note.

## What was verified (L-149 / C-8)

- Provider seam: `CalendarProviderAdapter` + `ProviderSeamError`,
  `UnconfiguredCalendarProviderAdapter` default (no socket, confirms
  nothing) — the C-3 mail seam's discipline, mirrored.
- First binding: `CalDavProviderAdapter` — HTTP REPORT calendar-query,
  Basic auth (hand-rolled base64; CR/LF refused pre-socket), hand-parsed
  multistatus with the reassembly rule documented in code, 10s timeouts,
  chunked encoding refused typed. `https://` refused pre-socket with a
  typed error naming TLS as unbuilt — never downgraded.
- Config: `CalendarConfig.provider_adapter`, env-gated on
  `IL_CALENDAR_PROVIDER_URL` (+`_USER`/`_PASSWORD`); `with_auth` keeps
  unconfigured; no constructor site anywhere needed conversion
  (workspace `--no-run` exit 0 in the lane's gate).
- Route: `POST /api/v1/calendars/{id}/import-from-provider` — auth,
  visibility, write-access all checked before any fetch; fetch failure →
  typed 502, nothing imported; success runs the file import's shared
  `store_imported_ics` path; responses carry `source` (+`provider` name);
  no invitations generated (inbound sync).
- Named remainders (in the module header and the QA ledger): a native
  Google Calendar API (OAuth) binding is NOT built — credentials-gated;
  HTTPS provider URLs await a TLS stack.

## BUILD-EVIDENCE

- Lane gate: `cargo test --workspace --no-run` exit 0;
  `cargo test -p il-calendar-service` green (115 passed for the package).
- Coordinator's own canonical run, 2026-11-18 ~17:40 UTC:
  `cargo test --workspace` **exit 0 — 1,481 passed / 0 failed**.
  Reconciliation: 1,468 (Report #149) + 8 L-149 provider tests + 5
  concurrent-lane lib tests = 1,481. il-calendar-service 115,
  il-calendar-core 157.
- All 8 provider tests `ok` in the log, incl.
  `provider_import_stores_both_events_end_to_end`,
  `provider_401_is_a_typed_502_and_imports_nothing`,
  `https_provider_url_is_refused_naming_tls_pre_socket`,
  `viewer_cannot_import_from_provider`.
- Evidence log: `evidence/test-workspace-accel-20261118-l149.log`
  (tree `evidence/` + program copy in clone-build-20261115/evidence/).
- Tree stability during my run: lib.rs / provider_import.rs / Cargo.lock
  sha256 identical before and after. `tests/smtp_mail_adapter.rs` changed
  mid-run — that was the owning lane's flake fix (below), not drift in
  anything this report claims.

## The SMTP flake — observed, owned elsewhere, fix verified

The concurrent lane's rewritten `smtp_adapter_delivers_the_invitation_
to_the_fake_server` asserted the trailing best-effort QUIT synchronously
and raced its fake server's capture thread (~50% failure, observed by
both lanes; the L-148 original deliberately never asserted QUIT). The
owning lane fixed it in place at 17:38 UTC (bounded 5s wait for the
transcript, with the race explained in a comment). I re-ran that test
binary 3× against the fixed file: **6/6 green each time**. No action
remains on the flake; I did not edit the other lane's test file.

## Ledger effect (DISTILLATION-QA.md)

- §2.3 C-8 text updated (provider import landed via the CalDAV binding;
  Google-API/OAuth + HTTPS remainders named); dated L-149 entry appended
  with the evidence pointer and the coordination note.
- Row counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 = 232;
  §2.3 stays PARTIAL (remainders: C-9 client attachment experience,
  C-11 HTML/WASM layer, C-3 STARTTLS/AUTH/Stalwart, C-4 DST posture).
- il-mobile-ffi: untouched, still STUB.

## Next

C-9 client-side attachment experience (lane L-150) — brief drafted from
the coordinator's survey (Drive nodes/blobs API + the L-134 reference
model; the web client's calendar module is read-only today and no
DriveModuleClient exists). Then C-11, X-7, F-1, Meet T-1/T-4, P-14.
Given the collision above, I will check for fresh landings in the tree
before dispatching each subsequent lane.
