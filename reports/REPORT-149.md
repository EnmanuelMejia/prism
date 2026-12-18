# Prism Coordinator Report #149 — L-148 (C-3 live mail binding) VERIFIED on canonical

Date: 2026-11-18 · Coordinator: replacement coordinator (successor to 497b705c, which ended without filing; successor to a78867cd / ab2df33e line)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/` (DISTILLATION-QA.md, evidence/)

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (clone of Proton Visionary + RingCentral, built not substituted) — program record in PRODUCTION-LOG.md. This report covers one verification step of that standing order: L-148, dispatched by the predecessor coordinator alongside Report #148.
SUBSTITUTION-DISCLOSED: None. The item verified is original Rust code in the tree (a hand-rolled SMTP client); no off-the-shelf product is presented as a build anywhere in this report.

## What was verified

L-148 — C-3's live mail binding: a real SMTP submission adapter behind the
`CalendarMailAdapter` seam (the seam itself landed L-135). The code had landed
on canonical under the predecessor coordinator (servers/il-calendar-service/
src/lib.rs, 2026-11-18 12:03 EST; new tests servers/il-calendar-service/tests/
smtp_mail_adapter.rs, 12:05 EST) but had never been verified there. This
report's suite run is the first canonical verification.

Delivered shape (read from the landed code, not from the dispatch brief):
- `SmtpCalendarMailAdapter` — plain-SMTP submission client over a raw
  `TcpStream`: greeting/EHLO/MAIL FROM/RCPT TO/DATA/QUIT, one connection per
  invitation, multi-line reply handling, RFC 5321 §4.5.2 dot-stuffing,
  CRLF normalization, `Ok` only on the server's 250 acceptance.
- Typed failures throughout (`CalendarSeamError::Failed`); a configured-but-
  failing adapter is distinguishable from the unconfigured seam.
- Header/envelope hygiene: CR/LF/angle-bracket payload values refused before
  any socket opens.
- Env-gated wiring in `CalendarConfig::from_env` (`IL_CALENDAR_SMTP_HOST` /
  `_PORT` / `_HELO`); unset → the seam stays unconfigured and invitations
  record `not_wired`, exactly as before.
- Scope, stated in the code and here: PLAIN SMTP only. STARTTLS, SMTP AUTH
  and a Stalwart hook are NOT built — they are the named remaining binding
  work for C-3.

## BUILD-EVIDENCE

- `cargo test --workspace` on canonical, run by this coordinator
  2026-11-18 ~17:13–17:29 UTC: **exit 0 — 1,468 passed / 0 failed**
  (240 test-result lines). Baseline was 1,462 (Report #148 / L-147);
  delta is exactly L-148's 6 new tests.
- il-calendar-service: **96 → 102 passed / 0 failed** (14 binaries);
  il-calendar-core unchanged at **157 / 0**.
- The 6 L-148 tests, all `ok` in the log: `smtp_adapter_delivers_the_itip_
  message_verbatim`, `smtp_adapter_rcpt_rejection_is_a_typed_failure`,
  `smtp_adapter_connection_refused_is_a_typed_failure_not_not_configured`,
  `smtp_adapter_rejects_header_injection_in_payload`,
  `smtp_env_gate_requires_a_host`,
  `service_records_sent_when_the_smtp_adapter_delivers`.
- Evidence log: `evidence/test-workspace-accel-20261118-l148.log` —
  canonical copy in the tree's `evidence/`; program copy at
  `~/workspace/self-hosting-transition/clone-build-20261115/evidence/
  test-workspace-accel-20261118-l148.log` (193,561 bytes, byte-identical).

## Ledger effect (DISTILLATION-QA.md)

- §2.3 C-3 text updated: the plain-SMTP binding is recorded as landed
  (L-148); the C-3 remainder now reads STARTTLS / SMTP AUTH / Stalwart hook.
- Dated L-148 entry appended to the §2.3 lane table with the evidence
  pointer above.
- Row counts UNCHANGED: rows REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 =
  232; §2.3 stays PARTIAL on its other named remainders (C-8 live provider
  account import, C-9 client-side attachment experience, C-11 HTML/WASM
  rendering layer, C-4 DST-correct recurrence as a design posture).
- il-mobile-ffi: untouched, still STUB (UniFFI decision is not the
  coordinator's).

## Next (Step 3 queue, in order)

C-8 live provider account import → C-9 client-side attachment experience →
C-11 HTML/WASM rendering layer → X-7 docx/xlsx import + PDF → F-1 fax
rendering → Meet T-1/T-4 media pipeline → P-14 live Proton import.
Each lands with its own test run, evidence log, and numbered report
(#150 onward).
