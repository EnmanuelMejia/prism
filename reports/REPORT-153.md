# Prism Coordinator Report #153 — L-151 (C-11 HTML/WASM rendering layer) VERIFIED

Date: 2026-11-18 · Coordinator: replacement coordinator (Reports #149, #150, #152)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). Queue
item C-11 remainder from Report #148's list.
SUBSTITUTION-DISCLOSED: None. All code is original Rust in `clients/web`;
no off-the-shelf component is presented as a build.

## What was verified

Stage 1 — the HTML rendering layer (il-web-client `render` module):
pure-Rust renderers over the L-139 view models — navigation (from the
module registry), agenda, day, week, month (a real 7-column table grid
carrying the view models' ISO week numbers), and search results; named
empty states per view; byte-deterministic (pure function of the view
model). One owned escaper (`escape_html`, all five characters) carries
every interpolated string — il-docs-core's escaper is private and
omits `'`, so it could not be reused (stated in the crate docs).

Stage 2 — the WASM binding: the `wasm32-unknown-unknown` target
installed through the estate's rustup (exit 0); il-web-client gained
`crate-type = ["cdylib", "rlib"]` and one `#[wasm_bindgen]` export,
`render_calendar_agenda_json`, delegating to the stage-1 renderers.
No web-sys (the host page sets innerHTML with the returned string);
the browser host page itself is not in this crate and remains unbuilt
— named, not hidden.

## Deviation — accepted, with reasoning on the record

The brief's wasm-bindgen-only recipe cannot compile for wasm32:
getrandom 0.2 refuses the target without its `js` feature, and uuid
then requires a named randomness source. The lane opened exactly two
further target-gated feature edges (`getrandom/js`, `uuid/js`). Total
Cargo.lock delta: 5 dependency-edge lines, ZERO packages added or
removed, ZERO version/checksum changes (an earlier attempt that would
have added packages was reverted pre-landing). I accept this: uuid is
load-bearing across the client, the edges are target-gated (native
builds unaffected), and the alternative was declaring stage 2 blocked
over two feature flags on packages already in the lock.

## BUILD-EVIDENCE

- Native: coordinator's canonical run, 2026-11-18 ~18:04 UTC —
  `cargo test --workspace` **exit 0 — 1,497 passed / 0 failed**
  (1,490 + the lane's 7; il-web-client **25 → 32**). Escaping is
  pinned adversarially: a `<script>alert(1)</script>` title renders
  escaped in all five views and the raw string appears nowhere.
- WASM: coordinator's OWN re-run — `cargo build -p il-web-client
  --target wasm32-unknown-unknown` **exit 0**; artifact
  `target/wasm32-unknown-unknown/debug/il_web_client.wasm`
  (17,169,404 bytes) present; the `render_calendar_agenda_json`
  export string is in the binary.
- Evidence log: `evidence/test-workspace-accel-20261118-l151.log`
  (tree `evidence/` + program copy in clone-build-20261115/evidence/).
- Scope hashes stable across my verification (clients/web/src/lib.rs,
  clients/web/Cargo.toml, Cargo.lock).

## Ledger effect (DISTILLATION-QA.md)

- §2.3 C-11 text updated (calendar + shell rendering layer landed
  L-151); the remainder now reads: renderers for the other modules'
  views + the browser host page. Dated L-151 entry appended.
- Row counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 =
  232; §2.3 stays PARTIAL (remainders: C-11 other-module renderers +
  host page, C-3 STARTTLS/AUTH/Stalwart, C-8 Google-API/OAuth +
  HTTPS, C-4 DST posture).
- il-mobile-ffi: untouched, still STUB.

## Next

X-7 (lane L-152 → Report #154), sliced as C-4 was: slice 1 = docx
IMPORT (a stored-entry ZIP reader for il-zip + a WordprocessingML
parser in il-docs-core mirroring L-132's emit, with the lossy inverse
mappings named and an emit→import round-trip pin over the emit
vocabulary). PDF and Sheets xlsx emit/import remain X-7 slices 2–3,
named in the §2.7 ledger text. Then F-1, Meet T-1/T-4, P-14.
