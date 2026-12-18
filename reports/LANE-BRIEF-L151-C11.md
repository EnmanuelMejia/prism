# Lane brief L-151 — C-11 HTML/WASM rendering layer (il-web-client)

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,490 passed /
  0 failed (evidence/test-workspace-accel-20261118-l150.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND `cargo test -p
  il-web-client` green. If you change a shared public type, fix every
  constructor site the compiler finds, no assertion changes.
- Scope: `clients/web` ONLY (src + tests + its Cargo.toml). Do not edit
  servers, crates, or the root Cargo.toml. A second coordinator has
  stopped at its slice boundary, but check mtimes before editing a file
  and re-read anything that changed under you.

## What exists (verified by the coordinator)
- C-11's client-logic half DONE (L-139): `CalendarModuleClient` computes
  agenda/day/week/month view models + range-explicit search + ISO week
  numbers from the service's occurrence responses (the client never
  re-implements expansion). What does NOT exist anywhere: turning those
  view models into HTML/DOM — "the HTML/WASM rendering layer (outside
  il-web-client for every module)" is the §2.3 remainder. The Prism web
  app is specified as Rust → WASM (spec Amendment 7).
- Environment facts (measured by the coordinator, do not re-litigate):
  only the x86_64 Rust target is installed (no wasm32 target);
  `wasm-bindgen 0.2.130` + `js-sys 0.3.107` are ALREADY in Cargo.lock;
  `web-sys` is NOT in the lock; the registry runs through a mirror
  (rsproxy) and static.crates.io answers 200, so downloads may work but
  are unproven; the `rustup` shim needs RUSTUP_TOOLCHAIN=stable to act.

## Build — stage 1 (the certain deliverable): the HTML rendering layer
In `clients/web/src/lib.rs` (a `render` section/module):
1. Renderers from the EXISTING view models to HTML strings — no new
   view logic, no re-implemented expansion: at minimum
   - the shell/navigation (from the module registry the client already
     exposes — `WebShell::navigation()`),
   - calendar agenda view, day view, week view, month view,
   - calendar search results.
   Each renderer takes the L-139 view-model values and returns a
   `String` of semantic HTML (headings, lists/tables as fits the view;
   the month view is a real 7-column grid carrying the ISO week number
   per row, matching the view model's own week numbers).
2. Escaping discipline: EVERY interpolated string (titles, locations,
   descriptions, names, ids in attributes) goes through one HTML
   escaper owned by this module (`& < > " '` — survey il-docs-core for
   its existing escaper first; reuse if it is public and reachable,
   otherwise hand-roll and say so). URLs/attributes get the same
   treatment. No raw interpolation anywhere — grep your own diff for
   format! sites and account for each.
3. Determinism: rendering is a pure function of the view model —
   byte-identical for identical input, pinned by snapshot tests.
4. Docs: module header gains the C-11 rendering bullet: what renders,
   the escaping rule, and the stage-2 outcome (below).

## Build — stage 2 (bounded spike): the WASM binding
Goal: a `#[wasm_bindgen]` export that lets a browser page hand the
binding a view-model JSON and get back the stage-1 HTML string (the
host page sets innerHTML — this pattern needs wasm-bindgen ONLY, no
web-sys; do not add web-sys).
1. Try to install the target:
   `RUSTUP_TOOLCHAIN=stable ~/workspace/.cargo/bin/rustup target add
   wasm32-unknown-unknown` — capture the exact output.
2. If the target installs: add to clients/web/Cargo.toml a
   target-gated dependency
   `[target.'cfg(target_arch = "wasm32")'.dependencies] wasm-bindgen =
   "0.2"` and `[lib] crate-type = ["cdylib", "rlib"]` (rlib keeps the
   native build/tests intact), plus a `#[cfg(target_arch = "wasm32")]`
   module with ONE export, e.g. `render_calendar_agenda_json(&str) ->
   String`, delegating to the stage-1 renderers. Verify with
   `cargo build -p il-web-client --target wasm32-unknown-unknown`
   (exit 0 required) and confirm the native suite still passes.
3. HARD FALLBACK: if the target cannot be installed, or the wasm build
   fails for environment reasons (mirror/crate availability), STOP the
   spike, revert any stage-2 manifest changes, and report the exact
   blocker (command + verbatim error). Stage 1 ships alone; the WASM
   binding is then recorded as blocked-on-environment — never fake it,
   never stub an export that does not compile.

## Tests (native; new file clients/web/tests/calendar_render_flow.rs)
1. Snapshot pins: agenda + month renderers over a small fixed fixture
   (build the view models through the real CalendarModuleClient
   against an in-process il-calendar-service, L-139/L-150 pattern) —
   assert key structural fragments AND full-string equality for the
   agenda view (byte-determinism).
2. Escaping: an event titled `<script>alert(1)</script>` + a location
   carrying `"&<>` renders escaped in every view that shows them; the
   raw `<script>` string appears NOWHERE in any output.
3. Month grid: the rendered month carries the same ISO week numbers
   the view model reports (agreement pin), 7 columns per row.
4. Search results render only the matched events (agreement with the
   client's own search over the same fixture).
5. Empty states: a view with zero events renders a named empty state,
   not an empty string or a panic.

## Report back with
- Files changed, il-web-client counts before/after, new test names,
  --no-run result, the exact Cargo.lock delta (stage 1 must add NO
  dependencies; stage 2's target-gated wasm-bindgen edge is the only
  permitted delta, itemized), the stage-2 outcome verbatim (target
  install result + wasm build result, or the exact blocker), anything
  scoped OUT. Do not edit DISTILLATION-QA.md or reports — the
  coordinator files those after verifying on canonical (including, if
  stage 2 succeeded, re-running the wasm build independently).
