# Lane brief L-156 — F-1 fax rendering: FaxRenderAdapter seam + hand-rolled text→TIFF (CCITT T.4) renderer in il-fax-service

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build.

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,558 passed /
  0 failed (evidence/test-workspace-accel-20261118-l155.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND the package tests for
  il-fax-service, green.
- Scope: `servers/il-fax-service` only (+ its tests). Add NO new crates
  (Cargo.lock byte-identical). Check mtimes before editing; re-read
  anything that changed under you.

## What exists (verified by the coordinator — survey it all yourself)
- servers/il-fax-service (~4,600 lines) implements F-2..F-8 flows. Its
  adapter seams live at ~lines 421–570: `FaxSeamError`, traits
  `FaxMailAdapter`, `FaxOcrAdapter`, `FaxDriveAdapter`,
  `FaxNotificationAdapter`, each with an `Unconfigured*` impl. There is
  NO renderer trait — F-1 document rendering is the service's named
  remainder: every `FaxDocument` (~line 820) carries
  `render_state = RENDER_STATE_NOT_WIRED` ("not_wired_renderer_seam_only",
  const ~line 798), and page counts cannot be derived without a
  renderer. `document_media_class` classifies attachments as
  pdf/image/office/text; `CoverPage::render()` (~line 742) already
  renders a cover page to plain text; `FaxAttachment` (~line 781) has a
  `pages` field fed by "the mail hook/renderer". Survey: how adapters
  are injected (FaxConfig ~line 337 / service constructor), how
  documents attach to jobs (tests/f1_documents_flow.rs), the job-level
  render_state derivation (~line 1328), and where a rendered artifact
  could honestly live (L-105 noted no blob/object store exists — do
  NOT fake persistence; in-memory on the document record is the honest
  scope, labeled as such).

## Build (this lane)
1. **`FaxRenderAdapter` seam** in the existing style: a trait beside
   the others taking a document (media class + its text/bytes as the
   record carries them) and returning a rendered artifact (TIFF bytes,
   page count, format label) or a typed `FaxSeamError`-family error
   distinguishing NotConfigured / UnsupportedMediaClass /
   RenderFailed. `UnconfiguredRenderAdapter` preserves today's exact
   behavior. FaxConfig/constructor gains renderer selection mirroring
   how the existing adapters are injected — default stays
   Unconfigured, and ALL existing tests must pass unchanged.
2. **`TextFaxRenderer`** — the real renderer for media class "text"
   (which includes cover-page text via the same path):
   - Raster: bilevel pages 1728 px wide (the T.4 standard line
     length), fine vertical resolution (196 dpi class; document the
     page height you use for US Letter). Text laid out with a
     hand-authored monospace bitmap font defined as data in code
     (printable ASCII; a simple block-glyph table you author — e.g.
     a 5×7 or 8×12 cell, scaled for legibility), word wrap at the
     cell-grid width, form-feed/newline handling, page breaks.
   - Output: a hand-rolled TIFF — little-endian, IFD chain for
     multi-page, Compression = 3 (CCITT T.4 Group 3, 1-D Modified
     Huffman), PhotometricInterpretation = 0 (WhiteIsZero, the fax
     convention), XResolution 204, YResolution 196, rows/strip
     bookkeeping correct. The MH encoder is hand-rolled from the
     T.4 terminating + makeup code tables with an EOL per line.
   - Correctness proof lives in tests (below) — including a
     hand-rolled MH DECODER in the test code that decodes your strips
     back to the exact raster you encoded.
3. **Wiring**: when the configured renderer renders a text document,
   its `FaxDocument.render_state` becomes a new truthful const
   (e.g. "rendered_text_tiff_g3") and `pages` becomes the true page
   count; the rendered TIFF is held on the record (in-memory, labeled)
   and its size/pages surface in the document view. The job-level
   render_state derivation must stay truthful: it may claim rendered
   only for what actually rendered (survey the current derivation and
   extend it without breaking its existing shape for the unconfigured
   default). PDF/image/office documents — with ANY renderer
   configured — keep the not-wired state and the adapter returns
   UnsupportedMediaClass typed: their rasterizers are named
   remainders, never faked.
4. **Docs**: the service header's NOT-claimed text is corrected — F-1
   text rendering landed (seam + TIFF/T.4 renderer); PDF/image/office
   rendering stays a named remainder; the no-blob-store honesty stays.

## Tests
- Renderer unit: a known character renders its font-table bitmap at
  the expected position (spot-check pixels); word wrap + pagination
  (a long text yields the expected page count and line placement);
  MH round-trip — the test decoder reproduces the exact raster for a
  multi-line page incl. long white/black runs (makeup codes) and an
  all-white page; TIFF parse-back (header, IFD chain, tags:
  width/length/compression/photometric/resolutions, strip offsets
  land on the MH data).
- Seam/flow: default config → documents keep
  "not_wired_renderer_seam_only" (existing tests unchanged); with
  TextFaxRenderer configured, a text document on a job renders →
  truthful render_state + true pages + TIFF retrievable from the
  document view; a PDF document on the same job stays not-wired and
  the job-level state does not claim it rendered; cover-page text
  renders through the same path.

## Report back with
- Files changed, per-crate counts before/after (il-fax-service),
  new test names, --no-run result, Cargo.lock byte-identical
  confirmation (sha256 before/after), the render constants you chose
  (page geometry, font cell, TIFF tag values) and where documented,
  how the rendered artifact is stored/surfaced, and the scoped-out
  list (PDF/image/office rasterizers; T.6/MMR 2-D encoding if you
  didn't build it; blob persistence). Do not edit DISTILLATION-QA.md
  or reports — the coordinator files those after verifying on
  canonical.
