# Prism Coordinator Report #158 — L-156 (F-1 fax rendering) VERIFIED

Date: 2026-11-18 · Coordinator: replacement coordinator (Reports #149–#157)
Tree: `~/workspace/goals/self-hosting-transition/files/clone-foundation/`
Program record: `~/workspace/self-hosting-transition/clone-build-20261115/`

ORDER-TRACE: Owner program order 2026-11-15 14:04 EST (standing). Queue
item F-1 (fax rendering).
SUBSTITUTION-DISCLOSED: None. All code is original Rust in
servers/il-fax-service; no new crates — Cargo.lock byte-identical
(sha256 7712ee7fb61232ded03c71dd75eabecd7e384edd7366498120436bd76e75f468,
confirmed in my verification run).

## What was verified

- **`FaxRenderAdapter` seam** beside the service's existing
  mail/OCR/Drive/notification seams; default `UnconfiguredRenderAdapter`
  preserves prior behavior exactly (all pre-existing tests pass
  unchanged; a flow test pins the default-config not-wired state).
- **`TextFaxRenderer`**: text documents and cover-page text rendered
  to bilevel 1728×2156 fax pages with a hand-authored 5×7 bitmap font,
  emitted as hand-rolled TIFF with CCITT T.4 Group 3 1-D Modified
  Huffman encoding (Compression=3, WhiteIsZero, 204×196). Proof: the
  tests' hand-rolled MH decoder reproduces the exact raster, the code
  tables are spot-checked against published T.4 assignments, and a
  TIFF parse-back walks the IFD chain — the decoder proof caught one
  real bug during the build, fixed before filing.
- **Truthful state**: rendered documents get
  `rendered_text_tiff_g3` + true page counts; jobs claim rendered only
  when every document rendered (`partially_rendered_text_tiff_g3` for
  mixes — pinned); a genuine render failure refuses the send typed
  (422, no job). The TIFF is held in memory only, labeled
  `in_memory_on_record_not_persisted` in the view and proven absent
  from the persisted store — no persistence faked.

## BUILD-EVIDENCE

- Coordinator's canonical run, 2026-11-18 ~19:56 UTC:
  `cargo test --workspace` **exit 0 — 1,571 passed / 0 failed**
  (1,558 + the lane's 13; il-fax-service **61 → 74**; all other
  packages at L-155 counts). All eight `l156_*` unit tests and the
  five `f1_render_flow` integration tests are present by name in the
  log.
- Evidence log: `evidence/test-workspace-accel-20261118-l156.log`
  (tree `evidence/` + program copy).
- Scope hash stable across my run; Cargo.lock unchanged. One
  mechanical touch disclosed by the lane: a pre-existing
  `FaxJobRecord` literal gained the three new cover fields as `None`
  — assertions unchanged.

## Ledger effect (DISTILLATION-QA.md)

- §2.11 remainder sentence updated (F-1 remainder is now
  PDF/image/office rendering only); dated L-156 entry appended. Row
  counts UNCHANGED: REAL 4 · PARTIAL 159 · STUB 69 · ABSENT 0 = 232;
  §2.11 stays PARTIAL. il-mobile-ffi untouched, still STUB.

## Next

Meet T-1/T-4 (lane L-157 → Report #159), scoped to what is honestly
buildable and verifiable in-tree: the media plane — track model
(microphone/camera/screen-share) with SFU relay of opaque ciphertext
frames under the existing participant/host-control authorization, and
in-meeting chat as AEAD ciphertext envelopes with a sender-key ratchet
over il-crypto, the server storing/routing ciphertext only. Named
remainders will be stated exactly: real WebRTC transport, RFC 9420
MLS (the construction is sender-keys, not MLS — never labeled MLS),
and T-4's background-blur/noise-reduction DSP. Then P-14 (gated —
fixtures-only report).
