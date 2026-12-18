# Lane brief L-157 — Meet T-1/T-4 media plane slice: SFU relay of opaque frames + E2EE chat (sender-key ratchet) in il-meet-core / il-meet-service

You are a builder lane in the Prism clone program. Build the item below,
test it, and report back with evidence. Original Rust only — never present
off-the-shelf software as a build, and never label this construction MLS
or WebRTC (see Honesty, below).

## Tree + toolchain (read carefully)
- Tree: ~/workspace/goals/self-hosting-transition/files/clone-foundation/
- cargo is NOT on PATH. Always run:
  export PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
- Current verified state: `cargo test --workspace` exit 0, 1,571 passed /
  0 failed (evidence/test-workspace-accel-20261118-l156.log in the tree).
- Standing rule (binding): before reporting, run
  `cargo test --workspace --no-run` (exit 0) AND the package tests for
  every crate you touch, green. If you change a shared public type, fix
  every constructor site the compiler finds, no assertion changes.
- Scope: `crates/il-meet-core`, `servers/il-meet-service` (+ tests).
  Cargo.lock: NO new external crates. Adding the workspace-internal
  `il-crypto` dependency edge to il-meet-core is permitted; the lock
  delta must be exactly that edge's lines — enumerate it in your report.
  Check mtimes before editing; re-read anything that changed under you.

## What exists (verified by the coordinator — survey it yourself)
- T-2/T-3/T-5/T-6/T-7 are built (lifecycle, guest join by capability
  token/password, host controls + waiting room, recording records,
  calendar sync). T-1/T-4 are STUB with the standing note: "an Admitted
  participant is a lifecycle state, never a connected call."
- The meeting password is stored ONLY as a SHA-256 hash (il-meet-core
  header + Meeting field ~line 610); the raw password never persists.
  This is what makes an honest server-blind chat key possible (below).
- il-crypto offers: `derive_key` (password KDF), `hkdf_expand`,
  `aead_encrypt`/`aead_decrypt`, `random_bytes`, `generate_key`.
  il-drive-e2ee is the in-tree example of building on it.
- Participant lifecycle: `Participant`/`ParticipantState`/`Role`
  (~lines 769–800 in core) and the T-3 host controls in the service.

## Honesty (binding — this lane lives or dies on it)
- This is a **media plane model over the service's HTTP surface**: an
  SFU-style relay of opaque ciphertext frames. It is NOT WebRTC (no
  ICE/DTLS/SRTP, no browser interop) and the chat construction is a
  **sender-key ratchet**, NOT RFC 9420 MLS. Both gaps are named
  remainders in the docs you write and in your report. T-4's
  background-blur / noise-reduction are client DSP — NOT built; the
  screen-share TRACK is built (it is just another relayed track kind).
- E2EE chat scope: **password-protected meetings only**. Clients derive
  the meeting content key from the meeting password via il-crypto's
  KDF under a domain label distinct from the join verifier, so the
  server — which holds only the SHA-256 verifier — cannot derive it,
  and the key never transits the service API. Passwordless meetings
  have no participant-held shared secret (join tokens are
  server-issued, so token-derived keys would be server-derivable —
  claiming E2EE there would be false): their chat is a named
  remainder, and the chat endpoints must refuse typed for a
  passwordless meeting rather than silently downgrading.
- State the model's exact guarantees in the core docs: confidentiality
  vs the server and non-participants; per-message ratchet forward
  secrecy (past message keys unrecoverable from a later chain state);
  post-removal secrecy NOT guaranteed (a removed participant who knew
  the password can derive later epochs — real MLS would fix this;
  named remainder).

## Build (this lane)
1. **Media plane (core + service)**:
   - Core: `MediaTrack` { id, meeting_id, publisher, kind:
     Audio | Video | ScreenShare, state: Live | MutedByHost | Ended }
     and `MediaFrame` { track_id, seq, timestamp_ms, payload: Vec<u8> }
     — payload is opaque ciphertext by contract (document it).
     Per-track bounded frame retention (ring buffer; document the cap).
   - Service endpoints in the existing style: publish/unpublish a
     track, publish a frame, pull frames for a track (after a seq).
     Authorization: only Admitted participants of the meeting may
     publish or pull; a track's frames are pullable only by Admitted
     participants of the same meeting. Host controls gain media
     effect: host mute sets MutedByHost and the relay stops serving
     that track's frames (typed state, pinned); host may end another
     participant's track; a participant may end their own.
   - The relay is byte-verbatim: frames out == frames in (pinned).
2. **E2EE chat (core crypto + service relay)**:
   - Core: `MeetingChatKeys` derived from (password, meeting_id) via
     il-crypto KDF with a distinct domain; per-sender chain key =
     HKDF(content key, sender participant id); message key =
     one-way ratchet (HKDF(chain, "msg" || counter)) with the chain
     advanced and the prior chain key dropped; AEAD with AAD =
     meeting_id || sender || counter. `seal_chat` / `open_chat`
     producing/consuming `ChatEnvelope` { sender, counter, ciphertext }.
   - Service: post/fetch chat envelopes for a meeting — Admitted
     participants only; the service stores and returns ciphertext
     envelopes only (it never sees the password or any key; the post
     body carries no key material — pin by test that a plaintext
     marker string appears nowhere in the service's stored state or
     responses).
   - Epoch note: include the meeting's current membership epoch in
     the AAD so envelopes from a prior epoch fail to open after a
     removal changes the epoch (the service already tracks membership
     changes — survey; if no epoch exists, add a simple counter on
     the meeting that bumps on removal). Document the post-removal
     limitation from Honesty above — do not oversell the epoch.
3. **Docs**: core + service headers — T-1/T-4 move from "not built" to
   the precise slice statement (media plane relay + password-meeting
   E2EE chat built; WebRTC transport, MLS, blur/noise DSP,
   passwordless-meeting E2EE = named remainders). The Cargo.toml
   descriptions' "Real-time media transport is NOT in this crate"
   lines must be corrected to the true statement (relay model, not
   WebRTC transport).

## Tests
- Core crypto: seal/open round-trip between two participants' key
  views; wrong-password keys fail typed; tampered AAD/ciphertext
  fails; ratchet forward secrecy (after advancing past message N,
  message N's key cannot be re-derived from the current chain state —
  assert open of an earlier envelope with a later chain fails);
  distinct senders have distinct chains (A's envelope doesn't open
  under B's sender chain).
- Core media: track lifecycle + retention cap (oldest frames evicted,
  seq gaps visible to the puller as a typed signal or documented
  behavior).
- Service: publish/pull authorization (waiting-room and non-member
  callers refused typed); frames relayed byte-verbatim incl. a
  screen-share track; host mute stops relay and host end closes the
  track; chat post/fetch round-trip through the service with the
  no-plaintext-in-store pin; passwordless meeting chat refused typed;
  epoch bump on removal invalidates prior-epoch envelopes.

## Report back with
- Files changed, per-crate counts before/after, new test names,
  --no-run result, the Cargo.lock delta (exact lines) or byte-identical
  confirmation, the guarantees/limitations wording you put in the docs,
  and the scoped-out list (WebRTC, MLS, T-4 DSP, passwordless E2EE).
  Do not edit DISTILLATION-QA.md or reports — the coordinator files
  those after verifying on canonical.
