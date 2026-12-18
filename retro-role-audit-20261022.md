# Retroactive Role-Mode Audit — Rust Clone Foundation (Wave 1)

- **Date:** 2026-10-22
- **Scope:** `~/workspace/goals/self-hosting-transition/files/clone-foundation/` — the full tree (108 files): workspace `Cargo.toml`, `crates/`, `servers/`, `clients/`, `configs/`, `README.md`, `BRANDING.md`.
- **Modes applied:** MODE 2 — Full codebase audit (structure, crate boundaries, dead/stub code, duplication, error-handling consistency, config hygiene, TODO/unimplemented surface). MODE 5 — Clean-architecture review (layering, dependency direction, separation of concerns, crate graph vs. stated architecture, naming/organization coherence, scale risks). Both applied as original Interstitium disciplines, retroactively, per owner order 2026-10-22.
- **Reference intent:** `README.md` + `BRANDING.md` in-tree; `../VISIONARY-EQUIVALENT-STACK-SPEC.md` (§1 target architecture, §3 component ledger, §5 parity-gaps register — 27 entries after amendments 4/5) and `../INTERSTITIUM-RUST-CLONE-PROGRAM.md` (charter headings, §3.1 shape, §5 waves) used to judge the foundation against its stated design.
- **Method note:** READ-ONLY audit. Every file in the tree was read: all 45 Rust sources in full, all 46 `Cargo.toml` files, all 9 config drafts, all markdown. Grep batteries run for `todo!`/`unimplemented!`/TODO/FIXME, `unwrap`/`expect`/`panic!`, secret-shaped values, `0.0.0.0` binds, `[dependencies]` sections, tests, and every `G-*` register code across spec, charter, and foundation. **Limitation:** no `cargo`/`rustc` exists on this VM and the README itself states no build was ever run on this tree — compilation state is therefore *unverified*, and nothing in this report claims the workspace builds or fails to build.
- **Grading baseline:** this is a Wave-1 foundation whose own README declares "Structure only — every crate is a placeholder manifest + doc-comment stub." Findings separate **parity backlog** ("missing because not yet built," Info) from **built wrong / claimed wrong** (real findings). A scaffold-stage crate is expected and is not graded as a defect.

---

## 1. Crate inventory

Status key: **substantive** = real implementation · **scaffold** = structured draft with real content, not yet deployable · **stub** = manifest + doc-comment placeholder only. Every Rust file in the tree is 3 lines (libraries) or 5 lines (binaries, doc comment + `fn main() {}`). Total Rust: **171 lines, 0 implementation lines.**

### 1.1 Shared cores — `crates/` (4 crates, all stub, 3 lines each)

| Crate | Purpose (per its manifest/doc) | Lines | Status |
|---|---|---|---|
| `il-crypto` | Account key hierarchy, per-folder key derivation, crypto-agility + PQ path (§1/§2.0, W-16) | 3 | stub |
| `il-identity` | One-account identity record, quotas, sessions/devices (§2.0, E-5) | 3 | stub |
| `il-sync-core` | Sync-engine interfaces: change journal, conflict model, pin/placeholder states (D-2/D-3) | 3 | stub |
| `il-iso20022` | Wallet canonical ISO 20022 message model (W-10) | 3 | stub |

### 1.2 Per-domain cores — `crates/` (8 crates, all stub, 3 lines each)

| Crate | Purpose | Lines | Status |
|---|---|---|---|
| `il-mail-core` | Mail domain model for G-M1/G-M2/G-M3 + clients (§2.1) | 3 | stub |
| `il-drive-core` | Drive metadata/ACL/sharing/versioning over Garage (G-D1, §2.2) | 3 | stub |
| `il-photos-core` | Photos timeline/albums/EXIF model over `il-drive-core` (G-D4, D-9) | 3 | stub |
| `il-vpn-core` | VPN profile model + per-OS profile generators (G-V1, §2.6) | 3 | stub |
| `il-meet-core` | Meet session/MLS interfaces (G-T1, T-1..T-7) | 3 | stub |
| `il-assistant-core` | Assistant chat store / Projects model (G-A1/G-A2, A-1..A-7) | 3 | stub |
| `il-authenticator-core` | TOTP engine + sync blob, own key domain Q-21 (G-S3, AU-1..AU-4) | 3 | stub |
| `il-wallet-core` | Multi-chain wallet core, per-chain seeds, threshold-signing interfaces (G-W1, W-1..W-16) | 3 | stub |

### 1.3 Wallet rail adapters — `crates/wallet-rails/` (13 crates, all stub, 3 lines each)

| Crate | Rail / access class | Lines | Status |
|---|---|---|---|
| `rail-btc` | Bitcoin (BDK) — parity floor W-1..W-6, adapter order #1 | 3 | stub |
| `rail-xrp` | XRP — ISO 20022-aligned, owner-named (W-7) | 3 | stub |
| `rail-xlm` | Stellar XLM — ISO 20022-aligned, owner-named (W-7) | 3 | stub |
| `rail-xdc` | XDC — ISO 20022-aligned where supportable (W-7) | 3 | stub |
| `rail-algo` | Algorand ALGO — ISO 20022-aligned where supportable (W-7) | 3 | stub |
| `rail-ada` | Cardano ADA — ISO 20022-aligned where supportable (W-7) | 3 | stub |
| `rail-hbar` | Hedera HBAR — ISO 20022-aligned where supportable (W-7) | 3 | stub |
| `rail-iota` | IOTA — ISO 20022-aligned where supportable (W-7) | 3 | stub |
| `rail-evm` | EVM chains (alloy) (W-9) | 3 | stub |
| `rail-xmr` | Monero XMR — privacy rail, NOT ISO 20022, separate design (W-8) | 3 | stub |
| `rail-circle` | Circle USDC + CCTP — institutional, PUBLIC API (W-11) | 3 | stub |
| `rail-fednow` | FedNow — institutional, FI-PARTNER gated (W-12, Q-33) | 3 | stub |
| `rail-swift` | SWIFT gpi — institutional, BANK-PARTNER gated (W-13) | 3 | stub |

### 1.4 Custom services — `servers/` (18 binaries, all stub, 5 lines each)

| Crate | Register | Purpose | Lines | Status |
|---|---|---|---|---|
| `il-auth-service` | (bundle-level) | Single sign-in / OIDC broker, 2FA, policy hooks for G-O1 (§2.0) | 5 | stub |
| `il-mail-portal` | G-M1 | Secure-message portal, expiring/password messages (M-21/M-22) | 5 | stub |
| `il-alias-service` | G-M2 | Interstitium Aliases: generation, forwarding, reply-from-alias (M-23) | 5 | stub |
| `il-mail-jobs` | G-M3 | Schedule-send / undo-send / snooze (M-13/M-14/M-15) | 5 | stub |
| `il-drive-service` | G-D1 | Drive service over Garage + M2 ingest tool (§2.2) | 5 | stub |
| `il-photos-service` | G-D4 | Photos module: timeline, albums, thumbnail pipeline (D-9) | 5 | stub |
| `il-vpn-control` | G-V1 | VPN control plane: peers/profiles, kill switch, multi-hop (§2.6) | 5 | stub |
| `il-dns-filter` | G-V2 | NetShield-class DNS filter on hickory-dns (V-7) | 5 | stub |
| `il-docs-service` | G-X1 | Docs: yrs CRDT, comments, guest links (§2.7) | 5 | stub |
| `il-sheets-service` | G-X2 | Sheets grid + formula engine over Docs model (X-6) | 5 | stub |
| `il-assistant-service` | G-A1 | Assistant: Rust LLM runtime, zero-access chat store (A-1..A-7) | 5 | stub |
| `il-writer-service` | G-A2 | Writer in composer, reuses G-A1 runtime (E-15) | 5 | stub |
| `il-meet-service` | G-T1 | Meet: webrtc-rs SFU + OpenMLS (T-1..T-7) | 5 | stub |
| `il-wallet-service` | G-W1 | Wallet service over `il-wallet-core` + rails (W-1..W-16) | 5 | stub |
| `il-authenticator-service` | G-S3 | Authenticator encrypted sync store (AU-2) | 5 | stub |
| `il-breach-watch` | G-S2 | Breach Watch / Dark Web Monitoring (P-10) | 5 | stub |
| `il-account-protection` | G-S1 | Account Protection — **partial parity, labeled** (§2.0) | 5 | stub |
| `il-org-service` | G-O1 | Org/enterprise plane: SAML, SCIM, policy, audit (E-1..E-17) | 5 | stub |

### 1.5 Clients — `clients/` (2 Cargo crates + 2 placeholder dirs, all stub)

| Path | Purpose | Lines | Status |
|---|---|---|---|
| `clients/web` (`il-web-client`) | G-C1 unified web client (Rust → WASM) | 3 | stub |
| `clients/mobile-ffi` (`il-mobile-ffi`) | UniFFI bindings over the domain cores (charter §3.2) | 3 | stub |
| `clients/android/` | Native Kotlin shells — README + `.gitkeep` only (Wave 4) | 5 (md) | stub |
| `clients/ios/` | Native Swift shells — README + `.gitkeep` only (Wave 4) | 5 (md) | stub |

### 1.6 Config drafts — `configs/` (4 components, 9 files, 387 lines, all scaffold)

| Component | Files | Lines | Status |
|---|---|---|---|
| `configs/stalwart/` | `config.toml.draft` (110) + `stalwart.container.draft` (26) | 136 | scaffold |
| `configs/garage/` | `garage.toml.draft` (61) + `garage.container.draft` (24) | 85 | scaffold |
| `configs/vaultwarden/` | `env.draft` (57) + `vaultwarden.container.draft` (22) | 79 | scaffold |
| `configs/vpn/` | `wg-server.conf.draft` (45) + `vpn.container.draft` (26) + `boringtun.env.draft` (16) | 87 | scaffold |

**Totals: 45 Cargo packages (27 libraries + 18 binaries) + 2 non-Cargo client placeholders + 4 config sets. Status breakdown: 0 substantive, 4 scaffold (config sets only), 47 stub.**

---

## 2. MODE 2 findings — Full codebase audit

### M2-1 — HIGH — Four §5 register builds have no scaffold presence at all, contradicting the README's completeness claim
- **Evidence:** Spec §5 register (after amendments 4/5) totals **27 entries**, including G-F1 (fax service), G-CM1 (telephony core), G-CM2 (messaging + SMS), G-CM3 (AI receptionist). `servers/` contains 18 binaries — none for fax or comms. Grep over the whole foundation tree: `G-F1` appears exactly twice and `G-CM1/G-CM2/G-CM3` once each — **all inside `BRANDING.md` §1's product table**, never in `README.md`'s crate map, no crate, no config. Yet `README.md` heads the servers table "Custom services (`servers/`) — one binary per §5 custom build," and its layout section presents the crate map as complete ("every crate → its spec component").
- **Impact:** The tree's central completeness claim is false for 4 of 27 register entries — and they are owner-ordered extensions (amendments 4/5, 2026-10-22), not legacy items. Anyone planning waves from the README will silently drop Fax and the entire Communications suite. Build impact today is nil (nothing is built); the defect is claim-vs-tree integrity, the exact failure class this retroactive audit exists to catch.
- **Recommendation:** Either add the four stub crates in the same pattern, or add an explicit "register entries not yet scaffolded" section to the README crate map naming G-F1/G-CM1/G-CM2/G-CM3 with their planned wave. Do not leave the "one binary per §5 custom build" sentence standing unqualified.

### M2-2 — MEDIUM — G-D5 (Drive E2EE, size XL) is referenced but has no owning crate
- **Evidence:** Spec §5 G-D5 is an XL build with a named plan (per-folder key hierarchy, filename+content encryption). In the foundation it appears only as *rationale inside other crates*: `crates/il-crypto/src/lib.rs` ("per-folder key derivation (G-D5 reuse)"), `configs/garage/garage.toml.draft` (a future `il-drive-e2ee` bucket "once G-D5 ships"). No crate, service, or README map row claims ownership of the build.
- **Impact:** The single hardest Drive parity item — the one the spec says keeps E2EE parity "OPEN, not claimed" until it ships — has no scaffold home, so it is the item most likely to fall between `il-crypto`, `il-sync-core`, and `il-drive-service` when waves are staffed.
- **Recommendation:** Name the owning crate in the README map now (e.g. a future module in the sync path or an `il-drive-e2ee` core), even if its stub lands in a later wave.

### M2-3 — MEDIUM — Workspace has never been built; member-glob edge is untested
- **Evidence:** `README.md` final section: "no cargo build run on this tree." No `Cargo.lock`, no `rust-toolchain` pin anywhere in the tree. Root `Cargo.toml` members are globs: `"crates/*"`, `"crates/wallet-rails/*"`, `"servers/*"`. The `crates/*` glob also sweeps in the `crates/wallet-rails` *directory itself*, which has no `Cargo.toml` of its own (only its 13 children do). Whether Cargo's glob expansion skips a manifest-less directory or errors at workspace load is **untested** — this audit could not test it (no cargo on the audit host, matching the README's disclosure).
- **Impact:** The first real build (Wave 2, on the P920) may fail at manifest load before compiling a single crate, or may pass silently — currently unknown either way, on the program's critical path.
- **Recommendation:** First action of the next build wave: run `cargo metadata` / `cargo check --workspace` on the P920 and record the result in the tree. If the glob edge errors, switch to explicit members or add an `exclude` for `crates/wallet-rails`.

### M2-4 — LOW — All 18 server binaries are `fn main() {}` — they exit 0 while doing nothing
- **Evidence:** Every `servers/*/src/main.rs` is a doc comment plus `fn main() {}`. Such a binary compiles to a program that starts and exits successfully.
- **Impact:** No risk today (nothing deploys them; no config references them). But the moment any smoke test, health check, or Quadlet unit points at one, it will report healthy while serving nothing — a false-green trap built into the foundation.
- **Recommendation:** When the stubs are first compiled, prefer a main that exits non-zero with a "not implemented (Wave 1 scaffold)" message, or keep server binaries out of every deploy/smoke manifest until implemented — and say which in the README.

### M2-5 — LOW — Every crate's purpose is maintained twice, in paraphrase
- **Evidence:** All 45 crates carry their intent in both `Cargo.toml` `description` and the `src/lib.rs`/`main.rs` doc comment. The two texts are close paraphrases, not copies (e.g. `il-crypto`, `il-drive-core`, `rail-xmr`), so they can drift independently — 90 hand-maintained texts for 45 facts.
- **Impact:** Slow-burn documentation drift; a wave builder reading only the manifest may build to a stale spec reference.
- **Recommendation:** Pick one canonical home (the doc comment, which is longer) and reduce the manifest description to a one-liner, or generate one from the other at scaffold time in future waves.

### M2-6 — LOW — Workspace manifest hygiene does not scale to 45 members
- **Evidence:** Root `Cargo.toml` defines `[workspace.package]` with `edition`/`license`, but **all 45 member manifests repeat `edition = "2021"` and `license = "LicenseRef-Proprietary"` literally**; none uses `edition.workspace = true` / `license.workspace = true` (grep-verified: zero `workspace = true` anywhere). There is no `[workspace.dependencies]`, no `[workspace.lints]`, and `version = "0.0.0"` is repeated 45 times with no workspace version to inherit.
- **Impact:** Any estate-wide policy change (edition bump, lint set, shared dependency version) is a 45-file edit, and nothing mechanically prevents members from diverging — the precondition for the error-handling/style inconsistency Mode 2 normally hunts for. There is no code yet, so this is cheap to fix now and expensive later.
- **Recommendation:** Adopt workspace inheritance (`edition`/`license`/`version`) and add an empty-but-present `[workspace.lints]` before the first implementation wave writes real code.

### M2-7 — INFO — TODO/unimplemented surface: none in code, by design; backlog lives outside the tree
- **Evidence:** Grep for `todo!`, `unimplemented!`, `TODO`, `FIXME` across all sources: **zero hits**. Placeholder status is carried in doc comments ("PLACEHOLDER (Wave 1 scaffolding…)") in all 45 Rust files. The unimplemented surface is 100% of the tree (171 lines, 0 implementation lines) and is tracked in spec §5, not in-tree.
- **Impact:** Honest labeling — no stub masquerades as code. The only cost is tooling invisibility: no compiler warning or TODO scan will ever surface the backlog from the tree itself. Acceptable at Wave 1 given the spec register exists; noted so the choice is on the record.

### M2-8 — INFO — No tests, CI, or lint/format configuration (parity backlog, not a defect)
- **Evidence:** Zero `#[test]`/`#[cfg(test)]`, no `tests/` directories, no CI YAML, no `clippy.toml`/`rustfmt.toml`/`deny.toml`, no `Cargo.lock` anywhere in the tree.
- **Impact:** Expected at structure-only Wave 1 (there is nothing to test). Listed so later audits can diff against this baseline; becomes a real finding only if the first implementation wave lands without them.

### M2-9 — LOW — Stalwart config/container port mismatch; "digest" comments vs. version-tag placeholders
- **Evidence:** `configs/stalwart/config.toml.draft` defines listener `tailnet-jmap` with `bind = ["<TAILNET_IP>:8443"]`; `configs/stalwart/stalwart.container.draft` publishes `<TAILNET_IP>:8443:8080` — host 8443 forwards to container **8080**, while the mounted config tells Stalwart to listen on 8443 inside the container. Separately, all four `.container.draft` files comment "Pin Image digest at Wave 2 review" while the placeholder is a tag form: `Image=<REGISTRY>/stalwart:<PINNED_VERSION>` (same pattern in garage/vaultwarden/vpn units).
- **Impact:** If the reviewed config were deployed as-is in the container, the JMAP/DAV surface would not answer on the published port. Both drafts explicitly defer values to Wave 2 review, so this is a review-checklist item, not a live defect. Tag-vs-digest matters for the program's supply-chain posture: a tag is mutable, a digest is not.
- **Recommendation:** Add both items to the Wave 2 review checklist the drafts already call for: reconcile listener port vs. `PublishPort` per component, and pin by digest as the comments promise.

### M2-10 — LOW — VPN config path views disagree across the three VPN drafts
- **Evidence:** `configs/vpn/boringtun.env.draft` sets `WG_CONFIG_FILE=<STACK_ROOT>/configs/vpn/wg0.conf` (host path, file named `wg0.conf`); the template it references is named `wg-server.conf.draft` in-tree; `configs/vpn/vpn.container.draft` instead mounts `<STACK_ROOT>/configs/vpn:/etc/wireguard:ro,Z` (container path view). The rename `wg-server.conf.draft` → `wg0.conf` at deploy is nowhere stated.
- **Impact:** Minor deploy-day friction; a Wave 2 operator following the env file literally will look for a file that does not exist under that name.
- **Recommendation:** One line in `boringtun.env.draft` or `configs/README.md` recording the deploy-time rename and which path view (host vs. container) `WG_CONFIG_FILE` is evaluated in.

### M2-11 — INFO — Config drafts owed and self-declared missing (parity backlog)
- **Evidence:** `configs/README.md` and `README.md` both disclose: no hickory-dns skeleton, no Sozu/Pingora proxy config, no rustic backup job — all named in charter Wave 1 / spec §1. There are also no config drafts for any of the 18 custom servers (expected; they are Wave 2+ builds). Deployment-path note in `configs/garage/garage.toml.draft`: Garage bucket plan (`il-docs`, `il-meet-rec`, `il-auth-sync`, …) anticipates consumers whose crates are stubs — coherent as a plan, nothing dangling.
- **Impact:** None hidden — the omissions are disclosed in both READMEs rather than silently dropped, which is the correct Wave-1 behavior. Tracked here as backlog.

### M2-12 — INFO — Version-control posture: no repo, single-line `.gitignore`
- **Evidence:** `README.md`: "no git init" (deliberate Wave-1 scope). `.gitignore` contains only `/target`. Secrets referenced by configs live under `<STACK_ROOT>/secrets` — **outside** this tree — which is the right shape; but there are no ignore rules yet for future in-tree real configs (e.g. a reviewed `env` file dropped beside `env.draft` would be committable by default once a repo exists).
- **Impact:** None today. Worth one line of ignore rules before the repo is initialized and reviewed configs start living next to drafts.

---

## 3. MODE 5 findings — Clean-architecture review

### M5-1 — MEDIUM — The stated dependency architecture exists only in prose; the crate graph is 45 isolated nodes
- **Evidence:** Grep-verified: **zero `[dependencies]` sections in all 46 `Cargo.toml` files.** Every architectural edge the design asserts is a sentence, not a manifest edge: `il-photos-core` is "over il-drive-core"; `il-wallet-service` is "over `il-wallet-core` + rail adapters"; `il-mobile-ffi` is a "binding layer over the domain cores"; `il-iso20022` is the model "every rail adapter translates to/from"; `il-sheets-service` builds "over the Docs storage/sharing model." The README discloses this as deliberate ("no dependency selection inside crates… never speculatively").
- **Impact:** Layering and dependency direction — the core of the stated architecture — cannot be checked mechanically today, and when implementation starts, each wave builder will wire edges ad hoc unless the direction is frozen first. The risk is not present-day wrongness; it is that the *real* architecture will be decided implicitly, per-crate, under schedule pressure.
- **Recommendation:** Before the first implementation wave, encode the workspace-internal edges as path-only dependencies (no external crates chosen), so `cargo metadata` renders the intended graph and any future cycle or upward dependency becomes a build error instead of a review opinion.

### M5-2 — MEDIUM — Core+service pattern is applied unevenly; Docs/Sheets and Calendar/Contacts have no core, and spec's G-C2 has no home anywhere
- **Evidence:** Eight domains follow a clean core+service split (mail, drive, photos, vpn, meet, assistant, authenticator, wallet). Docs and Sheets have services but **no `il-docs-core`/`il-sheets-core`**, even though `il-sheets-service`'s own manifest says it builds "over the Docs storage/sharing model" — with no docs core, that reuse can only happen as service→service coupling to `il-docs-service`, breaking the pattern the rest of the tree follows. Calendar/Contacts have no core either (defensible: Stalwart is the off-the-shelf core), but spec §2.3 row C-7 assigns a custom ICS-feed publisher "inside G-C2" — and **G-C2 appears in neither the spec §3 ledger list, nor the §5 register, nor the foundation**: a named component with no home on either side of the mapping.
- **Impact:** Sheets↔Docs is the largest build in the program (spec §1 calls Docs "the largest single build"); starting it with the reuse path undefined invites either duplication of the storage/sharing model or a hard service-to-service dependency that will hurt when Sheets sequences after Docs (charter Wave 8b).
- **Recommendation:** Decide before Wave 8 (and record in the README map): an `il-docs-core` owning the storage/sharing/CRDT model that both services consume, or an explicit statement that Sheets links Docs as a library. Separately, flag G-C2 upstream: either register it in spec §5 or fold C-7's publisher into G-C1/G-D1 text.

### M5-3 — MEDIUM — Spec says "module," foundation ships separate binaries: G-D4 and G-X2 granularity diverges
- **Evidence:** Spec §5: G-D4 is a "**Module on G-D1**"; G-X2 is a module "on the G-X1 shell," sequenced after Docs. Foundation: `servers/il-photos-service` and `servers/il-sheets-service` are independent binary crates. `il-photos-service`'s manifest still describes itself as "Photos **module of the Drive service**" while being packaged as a standalone service — the two texts disagree inside the foundation itself.
- **Impact:** Process granularity is an architectural decision with real scale consequences (deployment units, Garage bucket/session sharing, failure isolation, P920 process count across 18+ services). Either choice can be right; having both stated in governing documents means wave builders will pick inconsistently.
- **Recommendation:** Pick one granularity per pair, then align spec §5 wording, README table, and the crate manifests in the same edit. If separate binaries are the intent, strike "module of the Drive service" from `il-photos-service`'s manifest/doc.

### M5-4 — LOW — Naming coherence: `-service` suffix rule holds for only 13 of 18 servers; shared cores mix suffix conventions
- **Evidence:** Servers without the `-service` suffix: `il-mail-portal`, `il-mail-jobs`, `il-dns-filter`, `il-breach-watch`, `il-account-protection`. Shared cores: `il-sync-core` carries the suffix while `il-crypto`, `il-identity`, `il-iso20022` do not; all eight domain cores do (`*-core`). Client crates are named by package (`il-web-client`, `il-mobile-ffi`) rather than by directory (`web`, `mobile-ffi`). The `rail-*` exception to the `il-` prefix **is** documented (`BRANDING.md` §1: rail names are factual protocol names).
- **Impact:** Cosmetic at stub stage, expensive later: renames after dependencies wire up touch every consumer manifest. An unstated naming rule also gives future scaffold waves nothing to conform to.
- **Recommendation:** State the naming rule in the README (e.g. binaries are `il-<product>-service` except where the register name is the product: portal/jobs/filter/watch/protection) or normalize the five outliers now, while a rename costs nothing.

### M5-5 — LOW — Identity/auth/org boundary seams are asserted in one-liners, not drawn
- **Evidence:** Four stubs divide the identity space: `il-identity` (identity record, sessions, devices), `il-auth-service` (OIDC broker, TOTP/FIDO2, "policy hooks for G-O1"), `il-org-service` (org key, SAML SSO, SCIM, policy engine, audited impersonation), `il-authenticator-core`/`-service` (TOTP under its **own key domain**, Q-21). SSO appears in the org manifest, token issuance in the auth manifest, the policy engine in org while auth holds "policy hooks" — a plausible split, but no document in the tree draws the seams (who issues tokens for SAML flows, who owns the session record `il-identity` describes, how G-S1 consumes auth events).
- **Impact:** Auth is where underspecified boundaries become security bugs at scale. All four crates are stubs, so this is the cheapest moment to fix it — one short ADR or a boundary paragraph in the README map.
- **Recommendation:** Add a half-page identity-plane note (owner of: identity record, session, token issuance, policy decision, policy enforcement, audit feed) before any of the four is implemented.

### M5-6 — LOW — No shared platform layer exists or is mapped for 18 future services
- **Evidence:** The crate map contains no common/config/observability/API-contract crate, and the README maps none. Eighteen services will each need config loading, error types, structured logging/tracing, health/readiness endpoints, and Garage/Stalwart client setup.
- **Impact:** Without a shared layer landing *with* the first service build, the default outcome is 18 divergent reinventions that later waves must unify under load. This is a forward scale risk, not a present defect — there is no code to diverge yet.
- **Recommendation:** When the first server is implemented, factor its config/error/telemetry scaffolding into an `il-platform` (or similarly named) core crate and name it in the README map at that time.

### M5-7 — INFO — Deliberate non-crates are well-reasoned where explained — which is what M2-1/M2-2 fail to do
- **Evidence (checked and sound):** README explicitly excludes JPMorgan Kinexys (W-14, watch item) and the BIS track (W-15, research) — "A crate for either would claim support that does not exist." G-V3 (global VPN network) is a named residual and G-V4 a spike inside G-V1 — correctly crate-less, and `configs/vpn/wg-server.conf.draft` says so in its header. G-D2/G-D3 are folded into `il-sync-core` with a stated disposition ("G-D2 builds on `il-sync-core` in Wave 5, G-D3 on `il-sync-core` + `il-mobile-ffi` in Wave 4"). The Pass client exception (official Bitwarden clients, no custom crate) is stated in README and `BRANDING.md`.
- **Impact:** The foundation demonstrably knows how to record a deliberate omission. G-F1, G-CM1–3, and G-D5 (M2-1/M2-2) are findings precisely because they lack this treatment — the fix is to extend an existing good practice, not invent one.

### M5-8 — INFO — Wallet rails are flattened into the root workspace; no aggregator ties them to the wallet core
- **Evidence:** `crates/wallet-rails/` has no aggregator crate or manifest of its own; its 13 children are root-workspace members via the `crates/wallet-rails/*` glob, i.e. graph siblings of the domain cores. `il-wallet-core` references none of them (no dependencies exist — see M5-1), and `il-iso20022`'s role as the rails' canonical message model is prose only.
- **Impact:** Benign at stub stage and arguably the right flat shape for independently-sequenced adapters (charter §2.3 adapter order). Noted because the wallet sub-tree is the fastest-growing part of the graph (13 of 45 crates) and will be the first place M5-1's unencoded edges multiply.

---

## 4. Architecture assessment — actual crate graph vs. stated design

**Stated design** (spec §1 + §3 ledger, charter §3.1): off-the-shelf Rust components (Stalwart, Vaultwarden, Garage, Boringtun/wireguard-rs) configured, not forked; custom Rust services, one per §5 register build; shared + per-domain core libraries under the services and clients; one unified web client (G-C1) and UniFFI-based native shells; everything Interstitium-branded.

**Actual graph today:** 45 isolated stub nodes (zero dependency edges), 4 off-the-shelf config draft sets, and prose mappings in three places (README tables, manifest descriptions, doc comments) that agree with each other almost everywhere they overlap.

**Register coverage (spec §5, 27 entries) — the audit's central comparison:**

| Disposition | Count | Entries |
|---|---|---|
| Dedicated crate in the tree | 18 | G-C1, G-M1, G-M2, G-M3, G-D1, G-D4, G-V1, G-V2, G-X1, G-X2, G-S1, G-S2, G-S3, G-A1, G-A2, G-T1, G-W1, G-O1 |
| Folded into another crate, disposition stated | 2 | G-D2, G-D3 (→ `il-sync-core` / `il-mobile-ffi`) |
| Correctly no crate (residual / spike, stated) | 2 | G-V3 (residual), G-V4 (spike inside G-V1) |
| Referenced but no owning crate | 1 | G-D5 (see M2-2) |
| **Absent entirely** | **4** | **G-F1, G-CM1, G-CM2, G-CM3 (see M2-1)** |

Plus one non-register crate, `il-auth-service` (bundle-level single sign-in), which the README correctly labels as such rather than dressing it as a register entry.

**Where the graph matches the stated design:**
- Product decomposition is 1:1 for every register entry that has a crate; no invented crates, no merged domains, no crate claiming a residual (G-V3) or a watch item (W-14/W-15).
- The off-the-shelf/custom boundary is exactly where spec §1 draws it: Stalwart/Vaultwarden/Garage/Boringtun appear **only** as `configs/` drafts, never as crates; hickory-dns appears as a library base inside `il-dns-filter`'s intent, matching G-V2.
- Layering *intent* (cores below services below clients, FFI as the mobile seam, web client unified) is consistently described in every stub that touches it; the assistant/writer pair (G-A2 reuses G-A1's runtime) and authenticator key-domain separation (Q-21) survive into the stubs faithfully.
- Client strategy matches charter §3.2 (UniFFI + native shells; Tauri Mobile recorded as evaluated-and-not-picked in both mobile READMEs), including the honest iOS signing blocker noted in `clients/ios/README.md`.

**Where it diverges:**
1. Coverage: 4 register builds absent, 1 homeless (M2-1, M2-2) — against the foundation's own completeness wording.
2. Granularity: G-D4/G-X2 are binaries in the tree, "modules" in the spec (M5-3).
3. Edges: the dependency direction in the stated design is unencoded — the graph is flat, so "matches the architecture" is currently true only of the *node set*, not the *graph* (M5-1).
4. Missing layer: no calendar/contacts/docs core layer where the spec implies shared models, and one dangling spec-side component (G-C2) with no foundation counterpart (M5-2).

**Scale outlook:** at 45 crates the workspace is well-factored for parallel wave work (disjoint domains, one register entry per unit of work — the right shape for fleet building). The risks that will hurt at scale are all boundary risks, not size risks: the identity-plane seams (M5-5), the Docs/Sheets shared model (M5-2), per-service platform divergence (M5-6), and manifest policy duplication (M2-6). All four are cheap now and structural later — which is the correct output for a Wave-1 retroactive audit.

---

## 5. Clean areas — explicitly checked, no finding

Only areas actually examined in this audit are listed.

1. **No secret material anywhere.** Every credential-shaped value in `configs/` is an angle-bracket placeholder or a deploy-generation note (`<INJECT_AT_DEPLOY>`, `<GENERATED_AT_DEPLOY_PER_NODE>`, admin/metrics tokens as placeholders in `garage.toml.draft`); `configs/README.md` states the rule and the drafts follow it. Grep-verified across the tree.
2. **No public-bind accidents.** `0.0.0.0` appears only three times, all in comments describing the prohibited or owner-gated variant (`configs/README.md`, the commented-out D2 Variant B listener in `stalwart/config.toml.draft`, `vaultwarden.container.draft`). All active `PublishPort`/bind lines are `<TAILNET_IP>`-scoped, consistently across all four components.
3. **No fake code.** Zero implementation lines means zero dead code, zero stub functions pretending to work, and zero `unwrap`/`expect`/`panic!`/`todo!`/`unimplemented!` (grep-verified). Every Rust file self-labels "PLACEHOLDER (Wave 1 scaffolding; structure only, no implementation)," and the README status line matches the tree exactly — the foundation does not overclaim its own state.
4. **Branding discipline in-tree.** No third-party product name appears in any `.rs` source, crate name, or config value. "Proton" occurs in the tree only inside `BRANDING.md`, in prohibition/mapping context, per its own §2 rule. Rail crate names are protocol names, as `BRANDING.md` prescribes.
5. **README tables vs. disk.** Every crate the README lists exists on disk with a matching name, and every crate directory on disk appears in the README tables (for the entries the tables cover — see M2-1 for the register-side gap, which is a spec-coverage gap, not a table-vs-disk mismatch). Manifest field shape is uniform across all 45 members: `name`, `version`, `edition`, `description`, `license`, `publish = false` — no stray fields, no premature dependencies, consistent with the root manifest's "never speculatively" rule.
6. **Config draft hygiene.** Every config file carries a "DRAFT — NOT DEPLOYED" header; Stalwart's open decision D2 is presented as two explicitly gated variants rather than an assumed default; the VPN draft honestly records the WireGuard-only protocol reduction (V-1 gap-lite) and refuses to claim G-V3 network parity; Vaultwarden's Q-21 separation rule (vault 2FA lives in the standalone Authenticator) is recorded in the env draft. Garage/Stalwart/Vaultwarden container drafts share a uniform Quadlet structure.
7. **Deliberate exclusions are documented, not silent** — Kinexys/BIS non-crates, the Pass client exception, G-D2/G-D3 folding, android/ios as non-Cargo shells (also correctly commented in the root `Cargo.toml`): see M5-7.

---

## 6. Summary counts

| Severity | Count | IDs |
|---|---|---|
| Critical | 0 | — |
| High | 1 | M2-1 |
| Medium | 5 | M2-2, M2-3, M5-1, M5-2, M5-3 |
| Low | 8 | M2-4, M2-5, M2-6, M2-9, M2-10, M5-4, M5-5, M5-6 |
| Info | 6 | M2-7, M2-8, M2-11, M2-12, M5-7, M5-8 |
| **Total** | **20** | 12 Mode 2 + 8 Mode 5 |

**Headline judgment:** as a Wave-1 *foundation*, the tree is honest, uniform, and unusually well-mapped — its defects are concentrated where its prose claims completeness the tree doesn't have (fax/comms/E2EE coverage) and where decisions the spec left as prose (dependency edges, module-vs-service granularity, identity seams) will harden by accident if the first implementation wave doesn't freeze them deliberately. Nothing found requires rework of what exists; everything found is addressable with documentation edits and stub additions before real code lands.

*— End of audit. Read-only: no file in the audited tree was modified by this audit; this report is the sole artifact.*
