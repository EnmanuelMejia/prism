# Interstitium Labs — Clone Program Monorepo (Wave 1 scaffolding)

**Status:** Wave 1 foundations, 2026-10-22. **Structure only** — every crate is a placeholder manifest + doc-comment stub. No implementation, no dependencies, nothing deployed, nothing started. Builds that do real work land in their charter waves.

**Governing documents** (one level up, in `../`):
- `INTERSTITIUM-RUST-CLONE-PROGRAM.md` — program charter (editions, platform pick, waves, governance)
- `VISIONARY-EQUIVALENT-STACK-SPEC.md` — feature spec v3: 167 parity-mapped rows, 23-entry parity-gap register (§5), quirks register (§9, Q-1–Q-35)

**Branding:** everything in this tree is an Interstitium Labs product surface — see `BRANDING.md` in this directory. A user-visible third-party mark in anything built here is a release-blocking defect (charter §4.3).

**Host note:** production builds run on the owner's P920 over Tailscale (charter §5 capacity rule). This skeleton was authored on the VM as Wave 1 host-light staging, labeled as such, because the P920 is saturated by the Wave 0 migration.

## Layout

```
Cargo.toml            workspace root (glob members: crates/*, crates/wallet-rails/*, servers/*, clients/web, clients/mobile-ffi)
crates/               shared + per-domain Rust cores (libraries)
  wallet-rails/       wallet chain/institutional rail adapter crates
servers/              custom Rust services (binaries) — one per §5 custom build
clients/
  web/                G-C1 unified web client (Rust -> WASM)
  mobile-ffi/         UniFFI bindings over the domain cores
  android/  ios/      native shells (Kotlin / Swift — not Cargo; charter §3.2)
configs/              DRAFT deployment configs-as-code for the off-the-shelf components (deployed in Wave 2, not now)
BRANDING.md           naming scheme, wordmark usage, retroactive sweep list
```

## Crate map — every crate → its spec component

### Shared cores (`crates/`)

| Crate | Spec mapping |
|---|---|
| `il-crypto` | Key hierarchy / crypto core — spec §1, §2.0; folder key hierarchy reused by G-D5; crypto-agility + PQ path for W-16 |
| `il-identity` | Identity record — spec §2.0 (one account / one sign-in), per-user quotas, E-5 |
| `il-sync-core` | Sync-engine interfaces (change journal, conflict model, placeholder/pin states) — consumed by G-D2, G-D3; spec D-2/D-3 |
| `il-iso20022` | Wallet canonical ISO 20022 message core — spec W-10 |
| `il-platform` | Shared platform scaffolding core (config / error / telemetry / health) for all custom services — foundation M5-6; wired into services with the first service implementation |

### Per-domain cores (`crates/`)

| Crate | Spec mapping |
|---|---|
| `il-mail-core` | Mail domain model for G-M1/G-M2/G-M3 + clients — spec §2.1 |
| `il-drive-core` | Drive metadata/ACL/sharing/versioning model over Garage — spec §2.2 (G-D1) |
| `il-photos-core` | Photos timeline/albums/EXIF model — spec D-9 (G-D4) |
| `il-vpn-core` | VPN profile model + per-OS profile generators — spec §2.6 (G-V1) |
| `il-meet-core` | Meet session/MLS interfaces — spec T-1..T-7 (G-T1) |
| `il-assistant-core` | Assistant chat store/Projects model — spec A-1..A-7 (G-A1/G-A2) |
| `il-authenticator-core` | TOTP engine + sync blob, **own key domain** (Q-21) — spec AU-1..AU-4 (G-S3) |
| `il-wallet-core` | Universal wallet core: accounts, per-chain seeds (Q-26/Q-32), threshold-signing interfaces — spec W-1..W-16 (G-W1) |
| `il-drive-e2ee` | **Owning crate for G-D5** — Drive end-to-end encryption: per-folder key hierarchy, filename+content encryption over Garage ciphertext-only storage, on `il-crypto` + `il-sync-core` — spec §5 G-D5 (XL) |
| `il-docs-core` | Shared Docs/Sheets core: storage, sharing/ACL and CRDT document model consumed by both `il-docs-service` (G-X1) and `il-sheets-service` (G-X2) — spec §2.7, X-6 |

### Wallet rail adapters (`crates/wallet-rails/`) — charter §2.3 adapter order

| Crate | Rail | Access / class |
|---|---|---|
| `rail-btc` | Bitcoin (BDK) | parity floor W-1..W-6 — ships first |
| `rail-xrp` | XRP | ISO 20022-aligned default (W-7), owner-named |
| `rail-xlm` | Stellar XLM | ISO 20022-aligned default (W-7), owner-named |
| `rail-xdc` | XDC | ISO 20022-aligned default where supportable (W-7) |
| `rail-algo` | Algorand ALGO | ISO 20022-aligned default where supportable (W-7) |
| `rail-ada` | Cardano ADA | ISO 20022-aligned default where supportable (W-7) |
| `rail-hbar` | Hedera HBAR | ISO 20022-aligned default where supportable (W-7) |
| `rail-iota` | IOTA | ISO 20022-aligned default where supportable (W-7) |
| `rail-evm` | EVM chains (alloy) | W-9 |
| `rail-xmr` | Monero XMR | privacy rail by owner order — **not** ISO 20022; separate design, adapter order last (W-8) |
| `rail-circle` | Circle USDC + CCTP | institutional — **PUBLIC API** (W-11) |
| `rail-fednow` | FedNow | institutional — **FI-PARTNER** gated (W-12, Q-33) |
| `rail-swift` | SWIFT gpi | institutional — **BANK-PARTNER** gated (W-13) |

*Not crates, deliberately:* JPMorgan Kinexys (W-14) is a **watch item — no build** until an access path exists, and the BIS innovation track (W-15) is a **research track** — both live in the spec/register, not in code. A crate for either would claim support that does not exist.

*Wallet shape note (foundation M5-8, accepted design):* the 13 rail adapters stay **flat** root-workspace members with no aggregator crate — that matches the charter §2.3 independently-sequenced adapter order. Whether an aggregator crate is ever introduced is **deferred to the wallet wave**, not decided here.

### Custom services (`servers/`) — one binary per §5 custom build

| Crate | Register entry | Spec |
|---|---|---|
| `il-auth-service` | (bundle-level, S) | §2.0 single sign-in / OIDC broker |
| `il-mail-portal` | G-M1 | M-21/M-22 secure-message portal |
| `il-alias-service` | G-M2 | M-23 aliases (Interstitium Aliases) |
| `il-mail-jobs` | G-M3 | M-13/M-14/M-15 schedule / undo / snooze |
| `il-drive-service` | G-D1 | §2.2 Drive service (+ M2 ingest tool, Wave 2) |
| `il-photos-service` | G-D4 | D-9 Photos module |
| `il-vpn-control` | G-V1 | §2.6 control plane (+ E-11/E-12 business scope) |
| `il-dns-filter` | G-V2 | V-7 NetShield-class DNS filter (hickory-dns) |
| `il-docs-service` | G-X1 | §2.7 Docs (yrs CRDT) |
| `il-sheets-service` | G-X2 | X-6 Sheets + formula engine |
| `il-assistant-service` | G-A1 | A-1..A-7 Assistant (Interstitium Assistant) |
| `il-writer-service` | G-A2 | Writer in the composer (E-15 toggles) |
| `il-meet-service` | G-T1 | T-1..T-7 Meet (webrtc-rs + OpenMLS) |
| `il-wallet-service` | G-W1 | W-1..W-16 Wallet service over `il-wallet-core` + rails |
| `il-authenticator-service` | G-S3 | AU-2 encrypted sync store |
| `il-breach-watch` | G-S2 | Breach Watch (Dark Web Monitoring) |
| `il-account-protection` | G-S1 | Account Protection — **partial parity, labeled** |
| `il-org-service` | G-O1 | §2.9 E-1..E-17 org/enterprise plane |
| `il-fax-service` | G-F1 | §2.11 F-1..F-8 Interstitium Fax (partner-gated PSTN fax gateway, Q-39) |
| `il-telephony-service` | G-CM1 | §2.12 CM-1..CM-10/CM-22..CM-24/CM-30 Interstitium Phone telephony core (partner-gated PSTN/DID legs) |
| `il-messaging-service` | G-CM2 | §2.12 CM-11..CM-15 Interstitium Phone messaging + business SMS/MMS (partner-gated carrier SMS, Q-40) |
| `il-receptionist-service` | G-CM3 | §2.12 CM-7/CM-18..CM-21 Interstitium Phone AI receptionist + call intelligence (on `il-assistant-core`) |

*Off-the-shelf components are not crates here:* Stalwart, Vaultwarden, Garage, Boringtun/wireguard-rs, hickory-dns (as the DNS base), Sozu/Pingora-class proxy, and rustic are configured, not forked — see `configs/`. Sync client G-D2 and mobile G-D3 are not separate server crates: G-D2 builds on `il-sync-core` in Wave 5, G-D3 on `il-sync-core` + `il-mobile-ffi` in Wave 4.

### Clients (`clients/`)

| Path | Mapping |
|---|---|
| `clients/web` (`il-web-client`) | G-C1 unified web client (Rust → WASM) |
| `clients/mobile-ffi` (`il-mobile-ffi`) | UniFFI bindings over all domain cores (charter §3.2 pick) |
| `clients/android/`, `clients/ios/` | Native Kotlin/Swift shells — placeholder dirs; shells start in Wave 4 |

**Pass mobile exception (charter §3.1):** Interstitium Pass is served by the official Bitwarden clients against our Vaultwarden — there is no custom Pass client crate, by design.

## What Wave 1 did NOT do here

See the Wave 1 completion report accompanying this delivery: no code beyond stubs, no dependency selection inside crates, no git init, no cargo build run on this tree, no hickory-dns/Sozu/rustic config drafts (this task's config scope was the four named components), no P920 contact. *(The fix-fleet addendum below, 2026-10-22, supersedes parts of this list: internal dependency edges are now encoded, and the three config drafts are delivered.)*

## Fix-fleet addendum (2026-10-22) — retro-role-audit fixes, Wave-1 scaffold standard

Applied under Mode 05 (Architecture) + Mode 02 (Audit) against `retro-role-audit-20261022.md`. Everything below is at the **same declared Wave-1 scaffold standard** as the rest of the tree: placeholder manifest + doc-comment stub, `<ANGLE-BRACKET>` placeholders only, no real secrets, no active public binds. **No compilation was verified — there is no Rust toolchain on the authoring VM.**

### Register coverage — 27/27 (M2-1, M2-2)

All 27 spec §5 register entries are now scaffolded, folded, or deliberately crate-less:

| Disposition | Count | Entries |
|---|---|---|
| Dedicated crate in the tree | 23 | G-C1, G-M1, G-M2, G-M3, G-D1, G-D4, G-D5 (`il-drive-e2ee` core), G-V1, G-V2, G-X1, G-X2, G-S1, G-S2, G-S3, G-A1, G-A2, G-T1, G-W1, G-O1, **G-F1, G-CM1, G-CM2, G-CM3 (new)** |
| Folded into another crate, disposition stated | 2 | G-D2, G-D3 (→ `il-sync-core` / `il-mobile-ffi`) |
| Correctly no crate (residual / spike, stated) | 2 | G-V3 (residual), G-V4 (spike inside G-V1) |
| **Total** | **27** | plus the bundle-level `il-auth-service` (not a register entry) |

**Naming choice for the four new servers** (BRANDING.md §1 product table → tree pattern `il-<domain>-service`): G-F1 Interstitium Fax → `il-fax-service`; G-CM1 Interstitium Phone telephony core → `il-telephony-service`; G-CM2 Interstitium Phone messaging/SMS → `il-messaging-service`; G-CM3 Interstitium Phone AI receptionist → `il-receptionist-service`. The three Phone builds keep distinct crate names because they are three distinct §5 builds of one product.

> **⚠ G-C2 unregistered upstream — needs a spec §5 decision (M5-2, OWNER-GATED).** Spec §2.3 row C-7 assigns a custom ICS-feed publisher "inside G-C2", but G-C2 appears in neither the spec §3 ledger, nor the §5 register, nor this foundation. No crate was invented for it. Disposition: register G-C2 in spec §5, or fold C-7's publisher into G-C1/G-D1 text — an owner/spec decision, flagged here and in the fix log.

### Dependency architecture — encoded edges (M5-1)

The stated dependency architecture is now encoded as **path-only, workspace-internal edges**: internal library crates are defined once in the root `[workspace.dependencies]` and members reference them with `name.workspace = true`. No external crates were chosen. Exact edge set (**69 edges**):

- `il-photos-core` → `il-drive-core`
- `il-drive-e2ee` → `il-crypto`, `il-sync-core`
- `il-drive-service` → `il-drive-core`, `il-sync-core`, `il-crypto`, `il-drive-e2ee`
- `il-photos-service` → `il-photos-core`, `il-drive-core`
- `il-wallet-core` → `il-iso20022`, `il-crypto`
- every `rail-*` (all 13: btc, xrp, xlm, xdc, algo, ada, hbar, iota, evm, xmr, circle, fednow, swift) → `il-iso20022`
- `il-wallet-service` → `il-wallet-core` + all 13 `rail-*`
- `il-docs-service` → `il-docs-core`; `il-sheets-service` → `il-docs-core`
- `il-mail-portal` → `il-mail-core`; `il-alias-service` → `il-mail-core`; `il-mail-jobs` → `il-mail-core`
- `il-vpn-control` → `il-vpn-core`
- `il-meet-service` → `il-meet-core`
- `il-assistant-service` → `il-assistant-core`; `il-writer-service` → `il-assistant-core`
- `il-authenticator-service` → `il-authenticator-core`
- `il-receptionist-service` → `il-assistant-core` (G-CM3 dialog service runs on G-A1's runtime, per spec §5)
- `il-mobile-ffi` → all domain cores: `il-mail-core`, `il-drive-core`, `il-photos-core`, `il-vpn-core`, `il-meet-core`, `il-assistant-core`, `il-authenticator-core`, `il-wallet-core`, `il-docs-core`, `il-drive-e2ee`
- `il-web-client` → the same 10 domain cores (the unified client presents all products, G-C1)

`il-fax-service` and the two other new Phone servers carry no internal edges yet: their spec plans name off-the-shelf/partner seams (Stalwart mail hooks, Garage, carrier adapters), not internal crates. `il-platform` is likewise not yet wired into any service — it is factored in with the first service implementation (M5-6), at which point its edges are added here.

### Naming rule (M5-4) — documented, not renamed

- Crates carry the `il-` prefix. **Exception:** wallet rail adapters are `rail-<protocol>` — rail names are factual protocol/network names (BRANDING.md §1), not brand borrowings.
- Server binaries are `il-<product>-service` **except where the register name is itself the product**: `il-mail-portal` (portal), `il-mail-jobs` (jobs), `il-dns-filter` (filter), `il-breach-watch` (watch), `il-account-protection` (protection). Those five keep their register names.
- Library crates are `il-<domain>-core` for per-domain cores; shared cores that are themselves the domain (`il-crypto`, `il-identity`, `il-iso20022`) carry no suffix, and `il-sync-core` / `il-platform` keep theirs. Clients are named by package (`il-web-client`, `il-mobile-ffi`), not by directory.

### Identity-plane boundary (M5-5)

Who owns what across the identity plane — frozen here, before any of these crates is implemented:

- **Identity record — owner: `il-identity` (core).** The one-account record: account identity, per-user quotas, and the device registry. Auth and org flows write through it; every service reads identity from it. No service keeps its own copy of the account record.
- **Session record — owner: `il-identity`; lifecycle driven by `il-auth-service`.** Session/device records live in `il-identity`. `il-auth-service` creates, refreshes, and revokes sessions at sign-in/sign-out and on policy events; revocation is a write back to `il-identity`, so all services see one session truth.
- **Token issuance — owner: `il-auth-service` (sole issuer).** OIDC/OAuth tokens and API tokens are minted only by `il-auth-service`. For SAML flows, `il-org-service` validates the IdP assertion and hands the authenticated principal to `il-auth-service`, which mints the session and tokens — the org service never issues tokens directly.
- **Policy decision — owner: `il-org-service` (policy decision point).** Org policies (enforced 2FA, enterprise policy, SAML/SCIM provisioning data, private vs non-private user model under the org key) are decided and stored in `il-org-service` (G-O1). `il-auth-service` holds the *hooks* that ask for a decision at sign-in; it does not author policy.
- **Policy enforcement points:** (1) `il-auth-service` at sign-in and token issuance (2FA, policy hooks); (2) each custom service at its own API, validating tokens and org-policy claims on every request; (3) `il-account-protection` (G-S1) consumes auth events and can force step-up/revocation through `il-auth-service`. Enforcement is never delegated to clients.
- **Audit feed — owner: `il-org-service`.** The append-only activity/audit log and its SIEM (CEF/JSON) export live in `il-org-service`. `il-auth-service` and org-plane flows emit events to it; services emit security-relevant events to it. It is a feed, not a back-channel: audit consumers never write identity, session, or policy state.
- **Authenticator boundary — separate by design (Q-21).** `il-authenticator-core`/`il-authenticator-service` keep TOTP secrets under their **own key domain**, never the vault's and never the identity plane's. The authenticator sync store holds no account session and issues no tokens; a 2FA *check* at sign-in is performed by `il-auth-service`, which never sees the stored TOTP secrets.

### Conventions frozen by this fix fleet

- **Server stub pattern (M2-4):** every server binary's `main` prints `<name>: not implemented (Wave 1 scaffold)` to **stderr** and exits with code **2**. A stub can therefore never read as healthy to a smoke test or health check that keys on exit 0.
- **Description convention (M2-5):** the `src/lib.rs` / `src/main.rs` doc comment is the **canonical** purpose text. The manifest `description` is a one-line tagline (≤ ~90 chars) only, and is never edited independently of the doc comment.
- **Workspace inheritance (M2-6):** `version` / `edition` / `license` live in root `[workspace.package]`; every member uses `version.workspace = true` / `edition.workspace = true` / `license.workspace = true`. Root `[workspace.lints]` is present (empty for now) as the home of the shared lint policy.
- **Toolchain (M2-3):** `rust-toolchain.toml` pins channel `stable` (components rustfmt + clippy, profile minimal). The root manifest carries `exclude = ["crates/wallet-rails"]` beside the member globs, because that directory has no manifest of its own.
- **First action on the P920 (M2-3, queued — the P920 is mid-migration; do not touch it for this):** run `cargo metadata` and `cargo check --workspace` in this tree, confirm the member-glob + exclude edge loads the full 52-package workspace, and **record the result in this README**. Compile verification is queued there and only there.
- **Format/lint scaffolds (M2-8 down payment):** minimal `rustfmt.toml` + `clippy.toml` exist at the root. Tests and CI remain **backlog (Info)** — they become a real requirement when the first implementation wave lands, not before.
