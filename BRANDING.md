# BRANDING.md — Interstitium Labs branding for the clone program

**Authority:** program charter §4 (retroactive branding — owner order 2026-10-22 00:31 EDT; rebrand doctrine 2026-10-16). This file is the working reference for builders; the charter remains the governing text. Where they differ, the charter wins.

**The rule in one line:** every clone, client surface, config, and artifact of this program carries **Interstitium Labs** branding from the start; third-party marks appear only inside internal audit/mapping documents (the spec's parity tables), never in product names, UI strings, icons, or copy. A build that surfaces a third-party mark to a user **fails verification** (charter §1.1 step 4, §4.3).

## 1. Umbrella naming (charter §2.1 — canonical product names)

Umbrella brand: **Interstitium Labs**. Products are named **Interstitium + plain function word**:

| Product name (ship this) | Reference capability set (internal mapping only) | Core |
|---|---|---|
| Interstitium Mail | Proton Mail | Stalwart + G-M1/G-M2/G-M3 |
| Interstitium Drive | Proton Drive | Garage + G-D1 |
| Interstitium Photos | Proton Drive Photos | G-D4 |
| Interstitium Calendar | Proton Calendar | Stalwart |
| Interstitium Contacts | Proton Contacts | Stalwart |
| Interstitium Pass | Proton Pass | Vaultwarden |
| Interstitium Authenticator | Proton Authenticator | G-S3 |
| Interstitium VPN | Proton VPN | Boringtun/wireguard-rs + G-V1/G-V2 |
| Interstitium Meet | Proton Meet | G-T1 |
| Interstitium Docs | Proton Docs | G-X1 |
| Interstitium Sheets | Proton Sheets | G-X2 |
| Interstitium Assistant | Proton Lumo | G-A1 |
| Interstitium Writer | Proton Scribe | G-A2 |
| Interstitium Aliases | SimpleLogin / hide-my-email | G-M2 |
| Interstitium Fax | RingCentral cloud fax (owner extension — no Proton equivalent) | G-F1 |
| Interstitium Phone | RingCentral startup-tier / RingEX scope (owner extension — no Proton equivalent) | G-CM1/G-CM2/G-CM3 |
| Interstitium Wallet | Proton Wallet (extended far beyond the reference — charter §2.3) | G-W1 |
| Breach Watch *(feature, not an app)* | Dark Web Monitoring | G-S2 |
| Account Protection *(feature, labeled partial)* | Proton Sentinel | G-S1 (partial) |
| Import tools | Easy Switch | spec §4 tooling |

**Editions:** **Interstitium Labs** (personal/family — Visionary-equivalent capability) and **Interstitium Labs Enterprise** (the org-plane edition, charter §2.2). The reference tier names are capability labels for internal documents only — they are never our product names, in UI, or in copy (charter §4.2).

**Code naming:** crates use the neutral `il-` prefix (`il-mail-core`, `il-drive-service`, …) per the monorepo README. User-visible strings use the full product names above. Rail adapter crates (`rail-xrp`, `rail-fednow`, …) name open protocols/networks — factual protocol names, not brand borrowings.

## 2. Wordmark & logo usage notes

- **Wordmark (text form, current standard):** `Interstitium Labs` — capital I, capital L, spelled in full. Product lockups are `Interstitium <Function>` (e.g. `Interstitium Mail`). Edition lockup: `Interstitium Labs Enterprise`.
- **Logo — source of truth (owner order 2026-10-22 00:57 EDT — *"under interstitium labs branding and logo"*):** the program uses the estate's **existing canonical Interstitium Labs logo** — the same mark live on interstitiumlabs.dev. No new logo is designed for this program, and no substitute or look-alike mark is drawn.
  - **Master (vector):** `~/workspace/apex-audit/docs/favicon.svg` — the gold-triangle / orbital-rings mark on the dark rounded square, `aria-label="Interstitium Labs"`; it is the flagship site's served icon (referenced by `docs/index.html`, injected by `docs/_worker.js`).
  - **Raster derivatives:** `~/workspace/apex-audit/docs/assets/il-icon-144.png` · `~/workspace/apex-audit/docs/assets/il-icon-192.png` · `~/workspace/apex-audit/docs/assets/il-icon-288.png`.
  - **Brand styling:** `~/workspace/apex-audit/docs/assets/il-brand.css`.
  - **Use:** every product surface carries the mark — app icons (derived from the master at the sizes each platform requires, at build time), splash/auth screens, web headers, fax cover pages (G-F1 templates are Interstitium-branded per spec F-4), and store listings. *(Correction to this file's Wave 1 text: it previously stated no logo artwork exists. That was written before the estate asset check; the canonical assets above predate the program and govern.)*
- **Prohibited in any shipped/public surface:** the word "Proton" and all Proton product names; Proton's iconography, color identity, or trade dress; reference tier names used as product names; comparative-by-brand copy ("a Proton replacement"). Parity is described factually ("full-featured encrypted mail").
- **Allowed internally:** reference names inside audit/mapping documents (spec, dossiers, this program's internal notes) where naming the reference is what makes the audit checkable — always with the standing disclaimer that the work is original and unaffiliated.
- **Store/distribution surfaces** (when they come, owner-gated per charter §7): listings, screenshots, and privacy labels use the §1 names and the canonical logo above.

## 3. Retroactive sweep list (charter §4.3)

The sweep renames working titles ("Proton replacement", "Visionary clone", "self-host stack") to the §1 product names in program artifacts and estate surfaces, confines reference names to audit/mapping contexts, and keeps redirects on any renamed public slug. **This list records paths only — per the Wave 1 task, nothing on a live surface was edited tonight.** The sweep itself executes as a Wave 1 work item on top of this list and re-runs at every wave boundary.

### 3.1 Program artifacts (rename/verify at sweep)

| Path | Why it's on the list |
|---|---|
| `~/workspace/goals/self-hosting-transition/GOAL.md` | Goal description frames the program in generic "self-hosted stack" terms; sweep aligns program references to the Interstitium Labs names |
| `~/workspace/goals/self-hosting-transition/files/VISIONARY-EQUIVALENT-STACK-SPEC.md` | The spec — internal audit document: reference names stay in parity tables by design (§2 rule above); sweep verifies no product-name usage leaks outside mapping contexts, and the file's own title/branding references follow the charter |
| `~/workspace/goals/self-hosting-transition/files/INTERSTITIUM-RUST-CLONE-PROGRAM.md` | The charter — same treatment: program artifacts carry the brand; reference names confined to mappings |
| `~/workspace/goals/self-hosting-transition/files/clone-foundation/` (this tree) | Born branded (charter §4.1); sweep re-verifies at each wave boundary, incl. `configs/` |
| `~/workspace/goals/self-hosting-transition/files/pc-inventory/`, `…/raid-migrate/`, `…/raid-reconcile/` | Pre-charter working folders for the same transition — sweep checks for working-title references to the program |

### 3.2 Estate surfaces (list now, edit only in the sweep — never ad hoc)

| Path / surface | Note |
|---|---|
| `~/workspace/apex-audit/docs/` (flagship site source, interstitiumlabs.dev) | Bounded search found at least one page referencing Proton (`docs/account/credentials/index.html`); full enumeration of site pages mentioning the clone/self-host programs is a sweep task — **not performed in Wave 1**, and no site file was edited |
| `~/workspace/ai-infrastructure.md` | References Proton/self-hosting (bounded search hit) — sweep verifies whether it names these programs under a working title |
| `~/workspace/noah-agent-platform.md`, `~/workspace/noah-everywhere-architecture.md` | Estate architecture docs with Proton references — same verify-at-sweep treatment |
| `~/workspace/p920-evacuation-20261020.md` | Migration working doc referencing the Proton exit — sweep decides rename vs. historical-record retention |
| `~/workspace/payments-setup.md` | Bounded-search hit for Proton references — verify at sweep |
| `~/workspace/proton-termination-20261020/blueprint/06-vpn.md` | Found by the completed full-workspace grep after the bounded pass — a Proton-exit blueprint that references the Visionary-equivalent program; verify at sweep (historical-record vs. working-title call) |

### 3.3 Explicitly out of the sweep

- **Memory and daily logs** (`~/MEMORY.md`, `~/memory/*.md`) are historical records of what the owner ordered and what happened; they keep factual reference names and are never rewritten for branding.
- **Historical migration records** (Wave 0 export logs, Bridge records) — same: records, not branding surfaces.

## 4. Build-time check (for later waves)

Per charter §4.3(3): any build whose user-visible strings contain a third-party mark fails Wave verification with the same severity as a broken feature. When client builds start (Waves 3–4), this check runs as a string scan over shipped bundles/resources against the prohibited list in §2 above.
