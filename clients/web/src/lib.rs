//! `il-web-client` — the ONE desktop web app of the unified suite
//! (owner directive 2026-11-15 15:46 + 15:48 EST; spec G-C1).
//!
//! The client plane is exactly two surfaces — this web app and the one
//! mobile app — over one identity and one module registry. This crate is
//! the web app's core logic (Rust, compiled to WASM for the browser shell
//! in the G-C1 build-out): it owns the shell's navigation model, the
//! sign-in client, and each module's API client, so the rendering layer
//! stays a thin view over tested logic.
//!
//! Implemented (Wave 2 + Wave 1b slice, 2026-11-15):
//! - **Shell** — module navigation rendered from the canonical registry in
//!   `il-platform::modules` (the same registry the mobile app uses), Web
//!   surface.
//! - **Identity client** — register / login / session / revoke against
//!   `il-auth-service`: the web app's one sign-in.
//! - **Pass module** — the web app's first module (it subsumes the Wave 1b
//!   web-vault slice): a full client of `il-pass-service` (register, login,
//!   vault + item CRUD, sync) that works with EITHER a Pass-native session
//!   or the suite session from the identity sign-in, decrypting everything
//!   client-side via `il-pass-core`.
//!
//! - **Pass screen-layer logic (2026-11-17)** — [`PassModule`]: the
//!   stateful module over [`PassModuleClient`] wiring the Pass screens to
//!   Proton import (P-14), the vault health view (P-9), single-item
//!   sharing (P-7, see [`seal_item_for_share`] for the wrap scheme), and
//!   passkey items (P-3, storage-level via the ordinary add path).
//! - **Calendar module (C-11, lane L-139)** — [`CalendarModuleClient`]:
//!   a client of `il-calendar-service` (calendars, events,
//!   occurrence ranges) plus the client-side view models the spec row
//!   names: agenda / day / week / month views, ISO 8601 week numbers,
//!   and range-scoped event search. The `calendar` entry already
//!   exists in the canonical `il-platform` module registry, so the
//!   shell navigation carries it with no registry change. As built
//!   by L-139 this layer stopped at client + view-model; the HTML
//!   rendering layer over those view models is the L-151 bullet
//!   below.
//! - **Drive module + C-9 attachment experience (lane L-150)** —
//!   [`DriveModuleClient`]: a client of `il-drive-service` (node
//!   listing / metadata, file upload, blob download), and the
//!   calendar client's minimal write path (create / whole-event
//!   replace carrying attachments, with the service's `If-Match`
//!   ETag discipline). Together they implement the C-9 client
//!   experience the calendar service's own docs name as its
//!   remainder: pick a file in Drive → upload its bytes → attach it
//!   to an event → open it back. The pinned reference semantics:
//!   an attachment's `reference` is the Drive **blob ref** — a
//!   single URL-safe path segment CHOSEN BY THIS CLIENT at upload
//!   time (`att-<32 hex chars>`, 128 random bits from
//!   `il_crypto::generate_key`) and registered verbatim on the file
//!   node (`POST /api/v1/files {blob_ref, size_bytes}`) BEFORE the
//!   bytes are PUT (`PUT /api/v1/blobs/{ref}` — the service refuses
//!   a PUT for an unregistered ref with `404 blob_not_registered`
//!   and a size mismatch with `422 blob_size_mismatch`, so
//!   register-first is the service's actual order, not a choice).
//!   The calendar service stores that string verbatim and never
//!   resolves it; resolving it is THIS layer's job (see
//!   [`DriveModuleClient::open_attachment`]). Content types are
//!   attachment-carried data (the core's `FMTTYPE` equivalent):
//!   Drive nodes store no content type, so the type declared at
//!   upload/pick time rides the attachment record itself, and an
//!   open returns it from there. NOT built here, named so it is
//!   never rounded up: the rendered UI (HTML/WASM shell — C-11's
//!   remainder, built by lane L-151, see the next bullet), Drive
//!   trash / versions / share
//!   links / ACL management (the service has them; this client
//!   exposes only the pick/upload/metadata/download slice the
//!   attachment experience needs), and the mobile clients
//!   (README-only shells, out of scope).
//!
//! - **C-11 rendering layer (lane L-151)** — [`render`]: pure-Rust
//!   renderers turning the L-139 view models into semantic HTML
//!   strings — the shell navigation (from [`WebShell::navigation`]),
//!   calendar agenda / day / week / month views (the month view is a
//!   real 7-column grid carrying each row's ISO week number from the
//!   view model), and calendar search results. Rendering is a pure
//!   function of the view model: byte-identical for identical input,
//!   pinned by snapshot tests. ESCAPING RULE: every interpolated
//!   string goes through the one escaper owned by the render module
//!   ([`render::escape_html`]: `& < > " '`), in text and attribute
//!   values alike; the only other interpolations are integers and
//!   self-formatted date/time strings. (`il-docs-core`'s escaper was
//!   surveyed first: it is a private `fn`, not reachable from this
//!   crate, and does not escape `'`, so the escaper here is
//!   hand-rolled.) STAGE-2 OUTCOME (WASM binding, verified
//!   2026-11-18): the `wasm32-unknown-unknown` target installed via
//!   `rustup target add` (exit 0), and
//!   `cargo build -p il-web-client --target wasm32-unknown-unknown`
//!   exits 0, producing `il_web_client.wasm` with ONE
//!   `#[wasm_bindgen]` export, `wasm::render_calendar_agenda_json`,
//!   delegating to the stage-1 agenda renderer — wasm-bindgen ONLY,
//!   no web-sys. Two transitive feature gates had to be opened from
//!   this crate's target-gated manifest section to get there
//!   (getrandom's `js` feature and uuid's `js` feature; both crates
//!   already in Cargo.lock at their locked versions — the lock delta
//!   is dependency edges only, no new packages, no version changes).
//!
//! - **Pass rendering layer + browser host page (lane L-R2,
//!   2026-11-26)** — [`render`] gains the Pass renderers in the
//!   L-151 style (same module, same single escaper): the vault list
//!   view and the item detail view (P-4's rendering remainder,
//!   incl. the share screens' list/detail surface — the DOM share
//!   *flow* wiring remains outstanding, see below) and the
//!   health-report dashboard view (P-9's "dashboard rendering
//!   outstanding" remainder). Pass has no L-139-style view-model
//!   layer in this client, so the renderers consume the core types
//!   the client already exposes (`VaultRecord` + caller-decrypted
//!   name, the decrypted `Item` view, `HealthReport`) via the
//!   zero-logic [`render::PassVaultEntry`] grouping; a dedicated
//!   Pass view-model layer remains outstanding, named here so it is
//!   never rounded up. Item detail renders under a secret-masking
//!   discipline: passwords, TOTP secrets, card codes, SSH private
//!   keys and passkey key material are NEVER interpolated — masked
//!   set/not-set markers only, card numbers last-four only. The
//!   `wasm` module gains four exports beside the calendar one
//!   (shell navigation + the three Pass JSON exports, whose logic
//!   lives in [`json_render`] so native tests cover it); the full
//!   export set is [`WASM_EXPORTS`]. The browser host page now
//!   exists at `clients/web/host/index.html` (in this crate, beside
//!   `src/`): a single self-contained page, no external assets,
//!   that loads the wasm-bindgen output placed beside it at
//!   packaging time, mounts the shell navigation, and renders the
//!   Calendar and Pass containers through the exports. It has NOT
//!   been exercised in a real browser in this lane — its contract
//!   is pinned by test instead: every export name the page calls
//!   exists in [`WASM_EXPORTS`] and in the wasm module's source,
//!   and each delegates to a natively test-covered renderer.
//!
//! - **Autofill core (P-4 slice, driver run 2026-11-27)** —
//!   [`autofill`]: the origin-matching + fill-decision policy every
//!   Prism shell shares (exact-host fill; subdomain fills only with
//!   confirmation; scheme downgrades and broader-page requests
//!   refused typed; a locked vault yields no candidates and no
//!   payload), plus the browser extension's Manifest V3 template
//!   (minimal gesture-driven permissions). The extension runtime
//!   wiring, the native desktop/mobile shells and OS autofill
//!   providers remain unbuilt (W6) — see the module docs.
//!
//! - **Pass screen layer completion (W2, driver run 2026-11-28)**
//!   — [`render`] gains the remaining vault screens: the item edit
//!   form (secret fields NEVER pre-filled — empty inputs carrying
//!   only a set/not-set status; passkey items render no form, with
//!   the reason stated), the password generator screen (the caller
//!   generates via `il_pass_core::generate_password` /
//!   `generate_passphrase`; the fresh candidate is the one value
//!   rendered in full, escaped, by design), and the import screens
//!   (the export form wired by the shell to
//!   [`PassModule::import_proton`] and the W1/P-14 endpoint, plus
//!   the reconciliation report screen rendering the core
//!   [`ImportReport`] exactly, FAILED verdict included). Four new
//!   wasm exports carry them (see [`WASM_EXPORTS`]); the host page
//!   mounts all of them. The screens are renderers + forms: the
//!   shell's submit/fetch wiring that posts an edited item or an
//!   export through the module remains shell work, named here.
//!
//! - **Drive file list renderer (W6 slice, driver run
//!   2026-12-03)** — [`render::render_drive_node_list`] renders the
//!   Drive module's node list (folder/file kind, escaped name,
//!   registered file size, modified date; blob references never
//!   rendered), carried by the `render_drive_node_list_json` wasm
//!   export through [`json_render`] and mounted by the host page's
//!   Drive panel in its empty state. Live Drive data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Contacts list renderer (W6 slice, driver run
//!   2026-12-04)** — [`render::render_contact_list`] renders the
//!   Contacts module's contact list (escaped display name,
//!   org/title when present, typed email/phone values, group
//!   labels; photo references never rendered), carried by the
//!   `render_contact_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Contacts
//!   panel in its empty state. Live Contacts data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Photos timeline list renderer (W6 slice, driver run
//!   2026-12-04)** — [`render::render_photo_list`] renders the
//!   Photos module's photo list (escaped filename, mime type,
//!   pixel dimensions when both are known, effective date —
//!   capture time when known, else import time; Drive blob
//!   references never rendered), carried by the
//!   `render_photo_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Photos
//!   panel in its empty state. Live Photos data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Docs document list renderer (W6 slice, driver run
//!   2026-12-04)** — [`render::render_doc_list`] renders the
//!   Docs module's document list (escaped title, block count,
//!   revision, caller access when reported, last-modified
//!   date; Drive node references never rendered), carried by the
//!   `render_doc_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Docs
//!   panel in its empty state. Live Docs data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Sheets workbook list renderer (W6 slice, driver run
//!   2026-12-05)** — [`render::render_workbook_list`] renders the
//!   Sheets module's workbook list (escaped title, sheet count
//!   and escaped sheet names, caller access when reported,
//!   last-modified date; cell values are content, never list
//!   data), carried by the `render_workbook_list_json` wasm
//!   export through [`json_render`] and mounted by the host
//!   page's Sheets panel in its empty state. Live Sheets data
//!   wiring in the host page remains the named remainder below.
//!
//! - **Aliases list renderer (W6 slice, driver run
//!   2026-12-05)** — [`render::render_alias_list`] renders the
//!   Aliases module's alias list (escaped alias address, kind,
//!   state, label when present, escaped forwarding target,
//!   forward count, last-modified date), carried by the
//!   `render_alias_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Aliases
//!   panel in its empty state. Live Aliases data wiring in the
//!   host page remains the named remainder below.
//!
//! - **VPN network list renderer (W6 slice, driver run
//!   2026-12-05)** — [`render::render_vpn_network_list`] renders
//!   the VPN module's network list (escaped name, server
//!   address and subnet when present, listen port when
//!   present, DNS addresses, peer count, created date; the
//!   server public key is key material for config distribution,
//!   never list data), carried by the
//!   `render_vpn_network_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's VPN
//!   panel in its empty state. Live VPN data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Wallet account list renderer (W6 slice, driver run
//!   2026-12-05)** — [`render::render_wallet_account_list`]
//!   renders the Wallet module's account list (escaped account
//!   id, each asset's formatted balance as the wallet service's
//!   `account_json` reports it; the raw scaled balances are the
//!   ledger's internal representation, never list data),
//!   carried by the `render_wallet_account_list_json` wasm
//!   export through [`json_render`] and mounted by the host
//!   page's Wallet panel in its empty state. Live Wallet data
//!   wiring in the host page remains the named remainder below.
//!
//! - **Meet meeting list renderer (W6 slice, driver run
//!   2026-12-06)** — [`render::render_meet_meeting_list`]
//!   renders the Meet module's meeting list (escaped title,
//!   lifecycle state, scheduled start/end, room id when the
//!   meeting is bound to a room, waiting-room / locked /
//!   password-protected markers when set; the service view
//!   carries only `has_password` — password material never
//!   exists service-side beyond its hash, and neither enters
//!   this view), carried by the `render_meet_meeting_list_json`
//!   wasm export through [`json_render`] and mounted by the
//!   host page's Meet panel in its empty state. Live Meet data
//!   wiring in the host page remains the named remainder below.
//!
//! - **Authenticator device list renderer (W6 slice, driver run
//!   2026-12-06)** — [`render::render_authenticator_device_list`]
//!   renders the Authenticator module's synced-device list
//!   (escaped device name, enrolled date/time, last-sync
//!   date/time when the device has synced, revoked marker only
//!   when set; the account identity behind the device records
//!   never enters the service's public device view and never
//!   enters this view — no TOTP secret, store blob, or key
//!   material exists in the device list shape at all), carried
//!   by the `render_authenticator_device_list_json` wasm export
//!   through [`json_render`] and mounted by the host page's
//!   Authenticator panel in its empty state. Live Authenticator
//!   data wiring in the host page remains the named remainder
//!   below.
//!
//! - **Mail message list renderer (W6 slice, driver run
//!   2026-12-06)** — [`render::render_mail_message_list`]
//!   renders the Mail module's message list (escaped sender,
//!   recipients, and subject, message date/time, unread and
//!   starred markers only when set, attachment count only when
//!   the message carries attachments; message bodies are
//!   content, never list data, and attachment blob references
//!   never enter the view), carried by the
//!   `render_mail_message_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Mail panel
//!   in its empty state. Live Mail data wiring in the host
//!   page remains the named remainder below.
//!
//! - **Messaging conversation list renderer (W6 slice, driver
//!   run 2026-12-07)** —
//!   [`render::render_messaging_conversation_list`] renders
//!   the Messaging module's conversation list (escaped local
//!   DID, remote party, and message count; tenant identity is
//!   tenancy data, never list data, and message bodies are
//!   content, never list data), carried by the
//!   `render_messaging_conversation_list_json` wasm export
//!   through [`json_render`] and mounted by the host page's
//!   Messaging panel in its empty state. Live Messaging data
//!   wiring in the host page remains the named remainder
//!   below.
//!
//! - **Org list renderer (W6 slice, driver run 2026-12-07)** —
//!   [`render::render_org_list`] renders the Org module's
//!   organization list (escaped name, active member count,
//!   created date; the owner account is account identity,
//!   never list data), carried by the
//!   `render_org_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Org
//!   panel in its empty state. Live Org data wiring landed
//!   2026-12-11 (the [`live`] module + the host page's
//!   `prismLoadLiveOrg`, verified against the real
//!   il-org-service); live wiring for the other panels
//!   remains the named remainder below.
//!
//! - **Assistant conversation list renderer (W6 slice, driver
//!   run 2026-12-07)** —
//!   [`render::render_assistant_conversation_list`] renders
//!   the Assistant module's conversation list (escaped title
//!   or untitled marker, session mode, message count,
//!   last-updated date; the owner account is account identity,
//!   never list data, and message bodies are content, never
//!   list data), carried by the
//!   `render_assistant_conversation_list_json` wasm export
//!   through [`json_render`] and mounted by the host page's
//!   Assistant panel in its empty state. Live Assistant data
//!   wiring in the host page remains the named remainder
//!   below.
//!
//! - **Phone number list renderer (W6 slice, driver run
//!   2026-12-07)** —
//!   [`render::render_phone_number_list`] renders the Phone
//!   module's number list (escaped DID, kind, carrier, CNAM
//!   when present, rate center when present, fax-capable
//!   marker only when set, E911 status; the tenant identity
//!   and assignee are tenancy/identity data, never list data,
//!   the attestation profile is carrier bookkeeping, and no
//!   dispatchable E911 address exists in the service's number
//!   JSON at all), carried by the
//!   `render_phone_number_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Phone
//!   panel in its empty state. Live Phone data wiring in the
//!   host page remains the named remainder below.
//!
//! - **Receptionist attendant list renderer (W6 slice, driver
//!   run 2026-12-08)** —
//!   [`render::render_receptionist_attendant_list`] renders
//!   the Receptionist module's attendant list (escaped name,
//!   entry DID, scheduled-hours marker only when the
//!   attendant is bound to an hours schedule, created
//!   date/time; the tenant identity is tenancy data, never
//!   list data, the root menu and fallback action are
//!   attendant configuration, never list data, and the hours
//!   schedule id itself is configuration, carried only as
//!   its presence), carried by the
//!   `render_receptionist_attendant_list_json` wasm export
//!   through [`json_render`] and mounted by the host page's
//!   Receptionist panel in its empty state. Live Receptionist
//!   data wiring in the host page remains the named remainder
//!   below.
//!
//! - **Writer transcription job list renderer (W6 slice, driver
//!   run 2026-12-09)** —
//!   [`render::render_writer_job_list`] renders the Writer
//!   module's transcription job list (escaped source kind,
//!   language preference, lifecycle state, diarization marker
//!   only when set, created date/time; the job owner is account
//!   identity, never list data, the source blob reference is a
//!   storage reference, never list data, and transcript content
//!   is content, never list data), carried by the
//!   `render_writer_job_list_json` wasm export through
//!   [`json_render`] and mounted by the host page's Writer
//!   panel in its empty state. Live Writer data wiring in the
//!   host page remains the named remainder below. The Writer
//!   service's transcription engine is the NotWired seam —
//!   no engine is claimed by this renderer.
//!
//! Not in this slice, named so it is never rounded up: live data
//! wiring inside the host page (fetch + client-side decrypt +
//! re-render against running services — the page renders the
//! exports' empty states on load), the DOM share UI flow for P-7
//! (share create/open screens driving [`PassModule::create_share`]
//! / [`PassModule::open_share`] — the renderers above are the list
//! and detail surface those screens will mount into), the browser
//! WebAuthn ceremony for P-3, a dedicated Pass view-model layer,
//! and the remaining modules' HTML renderers and clients (Drive,
//! Contacts, VPN, Docs, Sheets, Meet,
//! Assistant, Authenticator, Phone, Voicemail,
//! Fax, Receptionist, Admin, Account), which land module by module
//! with their backend waves (see UNIFIED-APP.md).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_identity::{IdentityEnrollment, SuiteKeys};
use il_pass_core::import::ImportReport;
use il_pass_core::{
    AccountKeys, Enrollment, HealthReport, Item, ItemData, StoredItem, VaultKey, VaultRecord,
};
use il_platform::modules::{modules_for_surface, SuiteModule, Surface};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;

#[derive(Debug, thiserror::Error)]
pub enum WebClientError {
    #[error("service answered HTTP {0}: {1}")]
    Http(u16, String),
    #[error("transport failed: {0}")]
    Transport(String),
    #[error("malformed service response: {0}")]
    Malformed(String),
    #[error("pass core error: {0}")]
    Pass(#[from] il_pass_core::PassError),
    #[error("crypto error: {0}")]
    Crypto(#[from] il_crypto::CryptoError),
    #[error("import error: {0}")]
    Import(#[from] il_pass_core::import::ImportError),
    /// Client-side state problem (vault/item not in the synced cache, a
    /// malformed share key, …) — never a server or crypto failure.
    #[error("client state error: {0}")]
    State(String),
    /// An attachment `reference` that does not resolve to any file in
    /// the caller's visible Drive tree (C-9 open path, lane L-150):
    /// the open fails with this typed error instead of returning
    /// fabricated bytes or an empty success.
    #[error("attachment reference does not resolve in Drive: {0}")]
    UnresolvedReference(String),
}

pub type Result<T> = std::result::Result<T, WebClientError>;

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

/// The web app shell: navigation + surface identity.
pub struct WebShell;

impl WebShell {
    /// Modules shown in the web app's navigation, in registry order.
    pub fn navigation() -> Vec<&'static SuiteModule> {
        modules_for_surface(Surface::Web)
    }

    /// The surface this client implements.
    pub fn surface() -> Surface {
        Surface::Web
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP client (std::net; the WASM build swaps this transport for
// fetch behind the same API)
// ---------------------------------------------------------------------------

fn http(
    base: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    http_with_headers(base, method, path, token, body, &[])
}

/// [`http`] with extra request headers (the calendar replace path's
/// `If-Match`, lane L-150).
fn http_with_headers(
    base: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Value)> {
    let body_str = body.map(|b| b.to_string());
    http_bytes(
        base,
        method,
        path,
        token,
        extra_headers,
        body_str.as_deref().map(|s| s.as_bytes()),
        "application/json",
    )
}

/// A request with a RAW byte body (the Drive blob PUT, lane L-150);
/// the response is still the service's JSON envelope.
fn http_raw(
    base: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    bytes: &[u8],
) -> Result<(u16, Value)> {
    http_bytes(base, method, path, token, &[], Some(bytes), "application/octet-stream")
}

fn http_bytes(
    base: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    content_type: &str,
) -> Result<(u16, Value)> {
    let rest = base
        .strip_prefix("http://")
        .ok_or_else(|| WebClientError::Transport(format!("unsupported base URL {base}")))?;
    let host = rest.split('/').next().unwrap_or(rest);
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    let mut stream = TcpStream::connect(host)
        .map_err(|e| WebClientError::Transport(e.to_string()))?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| WebClientError::Transport(e.to_string()))?;
    stream
        .write_all(body_bytes)
        .map_err(|e| WebClientError::Transport(e.to_string()))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| WebClientError::Transport(e.to_string()))?;
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| WebClientError::Malformed("no status line".into()))?;
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = if body_text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body_text)
            .map_err(|_| WebClientError::Malformed(format!("non-JSON body: {body_text}")))?
    };
    if status >= 400 {
        let message = value["error"].as_str().unwrap_or("error").to_string();
        return Err(WebClientError::Http(status, message));
    }
    Ok((status, value))
}

// ---------------------------------------------------------------------------
// Identity client — the web app's one sign-in (il-auth-service)
// ---------------------------------------------------------------------------

pub struct IdentityClient {
    base: String,
}

impl IdentityClient {
    pub fn new(base: impl Into<String>) -> IdentityClient {
        IdentityClient { base: base.into() }
    }

    pub fn health(&self) -> Result<Value> {
        Ok(http(&self.base, "GET", "/health", None, None)?.1)
    }

    /// Register the suite identity. Returns the identity id.
    pub fn register(
        &self,
        email: &str,
        display_name: &str,
        enrollment: &IdentityEnrollment,
    ) -> Result<String> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/identities/register",
            None,
            Some(&json!({
                "email": email,
                "display_name": display_name,
                "enrollment": enrollment,
            })),
        )?;
        body["identity_id"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| WebClientError::Malformed("register response has no identity_id".into()))
    }

    /// Log in with the identity auth token derived by `il-identity`.
    /// Returns the raw login payload (session token + unlock material).
    pub fn login(&self, email: &str, keys: &SuiteKeys) -> Result<Value> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/identities/login",
            None,
            Some(&json!({
                "email": email,
                "auth_token": keys.identity_auth_token_b64(),
                "device_label": "Interstitium Web App",
                "device_platform": "web",
            })),
        )?;
        Ok(body)
    }

    pub fn session_info(&self, session_token: &str) -> Result<Value> {
        Ok(http(&self.base, "GET", "/api/v1/session", Some(session_token), None)?.1)
    }

    pub fn revoke(&self, session_token: &str) -> Result<()> {
        http(&self.base, "POST", "/api/v1/session/revoke", Some(session_token), None)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pass module client — the web app's first module (il-pass-service)
// ---------------------------------------------------------------------------

pub struct PassModuleClient {
    base: String,
}

impl PassModuleClient {
    pub fn new(base: impl Into<String>) -> PassModuleClient {
        PassModuleClient { base: base.into() }
    }

    pub fn health(&self) -> Result<Value> {
        Ok(http(&self.base, "GET", "/health", None, None)?.1)
    }

    /// Register the Pass account, linked to the suite identity.
    pub fn register(
        &self,
        email: &str,
        enrollment: &Enrollment,
        identity_id: Option<&str>,
    ) -> Result<String> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/accounts/register",
            None,
            Some(&json!({
                "email": email,
                "enrollment": enrollment,
                "identity_id": identity_id,
            })),
        )?;
        body["account_id"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| WebClientError::Malformed("register response has no account_id".into()))
    }

    /// Pass-native login (standalone Pass accounts). Suite accounts sign in
    /// through [`IdentityClient`] and present that session here instead.
    pub fn login(&self, email: &str, keys: &AccountKeys) -> Result<Value> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/accounts/login",
            None,
            Some(&json!({
                "email": email,
                "auth_token": keys.auth_token_b64(),
            })),
        )?;
        Ok(body)
    }

    pub fn create_vault(&self, session_token: &str, record: &VaultRecord) -> Result<()> {
        http(
            &self.base,
            "POST",
            "/api/v1/vaults",
            Some(session_token),
            Some(&serde_json::to_value(record).unwrap()),
        )?;
        Ok(())
    }

    pub fn list_vaults(&self, session_token: &str) -> Result<Vec<VaultRecord>> {
        let (_, body) = http(&self.base, "GET", "/api/v1/vaults", Some(session_token), None)?;
        serde_json::from_value(body)
            .map_err(|e| WebClientError::Malformed(e.to_string()))
    }

    pub fn create_item(
        &self,
        session_token: &str,
        vault_id: &str,
        item: &StoredItem,
    ) -> Result<()> {
        http(
            &self.base,
            "POST",
            &format!("/api/v1/vaults/{vault_id}/items"),
            Some(session_token),
            Some(&serde_json::to_value(item).unwrap()),
        )?;
        Ok(())
    }

    /// Full sync: the account's vaults + items (ciphertext; decrypt with
    /// `il-pass-core` keys client-side).
    pub fn sync(&self, session_token: &str) -> Result<(Vec<VaultRecord>, Vec<StoredItem>)> {
        let (_, body) = http(&self.base, "GET", "/api/v1/sync", Some(session_token), None)?;
        let vaults = serde_json::from_value(body["vaults"].clone())
            .map_err(|e| WebClientError::Malformed(e.to_string()))?;
        let items = serde_json::from_value(body["items"].clone())
            .map_err(|e| WebClientError::Malformed(e.to_string()))?;
        Ok((vaults, items))
    }

    /// POST a Proton import bundle (P-14) built client-side by
    /// [`PassModule::import_proton`]: new vault records + items already
    /// encrypted under their vault keys + the reconciliation report. The
    /// raw Proton export never reaches the server. Returns the server's
    /// copy of the report.
    pub fn import_bundle(
        &self,
        session_token: &str,
        vaults: &[VaultRecord],
        items: &[StoredItem],
        report: &ImportReport,
    ) -> Result<ImportReport> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/import",
            Some(session_token),
            Some(&json!({ "vaults": vaults, "items": items, "report": report })),
        )?;
        serde_json::from_value(body)
            .map_err(|e| WebClientError::Malformed(e.to_string()))
    }

    /// Create a single-item share (P-7): the server stores `wrapped_blob`
    /// opaquely and returns the share capability token. See
    /// [`PassModule::create_share`] for how the blob is produced.
    pub fn create_share(
        &self,
        session_token: &str,
        item_id: &str,
        wrapped_blob: &str,
        expires_at: i64,
        max_views: u32,
    ) -> Result<String> {
        let (_, body) = http(
            &self.base,
            "POST",
            "/api/v1/shares",
            Some(session_token),
            Some(&json!({
                "item_id": item_id,
                "wrapped_blob": wrapped_blob,
                "expires_at": expires_at,
                "max_views": max_views,
            })),
        )?;
        body["token"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| WebClientError::Malformed("share response has no token".into()))
    }

    /// Fetch a share by token. UNAUTHENTICATED by design (the token is the
    /// capability); each successful fetch consumes one view server-side.
    pub fn fetch_share(&self, token: &str) -> Result<FetchedShare> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/shares/{token}"),
            None,
            None,
        )?;
        FetchedShare::from_json(&body)
    }

    /// Recipient path for a share: fetch by token (no session needed) and
    /// decrypt the wrapped blob with the share key the sharer conveyed
    /// out-of-band alongside the token. A wrong key fails the AEAD open.
    pub fn open_share(&self, token: &str, share_key_b64: &str) -> Result<ItemData> {
        let fetched = self.fetch_share(token)?;
        let key_bytes = B64
            .decode(share_key_b64)
            .map_err(|_| WebClientError::State("share key is not valid base64".into()))?;
        let share_key: [u8; il_crypto::KEY_LEN] = key_bytes
            .try_into()
            .map_err(|_| WebClientError::State("share key must be 32 bytes".into()))?;
        open_sealed_item(&fetched.wrapped_blob, &share_key)
    }
}

/// A share as fetched from `GET /api/v1/shares/{token}`: the opaque
/// wrapped blob plus its expiry/view bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedShare {
    pub item_id: String,
    pub wrapped_blob: String,
    pub expires_at: i64,
    pub max_views: u32,
    pub views_remaining: u32,
}

impl FetchedShare {
    fn from_json(body: &Value) -> Result<FetchedShare> {
        let malformed = |field: &str| WebClientError::Malformed(format!("share response missing {field}"));
        Ok(FetchedShare {
            item_id: body["item_id"].as_str().ok_or_else(|| malformed("item_id"))?.to_string(),
            wrapped_blob: body["wrapped_blob"]
                .as_str()
                .ok_or_else(|| malformed("wrapped_blob"))?
                .to_string(),
            expires_at: body["expires_at"].as_i64().ok_or_else(|| malformed("expires_at"))?,
            max_views: body["max_views"].as_u64().ok_or_else(|| malformed("max_views"))? as u32,
            views_remaining: body["views_remaining"]
                .as_u64()
                .ok_or_else(|| malformed("views_remaining"))? as u32,
        })
    }
}

// ---------------------------------------------------------------------------
// Share sealing (P-7) — the exact wrap scheme
// ---------------------------------------------------------------------------

/// AEAD additional data for share blobs. Distinct from every vault AAD in
/// `il-pass-core`, so a share blob can never be replayed as a vault item
/// (or vice versa).
pub const SHARE_AAD: &[u8] = b"interstitium-pass/share/v1";

/// Seal an item's plaintext for sharing.
///
/// # Scheme (against the real key hierarchy)
///
/// Items are encrypted directly under their vault's single vault key
/// (master → account key → vault key → item ciphertexts; there are NO
/// per-item keys in `il-pass-core`), so there is no per-item key to wrap.
/// Instead the creating client, which holds the vault key:
///
/// 1. decrypts the item to its plaintext `ItemData` JSON client-side,
/// 2. draws a fresh random 32-byte share key (`il_crypto::generate_key`),
/// 3. re-encrypts that plaintext under the share key with [`SHARE_AAD`]
///    (AES-256-GCM, `il_crypto::aead_encrypt`), base64-encodes the
///    ciphertext, and sends THAT as the share's `wrapped_blob`.
///
/// The server stores the blob opaquely and never sees the share key, the
/// vault key, or the plaintext. The sharer conveys `(token, share_key)`
/// to the recipient out-of-band; the recipient fetches the blob with the
/// token alone and opens it with [`open_sealed_item`]. No new
/// `il-pass-core` helper was needed: `il-crypto`'s AEAD + key generation
/// are already public and already dependencies of this crate.
pub fn seal_item_for_share(data: &ItemData, share_key: &[u8; il_crypto::KEY_LEN]) -> Result<String> {
    let plaintext = serde_json::to_vec(data)
        .map_err(|e| WebClientError::Malformed(e.to_string()))?;
    Ok(B64.encode(il_crypto::aead_encrypt(share_key, &plaintext, SHARE_AAD)))
}

/// Open a blob produced by [`seal_item_for_share`] with the share key.
/// Fails on a wrong key or any tampering (AES-256-GCM authentication).
pub fn open_sealed_item(wrapped_blob_b64: &str, share_key: &[u8; il_crypto::KEY_LEN]) -> Result<ItemData> {
    let blob = B64
        .decode(wrapped_blob_b64)
        .map_err(|_| WebClientError::State("wrapped_blob is not valid base64".into()))?;
    let plaintext = il_crypto::aead_decrypt(share_key, &blob, SHARE_AAD)?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| WebClientError::Malformed(e.to_string()))
}

/// What [`PassModule::create_share`] hands back: the server-issued share
/// token AND the share key. Both halves must reach the recipient (the key
/// out-of-band); the token alone decrypts nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedShare {
    pub token: String,
    /// Base64 (standard) encoding of the fresh 32-byte share key.
    pub share_key_b64: String,
    pub item_id: String,
    pub expires_at: i64,
}

// ---------------------------------------------------------------------------
// PassModule — the Pass screen-layer logic (Wave 2 wiring, 2026-11-17)
// ---------------------------------------------------------------------------

/// The stateful Pass module the web app's screens bind to: a
/// [`PassModuleClient`] plus the session token and the unlocked
/// [`AccountKeys`], with the account's vaults/items cached from the last
/// [`PassModule::sync`] and each vault opened under its vault key. All
/// decryption, import conversion, health analysis, and share sealing
/// happen here, client-side; the client above only moves ciphertext.
pub struct PassModule {
    client: PassModuleClient,
    session_token: String,
    keys: AccountKeys,
    vaults: Vec<VaultRecord>,
    items: Vec<StoredItem>,
    vault_keys: HashMap<String, VaultKey>,
}

impl PassModule {
    pub fn new(client: PassModuleClient, session_token: impl Into<String>, keys: AccountKeys) -> PassModule {
        PassModule {
            client,
            session_token: session_token.into(),
            keys,
            vaults: Vec::new(),
            items: Vec::new(),
            vault_keys: HashMap::new(),
        }
    }

    /// Refresh the cache from the server and open every vault.
    pub fn sync(&mut self) -> Result<()> {
        let (vaults, items) = self.client.sync(&self.session_token)?;
        let mut vault_keys = HashMap::with_capacity(vaults.len());
        for record in &vaults {
            vault_keys.insert(record.id.clone(), self.keys.open_vault(record)?);
        }
        self.vaults = vaults;
        self.items = items;
        self.vault_keys = vault_keys;
        Ok(())
    }

    /// The synced vault records (ciphertext metadata only).
    pub fn vaults(&self) -> &[VaultRecord] {
        &self.vaults
    }

    /// The synced stored items (ciphertext only), including trashed ones.
    pub fn items(&self) -> &[StoredItem] {
        &self.items
    }

    fn vault_key(&self, vault_id: &str) -> Result<&VaultKey> {
        self.vault_keys.get(vault_id).ok_or_else(|| {
            WebClientError::State(format!(
                "vault {vault_id} is not in the synced cache; call sync() first"
            ))
        })
    }

    /// Decrypt every live (non-trashed) cached item into the
    /// [`Item`] view (payload + metadata).
    pub fn decrypt_items(&self) -> Result<Vec<Item>> {
        let mut out = Vec::new();
        for stored in self.items.iter().filter(|i| i.deleted_at.is_none()) {
            out.push(self.vault_key(&stored.vault_id)?.decrypt_item_full(stored)?);
        }
        Ok(out)
    }

    /// Encrypt `data` under its vault's key, store it via the service,
    /// and add it to the cache.
    pub fn add_item(&mut self, vault_id: &str, data: &ItemData) -> Result<StoredItem> {
        let stored = self.vault_key(vault_id)?.encrypt_item(data)?;
        self.client.create_item(&self.session_token, vault_id, &stored)?;
        self.items.push(stored.clone());
        Ok(stored)
    }

    /// Add a passkey item (P-3) through the ordinary add path: builds the
    /// [`ItemData::Passkey`] payload via `il_pass_core::passkey::new_item`
    /// and stores it vault-encrypted like any other item. Storage-level
    /// only — no WebAuthn ceremony happens in the client core; the
    /// credential material is opaque bytes inside the encrypted payload.
    #[allow(clippy::too_many_arguments)]
    pub fn add_passkey(
        &mut self,
        vault_id: &str,
        name: &str,
        rp_id: &str,
        user_handle: &[u8],
        credential_id: &[u8],
        public_key_cose: &[u8],
        private_key: &[u8],
        sign_count: u32,
    ) -> Result<StoredItem> {
        let data = il_pass_core::passkey::new_item(
            name,
            rp_id,
            user_handle,
            credential_id,
            public_key_cose,
            private_key,
            sign_count,
        );
        self.add_item(vault_id, &data)
    }

    /// Vault health view (P-9): decrypt the cached live items via the
    /// ordinary decrypt path and run `il_pass_core::health_report` as of
    /// `now_unix` (caller-supplied so screens/tests are reproducible).
    /// The returned report carries per-rule counts + affected item ids
    /// only — no password material (the core report carries none).
    pub fn health(&self, now_unix: i64) -> Result<HealthReport> {
        let items = self.decrypt_items()?;
        Ok(il_pass_core::health_report(&items, now_unix))
    }

    /// Import a Proton Pass export (P-14).
    ///
    /// The export is parsed and converted client-side by
    /// `il_pass_core::import::parse_proton_export`; an encrypted export
    /// or a non-reconciling report errors BEFORE any transport call (the
    /// parse is the first thing this method does — not even the cache
    /// sync runs before it). Converted items are encrypted under their
    /// target vault keys client-side — vaults are reused by *decrypted
    /// name* against the synced cache, and a parsed vault with no match
    /// is created fresh — and only the ciphertext bundle
    /// (`{ vaults, items, report }`) is POSTed to `/api/v1/import`. The
    /// raw export never leaves the client. Returns the server's report.
    pub fn import_proton(&mut self, export_json: &str) -> Result<ImportReport> {
        // Parse + reconcile FIRST: any error here precedes all transport.
        let parsed = il_pass_core::import::parse_proton_export(export_json.as_bytes())?;
        if !parsed.report.reconciles() {
            return Err(WebClientError::State(format!(
                "import report does not reconcile: seen {} != imported {} + skipped {}",
                parsed.report.items_seen, parsed.report.items_imported, parsed.report.items_skipped
            )));
        }
        self.sync()?;

        // Resolve each parsed vault to an opened target vault: reuse by
        // decrypted name, else create (record goes in the bundle).
        let mut bundle_vaults: Vec<VaultRecord> = Vec::new();
        let mut bundle_items: Vec<StoredItem> = Vec::new();
        let mut new_vault_keys: HashMap<String, VaultKey> = HashMap::new();
        for parsed_vault in &parsed.vaults {
            let mut target_id: Option<String> = None;
            for record in &self.vaults {
                if let Ok(key) = self.vault_key(&record.id) {
                    if key.decrypt_name(record).ok().as_deref() == Some(parsed_vault.name.as_str()) {
                        target_id = Some(record.id.clone());
                        break;
                    }
                }
            }
            let encrypted = match &target_id {
                Some(id) => il_pass_core::import::encrypt_parsed_vault(
                    parsed_vault,
                    self.vault_key(id)?,
                )?,
                None => {
                    let (record, vault_key) = self.keys.create_vault(&parsed_vault.name)?;
                    target_id = Some(record.id.clone());
                    let encrypted = il_pass_core::import::encrypt_parsed_vault(
                        parsed_vault,
                        &vault_key,
                    )?;
                    bundle_vaults.push(record);
                    new_vault_keys.insert(target_id.clone().unwrap(), vault_key);
                    encrypted
                }
            };
            bundle_items.extend(encrypted);
        }

        let server_report = self.client.import_bundle(
            &self.session_token,
            &bundle_vaults,
            &bundle_items,
            &parsed.report,
        )?;
        if server_report != parsed.report {
            return Err(WebClientError::Malformed(
                "server import report differs from the client report".into(),
            ));
        }
        // Fold the import into the cache so screens see it without a
        // second sync.
        for record in bundle_vaults {
            if let Some(key) = new_vault_keys.remove(&record.id) {
                self.vault_keys.insert(record.id.clone(), key);
            }
            self.vaults.push(record);
        }
        self.items.extend(bundle_items);
        Ok(server_report)
    }

    /// Create a share (P-7) for a cached item. See [`seal_item_for_share`]
    /// for the exact wrap scheme: the item's plaintext is re-encrypted
    /// under a fresh random share key client-side and that ciphertext is
    /// the `wrapped_blob` the server stores. `now` is caller-supplied;
    /// the share expires at `now + ttl_secs`. Returns the token + share
    /// key (both halves go to the recipient; the key out-of-band).
    pub fn create_share(
        &self,
        item_id: &str,
        ttl_secs: i64,
        max_views: u32,
        now: i64,
    ) -> Result<CreatedShare> {
        let stored = self
            .items
            .iter()
            .find(|i| i.id == item_id && i.deleted_at.is_none())
            .ok_or_else(|| {
                WebClientError::State(format!(
                    "item {item_id} is not in the synced cache; call sync() first"
                ))
            })?;
        let data = self.vault_key(&stored.vault_id)?.decrypt_item(stored)?;
        let share_key = il_crypto::generate_key();
        let wrapped_blob = seal_item_for_share(&data, &share_key)?;
        let expires_at = now + ttl_secs;
        let token = self.client.create_share(
            &self.session_token,
            item_id,
            &wrapped_blob,
            expires_at,
            max_views,
        )?;
        Ok(CreatedShare {
            token,
            share_key_b64: B64.encode(&*share_key),
            item_id: item_id.to_string(),
            expires_at,
        })
    }

    /// Open a share as its recipient: fetch by token (unauthenticated)
    /// and decrypt with the out-of-band share key. Works on any module
    /// instance — no vault access is involved.
    pub fn open_share(&self, token: &str, share_key_b64: &str) -> Result<ItemData> {
        self.client.open_share(token, share_key_b64)
    }
}

// ---------------------------------------------------------------------------
// Calendar module client + view models (C-11, lane L-139)
// ---------------------------------------------------------------------------
//
// The C-11 web-client half: search, agenda/day/week/month views and
// ISO week numbers over `il-calendar-service`'s JSON API. (The row's
// protocol-client half — Apple/Google calendar apps — is served by
// the service's CalDAV surface, lanes L-126..L-137; nothing of it is
// rebuilt here.)
//
// Service survey (what the client rides, and exactly what it returns):
// - `GET /api/v1/calendars` → `{calendars: [calendar view]}`: the
//   caller's own + shared-with-them calendars only. A calendar view is
//   the core `Calendar` (`id`, `owner`, `name`, `color`, `timezone`)
//   plus the service-level `visibility` label and the caller's
//   `access` / `role`.
// - `GET /api/v1/calendars/{id}` → one calendar view. A calendar the
//   caller cannot see is indistinguishable from a nonexistent one:
//   both are `404` (the service's C-10 isolation rule).
// - `GET /api/v1/calendars/{id}/events` → `{events: [event view]}`:
//   the FULL stored events (masters, not occurrences) — core `Event`
//   fields (`title`, `start`, `end`, `all_day`, `timezone`,
//   `location`, `description`, `recurrence`, `exdates`, `reminders`,
//   `attendees`, `attachments`, `status`, stamps) plus `etag` and the
//   canonical `rrule` string.
// - `GET /api/v1/calendars/{id}/occurrences?start=&end=` →
//   `{calendar_id, start, end, occurrences: [{event_id, calendar_id,
//   title, start, end}]}`: occurrences materialized ONLY by the core's
//   `expand` over the half-open window `[start, end)`, sorted by
//   start. NOTE: an occurrence row carries NO `all_day`, `location`
//   or `description` — those live on the event master. The client
//   therefore JOINS occurrence rows with the event list by
//   `event_id` to enrich them; it never re-implements expansion.
// - The service exposes NO search endpoint (route table surveyed
//   lane L-139): search is client-side over a fetched occurrence set
//   — see [`CalendarModuleClient::search_occurrences`].
//
// Write + attachment survey (lane L-150, the C-9 client half):
// - `POST /api/v1/calendars/{id}/events` → `201` with the created
//   event view (plus `invitations` / `email_sent` bookkeeping the
//   client ignores). `PUT /api/v1/calendars/{id}/events/{eid}` →
//   `200` with the replaced event view. Both take the service's
//   `EventRequest` JSON: the WHOLE event every time (title, start,
//   end, all_day, timezone, location, description, `rrule`,
//   exdates, reminders as bare offset seconds or `{offset_seconds}`
//   objects, attendees as `{email, status}`, attachments, status).
//   There are no partial-update or attachment sub-resource
//   endpoints — the whole-event replace idiom is the only write
//   shape, for attachments exactly as for every other field.
// - Attachments (C-9 service half, lane L-134): an event view's
//   `attachments` is a list of core `Attachment` records
//   `{filename, content_type?, reference, size_bytes?}` — a
//   REFERENCE, never bytes. On a PUT the body's `attachments`
//   REPLACES the event's set, and an ABSENT field means an empty
//   set (the request field is a serde-defaulted `Vec`, verified in
//   the service source lane L-150 — the preserve-on-absent rule in
//   that request applies to `overrides`, NOT to attachments).
//   This client therefore always sends the complete attachments
//   array explicitly on every create/replace. An attachment with
//   an empty filename or reference is a typed `400
//   invalid_attachment` from the service.
// - ETag discipline: an event view's `etag` is the core's ETag
//   (a QUOTED sha256 hex string, e.g. `"\"abc…\""` — the quotes
//   are part of the value) computed over the event's canonical
//   form, attachments included. A PUT honors `If-Match`: when the
//   header is present it must equal the event's CURRENT etag
//   verbatim, or the service answers a typed `412` and changes
//   nothing. This client's replace always sends `If-Match` with
//   the etag of the event copy it based the draft on, so a
//   concurrent change surfaces as `Http(412, ..)` instead of a
//   silent overwrite.
// - Write ACL: create/replace require Editor+ on the calendar; a
//   Viewer grant's write attempt is the service's `403`, surfaced
//   as `WebClientError::Http(403, ..)` — never a silent success.
// - Whole-event fidelity: a replace built from a [`CalendarEvent`]
//   must not silently drop fields, so the view model carries every
//   field the replace writes (see [`CalendarEvent::to_draft`]).
//   The one deliberate exception is `overrides` (detached
//   single-occurrence edits): the client never sends the field,
//   and the service's rule for an absent `overrides` on a PUT is
//   PRESERVE — so a whole-event replace leaves the stored
//   overrides untouched, exactly as documented on the service's
//   `EventRequest`.
//
// Error mapping: every non-2xx service answer surfaces as
// [`WebClientError::Http`] with the service's status and message —
// in particular the indistinguishable `404` above arrives as
// `Http(404, ..)` and a missing/invalid session as `Http(401, ..)`.
// The client NEVER converts a refusal into fabricated empty data: an
// empty `calendars` / `occurrences` list is returned only when the
// service actually answered 200 with an empty list.
//
// Time model: all timestamps are unix seconds in UTC, exactly as the
// service and the core use them. A "day" in every view below is a UTC
// calendar day `[day_start, day_start + 86_400)`. A stored timezone
// name is carried on the view models as data; no zone conversion
// happens in this layer (the core's own posture).

/// Seconds in a UTC day; the view layer's day quantum.
pub const CAL_SECS_PER_DAY: i64 = 86_400;

/// One calendar as the service returns it (see the survey above).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarSummary {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub color: Option<String>,
    pub timezone: String,
    /// Service-level visibility label (`private` | `shared` |
    /// `public`); descriptive metadata — access is the ACL's, and is
    /// what `access` / `role` report.
    pub visibility: Option<String>,
    /// The caller's effective access on this calendar, as the
    /// service reports it (e.g. `owner` / `view` / `edit`).
    pub access: Option<String>,
    pub role: Option<String>,
}

impl CalendarSummary {
    fn from_json(body: &Value) -> Result<CalendarSummary> {
        let malformed =
            |field: &str| WebClientError::Malformed(format!("calendar response missing {field}"));
        Ok(CalendarSummary {
            id: body["id"].as_str().ok_or_else(|| malformed("id"))?.to_string(),
            owner: body["owner"].as_str().ok_or_else(|| malformed("owner"))?.to_string(),
            name: body["name"].as_str().ok_or_else(|| malformed("name"))?.to_string(),
            color: body["color"].as_str().map(|s| s.to_string()),
            timezone: body["timezone"]
                .as_str()
                .ok_or_else(|| malformed("timezone"))?
                .to_string(),
            visibility: body["visibility"].as_str().map(|s| s.to_string()),
            access: body["access"].as_str().map(|s| s.to_string()),
            role: body["role"].as_str().map(|s| s.to_string()),
        })
    }
}

/// One file attached to an event (C-9) — the client's mirror of
/// the calendar core's `Attachment`, in the exact JSON shape the
/// service's event views return and its create/replace requests
/// accept. A REFERENCE, never bytes: `reference` is the Drive blob
/// ref the upload returned (see the crate docs for the pinned
/// reference semantics); the bytes live in Drive and are fetched
/// through [`DriveModuleClient`]. `size_bytes` is the size AS
/// DECLARED by whoever attached it — the calendar service never
/// holds the bytes and never verifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarAttachment {
    pub filename: String,
    pub content_type: Option<String>,
    /// The Drive blob ref (verbatim, as the upload returned it).
    pub reference: String,
    pub size_bytes: Option<u64>,
}

impl CalendarAttachment {
    fn from_json(body: &Value) -> Result<CalendarAttachment> {
        let malformed = |field: &str| {
            WebClientError::Malformed(format!("attachment response missing {field}"))
        };
        Ok(CalendarAttachment {
            filename: body["filename"]
                .as_str()
                .ok_or_else(|| malformed("filename"))?
                .to_string(),
            content_type: body["content_type"].as_str().map(|s| s.to_string()),
            reference: body["reference"]
                .as_str()
                .ok_or_else(|| malformed("reference"))?
                .to_string(),
            size_bytes: body["size_bytes"].as_u64(),
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "filename": self.filename,
            "content_type": self.content_type,
            "reference": self.reference,
            "size_bytes": self.size_bytes,
        })
    }
}

/// One attendee on an event, as the service's event view returns
/// it: an email plus the core RSVP status string (`needs_action` |
/// `accepted` | `tentative` | `declined`). Carried on
/// [`CalendarEvent`] so a whole-event replace round-trips the
/// attendee set instead of dropping it (see
/// [`CalendarEvent::to_draft`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarAttendee {
    pub email: String,
    pub status: String,
}

/// One stored event (a series master) as the service's event view
/// returns it. This is the enrichment source for occurrences: the
/// occurrence rows themselves carry only id/title/start/end.
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarEvent {
    pub id: String,
    pub calendar_id: String,
    pub title: String,
    pub start: i64,
    pub end: i64,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    /// Canonical RRULE string when the event recurs, else `None`.
    pub rrule: Option<String>,
    /// EXDATE set: occurrence starts (unix seconds) removed from
    /// the recurrence set, as the service returns them.
    pub exdates: Vec<i64>,
    /// Reminder offsets in seconds (the core's
    /// `Reminder::offset_seconds`: fires that many seconds BEFORE
    /// the occurrence start; negative fires after).
    pub reminders: Vec<i64>,
    pub attendees: Vec<CalendarAttendee>,
    /// File attachments (C-9): reference-only records — see
    /// [`CalendarAttachment`]. Empty when the event has none (the
    /// service serde-defaults the field, so pre-C-9 events read
    /// back with an empty list).
    pub attachments: Vec<CalendarAttachment>,
    /// Core status string (`confirmed` | `tentative` | `cancelled`).
    pub status: String,
    pub etag: Option<String>,
}

impl CalendarEvent {
    fn from_json(body: &Value) -> Result<CalendarEvent> {
        let malformed =
            |field: &str| WebClientError::Malformed(format!("event response missing {field}"));
        let attachments = match body["attachments"].as_array() {
            Some(rows) => rows.iter().map(CalendarAttachment::from_json).collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let exdates = body["exdates"]
            .as_array()
            .map(|rows| rows.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default();
        // The view's reminders are core `Reminder` objects
        // (`{offset_seconds}`); a bare number is accepted too, the
        // same two shapes the service's write side accepts.
        let reminders = body["reminders"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|v| v["offset_seconds"].as_i64().or_else(|| v.as_i64()))
                    .collect()
            })
            .unwrap_or_default();
        let attendees = body["attendees"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(|v| {
                        v["email"].as_str().map(|email| CalendarAttendee {
                            email: email.to_string(),
                            status: v["status"]
                                .as_str()
                                .unwrap_or("needs_action")
                                .to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(CalendarEvent {
            id: body["id"].as_str().ok_or_else(|| malformed("id"))?.to_string(),
            calendar_id: body["calendar_id"]
                .as_str()
                .ok_or_else(|| malformed("calendar_id"))?
                .to_string(),
            title: body["title"].as_str().ok_or_else(|| malformed("title"))?.to_string(),
            start: body["start"].as_i64().ok_or_else(|| malformed("start"))?,
            end: body["end"].as_i64().ok_or_else(|| malformed("end"))?,
            all_day: body["all_day"].as_bool().unwrap_or(false),
            timezone: body["timezone"].as_str().unwrap_or("UTC").to_string(),
            location: body["location"].as_str().map(|s| s.to_string()),
            description: body["description"].as_str().map(|s| s.to_string()),
            rrule: body["rrule"].as_str().map(|s| s.to_string()),
            exdates,
            reminders,
            attendees,
            attachments,
            status: body["status"].as_str().unwrap_or("confirmed").to_string(),
            etag: body["etag"].as_str().map(|s| s.to_string()),
        })
    }

    /// The whole-event draft this event corresponds to: every field
    /// a create/replace writes, taken from this view, so replacing
    /// with the draft (e.g. after editing its attachment set)
    /// changes ONLY what the caller edited. The view's canonical
    /// `rrule` string stands in for the recurrence (the service's
    /// request takes the string form with precedence, and it parses
    /// back to the same rule). `overrides` are deliberately NOT
    /// part of the draft: the service preserves the stored set
    /// when a PUT omits the field, and this client always omits it.
    pub fn to_draft(&self) -> CalendarEventDraft {
        CalendarEventDraft {
            title: self.title.clone(),
            start: self.start,
            end: self.end,
            all_day: self.all_day,
            timezone: self.timezone.clone(),
            location: self.location.clone(),
            description: self.description.clone(),
            rrule: self.rrule.clone(),
            exdates: self.exdates.clone(),
            reminders: self.reminders.clone(),
            attendees: self.attendees.clone(),
            attachments: self.attachments.clone(),
            status: self.status.clone(),
        }
    }
}

/// The caller-supplied fields of a calendar event — the client's
/// draft for [`CalendarModuleClient::create_event`] /
/// [`CalendarModuleClient::replace_event`], mirroring the
/// service's whole-event `EventRequest` shape. Every field is sent
/// on every write, `attachments` included (an absent field would
/// mean an empty set to the service — see the module survey), and
/// `overrides` are never sent (the service preserves the stored
/// set on a PUT that omits them).
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarEventDraft {
    pub title: String,
    pub start: i64,
    pub end: i64,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    /// RRULE string when the event recurs, else `None`.
    pub rrule: Option<String>,
    pub exdates: Vec<i64>,
    /// Reminder offsets in seconds (before the occurrence start).
    pub reminders: Vec<i64>,
    pub attendees: Vec<CalendarAttendee>,
    pub attachments: Vec<CalendarAttachment>,
    /// Core status string (`confirmed` | `tentative` | `cancelled`).
    pub status: String,
}

impl CalendarEventDraft {
    /// A timed, confirmed event with no recurrence, reminders,
    /// attendees or attachments — the common case, customized by
    /// struct update.
    pub fn new(title: &str, start: i64, end: i64) -> CalendarEventDraft {
        CalendarEventDraft {
            title: title.to_string(),
            start,
            end,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
            rrule: None,
            exdates: Vec::new(),
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: "confirmed".to_string(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "title": self.title,
            "start": self.start,
            "end": self.end,
            "all_day": self.all_day,
            "timezone": self.timezone,
            "location": self.location,
            "description": self.description,
            "rrule": self.rrule,
            "exdates": self.exdates,
            "reminders": self.reminders,
            "attendees": self
                .attendees
                .iter()
                .map(|a| json!({ "email": a.email, "status": a.status }))
                .collect::<Vec<_>>(),
            "attachments": self
                .attachments
                .iter()
                .map(CalendarAttachment::to_json)
                .collect::<Vec<_>>(),
            "status": self.status,
        })
    }
}

/// One occurrence in a view: a row of the service's occurrence-range
/// response, enriched by joining its event master (by `event_id`)
/// from the event list. `all_day`, `location` and `description` come
/// from that join — the occurrence endpoint does not carry them. If
/// an occurrence's master is absent from the fetched event list
/// (which cannot happen against a consistent service snapshot), the
/// enrichment fields fall back to timed / `None` and the occurrence
/// itself is still shown: views never drop service occurrences.
#[derive(Debug, Clone, PartialEq)]
pub struct CalendarOccurrence {
    pub event_id: String,
    pub calendar_id: String,
    pub title: String,
    pub start: i64,
    pub end: i64,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
}

/// The typed client of `il-calendar-service`, riding the caller's
/// session token exactly as [`PassModuleClient`] rides it for Pass.
/// Reads + views are the C-11 slice (lane L-139); the minimal
/// event write path (create / whole-event replace carrying
/// attachments, plus the attach/detach helpers) is the C-9 client
/// half (lane L-150) — see the module survey above for the write
/// idiom and ETag discipline it follows.
pub struct CalendarModuleClient {
    base: String,
}

impl CalendarModuleClient {
    pub fn new(base: impl Into<String>) -> CalendarModuleClient {
        CalendarModuleClient { base: base.into() }
    }

    pub fn health(&self) -> Result<Value> {
        Ok(http(&self.base, "GET", "/health", None, None)?.1)
    }

    /// List the calendars visible to the session's identity (own +
    /// shared). An invisible calendar is simply absent — the service
    /// never confirms its existence here.
    pub fn list_calendars(&self, session_token: &str) -> Result<Vec<CalendarSummary>> {
        let (_, body) = http(&self.base, "GET", "/api/v1/calendars", Some(session_token), None)?;
        let rows = body["calendars"]
            .as_array()
            .ok_or_else(|| WebClientError::Malformed("calendars response has no array".into()))?;
        rows.iter().map(CalendarSummary::from_json).collect()
    }

    /// Fetch one calendar. A calendar the caller cannot see surfaces
    /// as `WebClientError::Http(404, ..)` — identical to a calendar
    /// that does not exist (the service's isolation rule); it is
    /// never masked as an empty or placeholder calendar.
    pub fn get_calendar(&self, session_token: &str, calendar_id: &str) -> Result<CalendarSummary> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/calendars/{calendar_id}"),
            Some(session_token),
            None,
        )?;
        CalendarSummary::from_json(&body)
    }

    /// List the calendar's stored events (series masters, full
    /// fields). Same 404-isolation mapping as [`Self::get_calendar`].
    pub fn list_events(&self, session_token: &str, calendar_id: &str) -> Result<Vec<CalendarEvent>> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/calendars/{calendar_id}/events"),
            Some(session_token),
            None,
        )?;
        let rows = body["events"]
            .as_array()
            .ok_or_else(|| WebClientError::Malformed("events response has no array".into()))?;
        rows.iter().map(CalendarEvent::from_json).collect()
    }

    /// Fetch one stored event (the full view, attachments
    /// included). Same 404-isolation mapping as
    /// [`Self::get_calendar`].
    pub fn get_event(
        &self,
        session_token: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<CalendarEvent> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
            Some(session_token),
            None,
        )?;
        CalendarEvent::from_json(&body)
    }

    /// Create an event from a whole-event draft (attachments
    /// included). Requires Editor+ on the calendar; a viewer's
    /// attempt surfaces as `WebClientError::Http(403, ..)`.
    /// Returns the created event as the service reports it (id and
    /// etag assigned).
    pub fn create_event(
        &self,
        session_token: &str,
        calendar_id: &str,
        draft: &CalendarEventDraft,
    ) -> Result<CalendarEvent> {
        let (_, body) = http(
            &self.base,
            "POST",
            &format!("/api/v1/calendars/{calendar_id}/events"),
            Some(session_token),
            Some(&draft.to_json()),
        )?;
        CalendarEvent::from_json(&body)
    }

    /// Replace an event with a whole-event draft — the service's
    /// only update idiom: the draft's attachments REPLACE the
    /// event's attachment set (send the complete set, always; this
    /// method does, by construction of [`CalendarEventDraft`]).
    ///
    /// ETag discipline: when `etag` is `Some` (the etag of the
    /// event copy the draft was based on — normally
    /// `event.etag`), it is sent verbatim as `If-Match`; if the
    /// event changed since, the service answers `412` and nothing
    /// is overwritten. `None` replaces unconditionally (the
    /// service's header-absent rule) — callers should pass the
    /// etag whenever they have one.
    pub fn replace_event(
        &self,
        session_token: &str,
        calendar_id: &str,
        event_id: &str,
        draft: &CalendarEventDraft,
        etag: Option<&str>,
    ) -> Result<CalendarEvent> {
        let headers: Vec<(&str, &str)> = match etag {
            Some(tag) => vec![("If-Match", tag)],
            None => Vec::new(),
        };
        let (_, body) = http_with_headers(
            &self.base,
            "PUT",
            &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
            Some(session_token),
            Some(&draft.to_json()),
            &headers,
        )?;
        CalendarEvent::from_json(&body)
    }

    /// Attach a Drive file to an event: the pure mapping
    /// [`attachment_for_file`] plus the attach flow below.
    pub fn attach_file(
        &self,
        session_token: &str,
        event: &CalendarEvent,
        file: &DriveFileSummary,
    ) -> Result<CalendarEvent> {
        self.attach_attachment(session_token, event, attachment_for_file(file))
    }

    /// The attach flow: read the event FRESH from the service (so
    /// the replace is based on its current state and etag, not on
    /// a possibly stale caller copy), append `attachment` to its
    /// attachment set, and whole-event replace it under
    /// `If-Match` with the fresh etag. `event` supplies the ids.
    /// Returns the event as replaced. A concurrent change between
    /// the read and the replace surfaces as `Http(412, ..)`.
    pub fn attach_attachment(
        &self,
        session_token: &str,
        event: &CalendarEvent,
        attachment: CalendarAttachment,
    ) -> Result<CalendarEvent> {
        let fresh = self.get_event(session_token, &event.calendar_id, &event.id)?;
        let mut draft = fresh.to_draft();
        draft.attachments.push(attachment);
        self.replace_event(
            session_token,
            &fresh.calendar_id,
            &fresh.id,
            &draft,
            fresh.etag.as_deref(),
        )
    }

    /// The detach flow: the mirror of [`Self::attach_attachment`]
    /// — read fresh, drop every attachment whose `reference`
    /// matches, whole-event replace under the fresh etag. Detach
    /// removes the event's REFERENCE only: the Drive file and its
    /// blob are untouched (pinned by test). Detaching a reference
    /// the event does not carry is a no-op: the fresh event is
    /// returned unchanged and no replace is issued.
    pub fn detach_attachment(
        &self,
        session_token: &str,
        event: &CalendarEvent,
        reference: &str,
    ) -> Result<CalendarEvent> {
        let fresh = self.get_event(session_token, &event.calendar_id, &event.id)?;
        if !fresh.attachments.iter().any(|a| a.reference == reference) {
            return Ok(fresh);
        }
        let mut draft = fresh.to_draft();
        draft.attachments.retain(|a| a.reference != reference);
        self.replace_event(
            session_token,
            &fresh.calendar_id,
            &fresh.id,
            &draft,
            fresh.etag.as_deref(),
        )
    }

    /// Fetch occurrences over the half-open window `[start, end)`
    /// (unix seconds) — the service's range endpoint, whose rows the
    /// core's `expand` alone materializes — joined with the event
    /// list for `all_day` / `location` / `description` / `timezone`.
    /// The returned set is EXACTLY the service's occurrence set for
    /// the window (same rows, re-sorted stably by `(start, event_id)`
    /// for deterministic views); nothing is added or dropped here.
    pub fn occurrences(
        &self,
        session_token: &str,
        calendar_id: &str,
        start: i64,
        end: i64,
    ) -> Result<Vec<CalendarOccurrence>> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/calendars/{calendar_id}/occurrences?start={start}&end={end}"),
            Some(session_token),
            None,
        )?;
        let rows = body["occurrences"]
            .as_array()
            .ok_or_else(|| WebClientError::Malformed("occurrences response has no array".into()))?;
        let events = self.list_events(session_token, calendar_id)?;
        let by_id: HashMap<&str, &CalendarEvent> =
            events.iter().map(|e| (e.id.as_str(), e)).collect();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let malformed = |field: &str| {
                WebClientError::Malformed(format!("occurrence response missing {field}"))
            };
            let event_id = row["event_id"]
                .as_str()
                .ok_or_else(|| malformed("event_id"))?
                .to_string();
            let master = by_id.get(event_id.as_str());
            out.push(CalendarOccurrence {
                event_id,
                calendar_id: row["calendar_id"].as_str().unwrap_or(calendar_id).to_string(),
                title: row["title"].as_str().ok_or_else(|| malformed("title"))?.to_string(),
                start: row["start"].as_i64().ok_or_else(|| malformed("start"))?,
                end: row["end"].as_i64().ok_or_else(|| malformed("end"))?,
                all_day: master.map(|e| e.all_day).unwrap_or(false),
                timezone: master.map(|e| e.timezone.clone()).unwrap_or_else(|| "UTC".into()),
                location: master.and_then(|e| e.location.clone()),
                description: master.and_then(|e| e.description.clone()),
            });
        }
        out.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.event_id.cmp(&b.event_id)));
        Ok(out)
    }

    /// Client-side event search — the service has no search endpoint.
    ///
    /// SCOPE RULE (honest, and load-bearing): the search runs over
    /// the occurrences the service returns for the EXPLICIT
    /// caller-supplied half-open range `[range_start, range_end)`,
    /// so a result is complete FOR THAT RANGE ONLY. The range is a
    /// required parameter of this method precisely so no caller can
    /// mistake it for a parameterless "search everything": a
    /// matching event whose occurrences all fall outside the range
    /// is absent from the result, by design and by test.
    ///
    /// MATCH RULE: the query is trimmed; an empty query matches
    /// nothing. Otherwise an occurrence matches when the query is a
    /// substring of its event's `title`, `description` or `location`
    /// (absent fields never match), compared case-insensitively via
    /// Unicode lowercase (`str::to_lowercase` on both sides). A
    /// recurring event is found through its occurrences: each
    /// matching occurrence in the range is a result row.
    pub fn search_occurrences(
        &self,
        session_token: &str,
        calendar_id: &str,
        query: &str,
        range_start: i64,
        range_end: i64,
    ) -> Result<Vec<CalendarOccurrence>> {
        let fetched = self.occurrences(session_token, calendar_id, range_start, range_end)?;
        Ok(search_in_occurrences(&fetched, query))
    }

    /// Agenda view over `[range_start, range_end)`: the range's
    /// occurrences, chronological, grouped by UTC day.
    pub fn agenda_view(
        &self,
        session_token: &str,
        calendar_id: &str,
        range_start: i64,
        range_end: i64,
    ) -> Result<AgendaView> {
        let occs = self.occurrences(session_token, calendar_id, range_start, range_end)?;
        Ok(agenda_from_occurrences(occs, range_start, range_end))
    }

    /// Day view for the UTC day containing `day_start` (normalized
    /// down to that day's UTC midnight).
    pub fn day_view(
        &self,
        session_token: &str,
        calendar_id: &str,
        day_start: i64,
    ) -> Result<DayView> {
        let day = day_floor(day_start);
        let occs = self.occurrences(session_token, calendar_id, day, day + CAL_SECS_PER_DAY)?;
        Ok(day_from_occurrences(occs, day))
    }

    /// Week view for the week containing `any_day`: the Monday-first
    /// week (see [`week_view_from_occurrences`]).
    pub fn week_view(
        &self,
        session_token: &str,
        calendar_id: &str,
        any_day: i64,
    ) -> Result<WeekView> {
        let monday = week_monday(any_day);
        let occs =
            self.occurrences(session_token, calendar_id, monday, monday + 7 * CAL_SECS_PER_DAY)?;
        Ok(week_view_from_occurrences(occs, monday))
    }

    /// Month view for the month containing `any_day` (see
    /// [`month_view_from_occurrences`] for the grid rule).
    pub fn month_view(
        &self,
        session_token: &str,
        calendar_id: &str,
        any_day: i64,
    ) -> Result<MonthView> {
        let (grid_start, grid_end, year, month) = month_grid(any_day);
        let occs = self.occurrences(session_token, calendar_id, grid_start, grid_end)?;
        Ok(month_view_from_occurrences(occs, grid_start, grid_end, year, month))
    }
}

// ---------------------------------------------------------------------------
// Drive module client + the C-9 open path (lane L-150)
// ---------------------------------------------------------------------------
//
// Service survey (il-drive-service, surveyed lane L-150):
// - `GET /health` → the platform health JSON.
// - `GET /api/v1/children` (root) and
//   `GET /api/v1/nodes/{id}/children` → a BARE JSON array of node
//   views (not wrapped in an object). A node view is the core
//   `Node` (`id`, `owner_id`, `parent`, `kind`, `name`, `trashed`,
//   `created_at`, `modified_at`) plus `effective_role`. `kind` is
//   tagged: `{"type": "folder"}` or `{"type": "file",
//   "size_bytes": N, "blob_ref": "..."}`. The root listing is
//   scoped to nodes the caller holds a role on; a folder's
//   children require Viewer+ on the folder (invisible = `404`).
// - `GET /api/v1/nodes/{id}` → one node view; invisible = `404`.
// - `POST /api/v1/files` `{name, parent_id?, size_bytes,
//   blob_ref}` → `201` node view. The `blob_ref` is CHOSEN BY THE
//   CLIENT (a single URL-safe path segment; empty or
//   slash-carrying refs are a typed `400 invalid_blob_ref`).
// - `PUT /api/v1/blobs/{ref}` (RAW request body, opaque bytes) →
//   `201 {blob_ref, size_bytes, complete, version}`. The ref must
//   already be registered by a file node the caller may write:
//   unregistered → `404 blob_not_registered`; byte count != the
//   registered `size_bytes` → `422 blob_size_mismatch`. Hence the
//   upload order in [`DriveModuleClient::upload_file`]:
//   register the file node FIRST, then PUT the bytes.
// - `GET /api/v1/blobs/{ref}` → `{blob_ref, size_bytes,
//   data_base64}`: the platform HTTP core carries bodies as text,
//   so the bytes ride base64 and round-trip byte-identically. A
//   ref no visible file registers (or whose blob was never PUT)
//   is `404`.
// - Auth and errors follow the suite pattern: Bearer token, every
//   non-2xx surfaces as [`WebClientError::Http`] — never as
//   fabricated empty data.

/// One Drive node as the service's node view returns it (see the
/// survey above). For a file, `size_bytes` is the REGISTERED size
/// (the size the blob PUT is checked against) and `blob_ref` is
/// the blob's reference; both are `None` for a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveNode {
    pub id: String,
    pub owner_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub is_folder: bool,
    pub size_bytes: Option<u64>,
    pub blob_ref: Option<String>,
    pub trashed: bool,
    /// The caller's effective role on the node, as the service
    /// reports it (`owner` | `editor` | `viewer`), when it does.
    pub effective_role: Option<String>,
    pub created_at: i64,
    pub modified_at: i64,
}

impl DriveNode {
    fn from_json(body: &Value) -> Result<DriveNode> {
        let malformed =
            |field: &str| WebClientError::Malformed(format!("drive node response missing {field}"));
        let kind = &body["kind"];
        let is_folder = kind["type"].as_str() == Some("folder");
        Ok(DriveNode {
            id: body["id"].as_str().ok_or_else(|| malformed("id"))?.to_string(),
            owner_id: body["owner_id"]
                .as_str()
                .ok_or_else(|| malformed("owner_id"))?
                .to_string(),
            parent_id: body["parent"].as_str().map(|s| s.to_string()),
            name: body["name"].as_str().ok_or_else(|| malformed("name"))?.to_string(),
            is_folder,
            size_bytes: if is_folder { None } else { kind["size_bytes"].as_u64() },
            blob_ref: if is_folder {
                None
            } else {
                kind["blob_ref"].as_str().map(|s| s.to_string())
            },
            trashed: body["trashed"].as_bool().unwrap_or(false),
            effective_role: body["effective_role"].as_str().map(|s| s.to_string()),
            created_at: body["created_at"].as_i64().unwrap_or(0),
            modified_at: body["modified_at"].as_i64().unwrap_or(0),
        })
    }

    /// This node as a [`DriveFileSummary`] for attaching, or
    /// `None` for a folder. The summary's `content_type` is `None`:
    /// Drive stores no content type, so a file picked from a
    /// listing carries none until the caller supplies one on the
    /// attachment (the type is attachment-carried data — see the
    /// crate docs).
    pub fn file_summary(&self) -> Option<DriveFileSummary> {
        if self.is_folder {
            return None;
        }
        Some(DriveFileSummary {
            node_id: self.id.clone(),
            filename: self.name.clone(),
            reference: self.blob_ref.clone()?,
            size_bytes: self.size_bytes?,
            content_type: None,
        })
    }
}

/// One typed contact value (an email address or a phone number)
/// as the contacts service's contact view carries it: a vCard
/// `TYPE` kind (`"work"`, `"home"`, `"cell"`, …; empty means
/// untyped) plus the value itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactTypedValue {
    pub kind: String,
    pub value: String,
}

/// One contact as the contacts service's contact view returns it
/// (the `il-contacts-core` record's fields plus the service's
/// `favorite` / `trashed` markers). `photo_ref` is an opaque blob
/// reference; it is carried here for completeness of the view and
/// is never rendered (see [`render::render_contact_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactView {
    pub id: String,
    pub book_id: String,
    pub fn_name: String,
    pub org: Option<String>,
    pub title: Option<String>,
    pub emails: Vec<ContactTypedValue>,
    pub phones: Vec<ContactTypedValue>,
    pub groups: Vec<String>,
    pub photo_ref: Option<String>,
    pub favorite: bool,
    pub trashed: bool,
}

/// One photo as the photos service's photo view returns it (the
/// `il-photos-service` record's fields). `drive_blob_id` is an
/// opaque Drive reference; it is carried here for completeness of
/// the view and is never rendered (see
/// [`render::render_photo_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoView {
    pub id: String,
    pub owner: String,
    pub drive_blob_id: String,
    pub filename: String,
    pub mime: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Caller-supplied capture time (Unix seconds), when known.
    pub taken_at: Option<i64>,
    pub imported_at: i64,
    pub favorite: bool,
    pub archived: bool,
}

impl PhotoView {
    /// The instant the timeline orders and dates by: the capture
    /// time when known, else the import time (the photos service's
    /// `effective_at` rule).
    pub fn effective_at(&self) -> i64 {
        self.taken_at.unwrap_or(self.imported_at)
    }
}

/// One document as the docs service's list view returns it (the
/// `il-docs-service` `document_json` shape: the core `Document`
/// fields plus the service's `revision` and `access` additions).
/// `drive_node_id` is an opaque Drive reference; it is carried
/// here for completeness of the view and is never rendered (see
/// [`render::render_doc_list`]). The document's block bodies are
/// content, not list data: the list view carries only their count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocView {
    pub id: String,
    pub owner: String,
    pub drive_node_id: Option<String>,
    pub title: String,
    pub block_count: usize,
    pub created_at: i64,
    pub updated_at: i64,
    /// The document's revision (the service's `revision`, equal
    /// to the core document's `version`).
    pub revision: u64,
    /// The caller's effective access, as the service reports it
    /// (`owner` | `editor` | `viewer`), when it does.
    pub access: Option<String>,
}

/// One workbook as the sheets service's list view returns it
/// (the `il-sheets-service` `metadata_json` shape: the record's
/// fields plus the service's `access` addition). The workbook's
/// cell values are content, not list data: the list view carries
/// only the sheet names and their count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbookView {
    pub id: String,
    pub owner: String,
    pub title: String,
    pub sheet_names: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The caller's effective access, as the service reports it
    /// (`owner` | `editor` | `viewer`), when it does.
    pub access: Option<String>,
}

/// One alias as the alias service's list view returns it (the
/// `il-alias-service` `Alias` record's fields, serialised by its
/// `alias_json`). The alias's forwarding target is the caller's
/// own mailbox address, shown in the caller's own list view —
/// it is never rendered on any share surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasView {
    pub id: String,
    pub account_id: String,
    pub address: String,
    /// The alias kind, as the service reports it
    /// (`hide_my_email` | `custom_domain` | `plus_address`).
    pub kind: String,
    pub target: String,
    /// The alias state, as the service reports it
    /// (`active` | `disabled` | `deleted`).
    pub state: String,
    pub label: Option<String>,
    pub forward_count: u64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One VPN network as the VPN control service's list view
/// returns it (its `network_json` shape). `server_public_key`
/// is carried here for completeness of the view; it is key
/// material for client-config distribution and is never
/// rendered as list data (see
/// [`render::render_vpn_network_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnNetworkView {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub address: Option<String>,
    pub subnet: Option<String>,
    pub listen_port: Option<u16>,
    pub dns: Vec<String>,
    pub peer_count: usize,
    pub created_at: i64,
    pub server_public_key: String,
}

/// One wallet account as the wallet service's list view returns
/// it (its `account_json` shape). `balances` carries each
/// asset's formatted balance, in asset-id order; the service's
/// raw `balances_scaled` integers are the ledger's internal
/// representation and never enter this view (see
/// [`render::render_wallet_account_list`]). `owner` is carried
/// for completeness of the view and is never rendered as list
/// data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAccountView {
    pub id: String,
    pub owner: String,
    pub balances: Vec<(String, String)>,
}

/// One meeting as the Meet service's list view returns it (its
/// `meeting_json` shape, served as a bare array). Only the
/// list-appropriate fields enter this view: the service's
/// tenant/organizer identity fields, calendar-sync bookkeeping,
/// recurrence detail, and membership epoch are meeting
/// management data, never list data, and the password exists
/// service-side only as a hash — the view carries the
/// `has_password` fact alone (see
/// [`render::render_meet_meeting_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetMeetingView {
    pub id: String,
    pub title: String,
    pub state: String,
    pub scheduled_start: i64,
    pub scheduled_end: i64,
    pub room_id: Option<String>,
    pub waiting_room: bool,
    pub locked: bool,
    pub has_password: bool,
}

/// One fax job as the Fax service's list view returns it (its
/// `FaxJobRecord::json` shape, served as a bare array). Only the
/// list-appropriate fields enter this view: the service's
/// tenant identity, cover-page text, document/attachment
/// metadata, carrier bookkeeping, and error detail are job
/// management data, never list data (see
/// [`render::render_fax_job_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaxJobView {
    pub id: String,
    pub direction: String,
    pub from: String,
    pub to: String,
    pub pages: u32,
    pub state: String,
    pub created_at: i64,
    pub contact: Option<String>,
}

/// One synced device as the Authenticator service's list view
/// returns it (its `DeviceRow::public_json` shape, served as a
/// bare array by `GET /api/v1/devices`). Only the
/// list-appropriate fields enter this view: the service's
/// public view already omits the account identity, and no TOTP
/// secret, store blob, or key material exists in the device
/// record at all (see [`render::render_authenticator_device_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorDeviceView {
    pub id: String,
    pub name: String,
    pub enrolled_at: i64,
    pub last_sync_at: Option<i64>,
    pub revoked: bool,
}

/// One message as the Mail service's list view returns it (its
/// `message_json` shape, served inside the
/// `{"messages": [...]}` envelope by `GET /api/v1/messages`).
/// Only the list-appropriate fields enter this view: message
/// bodies (text and HTML) are content, never list data;
/// attachment records enter only as a count — their blob
/// references are storage data, never list data; bcc, threading
/// headers, and send bookkeeping are message-management data,
/// never list data (see [`render::render_mail_message_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMessageView {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub date: i64,
    pub read: bool,
    pub starred: bool,
    pub attachment_count: usize,
}

/// One conversation as the Messaging service's list view
/// returns it (its `list_conversations` shape, served as a
/// bare array by `GET /api/v1/conversations`). Only the
/// list-appropriate fields enter this view: the tenant
/// identity is tenancy data, never list data, and message
/// bodies are content, never list data (see
/// [`render::render_messaging_conversation_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagingConversationView {
    pub id: String,
    pub local_did: String,
    pub remote_party: String,
    pub message_count: usize,
}

/// One organization as the Org service's list view returns
/// it (its `org_summary_json` shape, served inside the
/// `{"orgs": [...]}` envelope by `GET /api/v1/orgs`).
/// Only the list-appropriate fields enter this view: the
/// owner account is account identity, never list data, and
/// domains, members, groups, roles, policies, and SSO /
/// provisioning configs are org-management data, never list
/// data (see [`render::render_org_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgView {
    pub id: String,
    pub name: String,
    pub member_count: usize,
    pub created_at: i64,
}

/// One conversation as the Assistant service's list view
/// returns it (its `summary_json` shape, served inside the
/// `{"conversations": [...]}` envelope by
/// `GET /api/v1/conversations`). Only the list-appropriate
/// fields enter this view: the owner account is account
/// identity, never list data, and message bodies are
/// content, never list data (see
/// [`render::render_assistant_conversation_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantConversationView {
    pub id: String,
    pub title: Option<String>,
    pub session_mode: String,
    pub message_count: usize,
    pub updated_at: i64,
}

/// One phone number as the Telephony service's list view
/// returns it (its `NumberRecord::json` shape, served as a
/// bare array by `GET /api/v1/numbers`). Only the
/// list-appropriate fields enter this view: the tenant
/// identity and assignee are tenancy/identity data, never
/// list data, the attestation profile is carrier
/// bookkeeping, and no dispatchable E911 address exists in
/// the service's number JSON at all (see
/// [`render::render_phone_number_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneNumberView {
    pub did: String,
    pub kind: String,
    pub carrier: String,
    pub cnam: Option<String>,
    pub rate_center: Option<String>,
    pub fax_capable: bool,
    pub e911_status: String,
}

/// One voicemail message as the Telephony service's list view
/// returns it (its `VoicemailMessageRecord::json` shape, served
/// as a bare array by `GET /api/v1/voicemail-boxes/{id}/messages`
/// — the visual-voicemail surface at service level). Only the
/// list-appropriate fields enter this view: the tenant identity
/// and box identity are tenancy data, never list data; the
/// audio reference is a storage pointer (no audio is served by
/// the service at all) and the transcript reference is
/// transcription bookkeeping, so neither enters this view; no
/// transcript text exists in this shape (see
/// [`render::render_voicemail_message_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoicemailMessageView {
    pub id: String,
    pub caller: String,
    pub callee_extension: Option<String>,
    pub state: String,
    pub duration_secs: Option<u32>,
    pub created_at: i64,
}

/// One auto-attendant as the Receptionist service's list view
/// returns it (its `AttendantRecord::json` shape, served as a
/// bare array by `GET /api/v1/attendants`). Only the
/// list-appropriate fields enter this view: the tenant
/// identity is tenancy data, never list data; the root menu
/// and fallback action are attendant configuration, never
/// list data; and the hours schedule id is configuration,
/// carried only as its presence (`has_hours_schedule`) so
/// the schedule binding can be marked without rendering
/// the id (see
/// [`render::render_receptionist_attendant_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceptionistAttendantView {
    pub id: String,
    pub name: String,
    pub entry_did: String,
    pub has_hours_schedule: bool,
    pub created_at: i64,
}

/// One account security event as the Account Protection
/// service's list view returns it (its ingested `Event`
/// shape, served as a bare array by `GET /api/v1/events`).
/// Only the list-appropriate fields enter this view: the
/// raw IP coordinates are location data, never list data,
/// carried only as their presence (`has_geo`) so an
/// observed location can be marked without rendering the
/// coordinates — the same discipline as the service's own
/// `security_events_view` (see
/// [`render::render_account_security_event_list`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSecurityEventView {
    pub kind: String,
    pub device_id: Option<String>,
    pub has_geo: bool,
    pub at: i64,
}

/// One breach finding as the Breach Watch service's list
/// view returns it (its derived `Finding` shape, served in
/// the `{"findings": [...]}` envelope by
/// `GET /api/v1/findings`). Only the list-appropriate
/// fields enter this view: the feed source, the breach
/// record id, the reference URL, and the matching watch
/// ids never enter this view (see
/// [`render::render_breach_finding_list`]), so they cannot
/// be rendered. The breach date is the feed's ISO date
/// string, carried verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachFindingView {
    pub breach_name: String,
    pub identifier: String,
    pub breach_date: String,
    pub severity: Option<String>,
    pub data_classes: Vec<String>,
    pub acked: bool,
}

/// One DNS filter profile as the DNS Filter service's list
/// view returns it (its `FilterProfile` shape, served in
/// the `{"profiles": [...]}` envelope by
/// `GET /api/v1/profiles`). Only the list-appropriate
/// fields enter this view: the profile id and the owning
/// account id never enter this view (see
/// [`render::render_dns_profile_list`]), so they cannot be
/// rendered. The mode is the service's snake_case filter
/// mode string (`off` / `blocklists` /
/// `blocklists_and_custom`), carried verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsProfileView {
    pub name: String,
    pub mode: String,
    pub created_at: i64,
}

/// One Writer transcription job as the Writer service's list
/// view returns it (its `TranscriptionJob::json` shape, served
/// as a bare array by `GET /api/v1/jobs`). Only the
/// list-appropriate fields enter this view: the job id and the
/// owning account never enter this view, the source blob
/// reference, duration, and mime are source detail never
/// rendered here, and engine/blocked/error detail is job
/// detail, never list data (see
/// [`render::render_writer_job_list`]). The source kind is the
/// service's `UploadRef` / `MeetRecordingRef` / `VoiceMemoRef`
/// string, the language is its wire form (`auto` or a code),
/// and the state is its lifecycle string, all carried verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterJobView {
    pub source_kind: String,
    pub language: String,
    pub diarization: bool,
    pub state: String,
    pub created_at: i64,
}

/// A Drive file in the form the attachment experience consumes:
/// what [`DriveModuleClient::upload_file`] returns and what
/// [`attachment_for_file`] maps into a [`CalendarAttachment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveFileSummary {
    pub node_id: String,
    pub filename: String,
    /// The Drive blob ref — the value that becomes the
    /// attachment's `reference`, verbatim.
    pub reference: String,
    pub size_bytes: u64,
    /// The media type declared at upload/pick time, when known.
    /// NOT stored by Drive (its nodes carry no content type); it
    /// lives on the calendar attachment record once attached.
    pub content_type: Option<String>,
}

/// The pure mapping from a Drive file to the core attachment
/// shape: filename ← the file's name, reference ← its blob ref
/// (verbatim), size ← its registered size, content type ← the
/// summary's declared type. No I/O, no service state involved.
pub fn attachment_for_file(file: &DriveFileSummary) -> CalendarAttachment {
    CalendarAttachment {
        filename: file.filename.clone(),
        content_type: file.content_type.clone(),
        reference: file.reference.clone(),
        size_bytes: Some(file.size_bytes),
    }
}

/// An attachment opened through Drive: the resolved node's
/// metadata plus the blob's exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedAttachment {
    /// The Drive file node's display name.
    pub filename: String,
    /// The media type from the ATTACHMENT record (Drive stores
    /// none — see the crate docs), when the attachment carries one.
    pub content_type: Option<String>,
    /// The file node's registered size in bytes.
    pub size_bytes: u64,
    /// The blob ref that was resolved.
    pub reference: String,
    pub node_id: String,
    pub bytes: Vec<u8>,
}

/// The typed client of `il-drive-service` for the attachment
/// experience's slice of its API: list (the pick list), upload,
/// node metadata, download, and attachment resolution. Trash,
/// versions, share links and ACL management exist on the service
/// but are NOT exposed here — this client is deliberately only
/// what pick/upload/attach/open needs.
pub struct DriveModuleClient {
    base: String,
}

impl DriveModuleClient {
    pub fn new(base: impl Into<String>) -> DriveModuleClient {
        DriveModuleClient { base: base.into() }
    }

    pub fn health(&self) -> Result<Value> {
        Ok(http(&self.base, "GET", "/health", None, None)?.1)
    }

    /// List nodes: the root level (the caller's own + shared
    /// nodes) when `parent_id` is `None`, else a folder's
    /// children. This is the attachment picker's pick list.
    /// Trashed nodes are excluded (the service's default listing;
    /// this client does not ask for them).
    pub fn list_nodes(
        &self,
        session_token: &str,
        parent_id: Option<&str>,
    ) -> Result<Vec<DriveNode>> {
        let path = match parent_id {
            Some(id) => format!("/api/v1/nodes/{id}/children"),
            None => "/api/v1/children".to_string(),
        };
        let (_, body) = http(&self.base, "GET", &path, Some(session_token), None)?;
        let rows = body
            .as_array()
            .ok_or_else(|| WebClientError::Malformed("children response is not an array".into()))?;
        rows.iter().map(DriveNode::from_json).collect()
    }

    /// Fetch one node's metadata. A node the caller cannot see
    /// surfaces as `WebClientError::Http(404, ..)` — the service's
    /// no-existence-leak rule, never a placeholder node.
    pub fn get_node(&self, session_token: &str, node_id: &str) -> Result<DriveNode> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/nodes/{node_id}"),
            Some(session_token),
            None,
        )?;
        DriveNode::from_json(&body)
    }

    /// Upload a file: register the file node, then PUT the bytes.
    ///
    /// The blob ref is minted HERE, client-side, as
    /// `att-<32 hex chars>` (128 random bits) — the service's
    /// documented rule is that blob refs are URL-safe tokens
    /// chosen by clients — and registered verbatim on the node
    /// with the byte count as its declared size; the PUT that
    /// follows is accepted only because the registration exists
    /// and the sizes agree (both facts are re-checked against the
    /// service's PUT response). The returned summary's
    /// `reference` is that blob ref, ready to become an
    /// attachment's `reference` via [`attachment_for_file`].
    ///
    /// Failure honesty: if the PUT fails after the node was
    /// registered, the error propagates and the registered node
    /// remains (an empty registration, no bytes); re-uploading is
    /// a fresh node + ref, not a resume.
    pub fn upload_file(
        &self,
        session_token: &str,
        filename: &str,
        parent_id: Option<&str>,
        content_type: Option<&str>,
        bytes: &[u8],
    ) -> Result<DriveFileSummary> {
        let blob_ref = new_blob_ref();
        let (_, node_body) = http(
            &self.base,
            "POST",
            "/api/v1/files",
            Some(session_token),
            Some(&json!({
                "name": filename,
                "parent_id": parent_id,
                "size_bytes": bytes.len() as u64,
                "blob_ref": blob_ref,
            })),
        )?;
        let node = DriveNode::from_json(&node_body)?;
        let (_, put) = http_raw(
            &self.base,
            "PUT",
            &format!("/api/v1/blobs/{blob_ref}"),
            Some(session_token),
            bytes,
        )?;
        if put["blob_ref"].as_str() != Some(blob_ref.as_str())
            || put["size_bytes"].as_u64() != Some(bytes.len() as u64)
        {
            return Err(WebClientError::Malformed(format!(
                "blob PUT response disagrees with the upload: {put}"
            )));
        }
        Ok(DriveFileSummary {
            node_id: node.id,
            filename: node.name,
            reference: blob_ref,
            size_bytes: bytes.len() as u64,
            content_type: content_type.map(|s| s.to_string()),
        })
    }

    /// Download a blob's exact bytes by reference. The service's
    /// envelope is checked as it is decoded: the base64 must be
    /// valid and the decoded length must equal the envelope's
    /// declared `size_bytes`, else the answer is
    /// [`WebClientError::Malformed`] — never silently truncated
    /// bytes. An unknown/invisible ref is `Http(404, ..)`.
    pub fn download_blob(&self, session_token: &str, blob_ref: &str) -> Result<Vec<u8>> {
        let (_, body) = http(
            &self.base,
            "GET",
            &format!("/api/v1/blobs/{blob_ref}"),
            Some(session_token),
            None,
        )?;
        let data = body["data_base64"]
            .as_str()
            .ok_or_else(|| WebClientError::Malformed("blob response has no data_base64".into()))?;
        let bytes = B64
            .decode(data)
            .map_err(|_| WebClientError::Malformed("blob data_base64 is not valid base64".into()))?;
        if let Some(declared) = body["size_bytes"].as_u64() {
            if bytes.len() as u64 != declared {
                return Err(WebClientError::Malformed(format!(
                    "blob decoded to {} bytes, envelope declares {declared}",
                    bytes.len()
                )));
            }
        }
        Ok(bytes)
    }

    /// Find the file node registering `reference` as its blob ref,
    /// walking the caller's VISIBLE tree (root listing, then
    /// folder children breadth-first). `Ok(None)` when no visible
    /// file registers it — including when the file exists but is
    /// not shared with the caller (indistinguishable by design).
    pub fn find_file_by_reference(
        &self,
        session_token: &str,
        reference: &str,
    ) -> Result<Option<DriveNode>> {
        let mut queue: Vec<Option<String>> = vec![None];
        while let Some(parent) = queue.pop() {
            for node in self.list_nodes(session_token, parent.as_deref())? {
                if node.is_folder {
                    queue.push(Some(node.id.clone()));
                } else if node.blob_ref.as_deref() == Some(reference) {
                    return Ok(Some(node));
                }
            }
        }
        Ok(None)
    }

    /// Open an attachment: resolve its `reference` through Drive —
    /// the file node registering that blob ref supplies the
    /// filename and registered size, the blob GET supplies the
    /// exact bytes, and the content type comes from the attachment
    /// record itself (Drive stores none).
    ///
    /// A reference no visible Drive file registers is
    /// [`WebClientError::UnresolvedReference`] — a typed failure,
    /// never fabricated bytes and never an empty success. A node
    /// that registers the ref but whose blob was never uploaded
    /// surfaces the blob GET's `Http(404, ..)`.
    pub fn open_attachment(
        &self,
        session_token: &str,
        attachment: &CalendarAttachment,
    ) -> Result<OpenedAttachment> {
        let node = self
            .find_file_by_reference(session_token, &attachment.reference)?
            .ok_or_else(|| WebClientError::UnresolvedReference(attachment.reference.clone()))?;
        let bytes = self.download_blob(session_token, &attachment.reference)?;
        Ok(OpenedAttachment {
            filename: node.name.clone(),
            content_type: attachment.content_type.clone(),
            size_bytes: node.size_bytes.unwrap_or(bytes.len() as u64),
            reference: attachment.reference.clone(),
            node_id: node.id,
            bytes,
        })
    }

    /// Open the attachment at `index` on an event (the picker's
    /// "open this row" shape). An out-of-range index is a typed
    /// client-state error, not a panic.
    pub fn open_event_attachment(
        &self,
        session_token: &str,
        event: &CalendarEvent,
        index: usize,
    ) -> Result<OpenedAttachment> {
        let attachment = event.attachments.get(index).ok_or_else(|| {
            WebClientError::State(format!(
                "event {} has no attachment at index {index}",
                event.id
            ))
        })?;
        self.open_attachment(session_token, attachment)
    }
}

/// Mint a Drive blob ref: `att-` + 128 random bits as hex — a
/// single URL-safe path segment, per the service's rule that blob
/// refs are client-chosen URL-safe tokens.
fn new_blob_ref() -> String {
    let key = il_crypto::generate_key();
    let mut s = String::with_capacity(36);
    s.push_str("att-");
    for b in key.iter().take(16) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---------------------------------------------------------------------------
// Civil-date math (UTC) for the view layer
// ---------------------------------------------------------------------------
//
// `il-calendar-core`'s civil-date helpers (`days_from_civil`,
// `civil_from_days`, `weekday_mon0`) are PRIVATE to that crate —
// surveyed lane L-139 — and this crate does not depend on the core,
// so the view layer carries its own copy of the same Howard Hinnant
// algorithms (the core uses them too; the math is not novel). This
// is date arithmetic only: recurrence expansion is NEVER done here —
// it is the service's, through the core's `expand`.

fn cal_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn cal_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Weekday of a day number, Monday = 0 .. Sunday = 6 (1970-01-01 was
/// a Thursday).
fn cal_weekday_mon0(days: i64) -> i64 {
    (days + 3).rem_euclid(7)
}

/// The UTC midnight (unix seconds) at or before `ts`.
pub fn day_floor(ts: i64) -> i64 {
    ts.div_euclid(CAL_SECS_PER_DAY) * CAL_SECS_PER_DAY
}

/// The (year, month, day) civil date of the UTC day containing `ts`.
pub fn civil_date(ts: i64) -> (i64, u32, u32) {
    cal_civil_from_days(ts.div_euclid(CAL_SECS_PER_DAY))
}

/// The UTC midnight of the Monday of the week containing `ts`.
/// Weeks start on MONDAY in every view of this module — the ISO 8601
/// convention, and the one the week numbers below assume.
pub fn week_monday(ts: i64) -> i64 {
    let day = ts.div_euclid(CAL_SECS_PER_DAY);
    (day - cal_weekday_mon0(day)) * CAL_SECS_PER_DAY
}

/// ISO 8601 week-of-year and week-year for the date containing `ts`.
///
/// The ISO week-year of a date is the Gregorian year of the Thursday
/// of its (Monday-first) week; the week number is the count of whole
/// weeks from that week-year's first Monday (the Monday of the week
/// containing January 4) plus one. Consequences, all pinned by
/// fixtures verified against the system `date +%V` / `date +%G`
/// (lane L-139): late-December dates can belong to week 1 of the
/// NEXT week-year, early-January dates to week 52/53 of the PREVIOUS
/// one, and a week-year has 53 weeks exactly when it starts on a
/// Thursday (or a Wednesday in a leap year).
pub fn iso_week(ts: i64) -> (i64, u32) {
    let day = ts.div_euclid(CAL_SECS_PER_DAY);
    let thursday = day + (3 - cal_weekday_mon0(day));
    let (week_year, _, _) = cal_civil_from_days(thursday);
    let jan4 = cal_days_from_civil(week_year, 1, 4);
    let first_monday = jan4 - cal_weekday_mon0(jan4);
    let week = ((day - first_monday) / 7 + 1) as u32;
    (week_year, week)
}

/// The month grid covering the month containing `any_day`:
/// `(grid_start, grid_end, year, month)` where the grid is the
/// Monday-first complete weeks from the Monday of the week
/// containing the 1st through the Sunday of the week containing the
/// last day — leading/trailing days from adjacent months are part
/// of the grid (and marked as such in [`MonthCell::in_month`]).
fn month_grid(any_day: i64) -> (i64, i64, i64, u32) {
    let (year, month, _) = civil_date(any_day);
    let first = cal_days_from_civil(year, month, 1);
    let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
    let last = cal_days_from_civil(ny, nm, 1) - 1;
    let grid_start_day = first - cal_weekday_mon0(first);
    let grid_end_day = last + (6 - cal_weekday_mon0(last)) + 1;
    (grid_start_day * CAL_SECS_PER_DAY, grid_end_day * CAL_SECS_PER_DAY, year, month)
}

// ---------------------------------------------------------------------------
// View models (pure functions over a fetched occurrence set)
// ---------------------------------------------------------------------------
//
// Placement rule shared by day/week/month views — the
// MIDNIGHT-SPANNING RULE: an occurrence is placed in the cell of the
// UTC day on which it STARTS. An occurrence spanning midnight (e.g.
// 23:00 → 01:00) appears only in its start day's cell; it is NOT
// repeated in the next day's cell, even though the service's range
// query for that next day does return it (its window overlaps). The
// agenda view is the exception in shape only: it groups by start day
// too, but over the caller's whole range, so nothing is hidden by
// cell boundaries there. This rule keeps every cell's contents a
// placement of the fetched set — views filter by start day, they
// never invent or duplicate occurrences.

/// One day of occurrences in a view: the day's UTC midnight, its
/// civil date, its ISO week, and its occurrences in start order.
#[derive(Debug, Clone, PartialEq)]
pub struct DayView {
    /// UTC midnight of the day.
    pub day_start: i64,
    pub year: i64,
    pub month: u32,
    pub day: u32,
    /// ISO 8601 week-year and week-of-year of this day.
    pub iso_week_year: i64,
    pub iso_week: u32,
    pub occurrences: Vec<CalendarOccurrence>,
}

fn day_from_occurrences(fetched: Vec<CalendarOccurrence>, day_start: i64) -> DayView {
    let (year, month, day) = civil_date(day_start);
    let (iso_week_year, iso_week) = iso_week(day_start);
    let mut occurrences: Vec<CalendarOccurrence> = fetched
        .into_iter()
        .filter(|o| day_floor(o.start) == day_start)
        .collect();
    occurrences.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.event_id.cmp(&b.event_id)));
    DayView { day_start, year, month, day, iso_week_year, iso_week, occurrences }
}

/// Agenda view: occurrences grouped by their start day,
/// chronological — days ascending, occurrences in start order
/// within a day. Days with no occurrences are omitted (an agenda is
/// a list of what happens, not a calendar grid).
#[derive(Debug, Clone, PartialEq)]
pub struct AgendaView {
    pub range_start: i64,
    pub range_end: i64,
    pub days: Vec<DayView>,
}

fn agenda_from_occurrences(
    fetched: Vec<CalendarOccurrence>,
    range_start: i64,
    range_end: i64,
) -> AgendaView {
    let mut by_day: Vec<(i64, Vec<CalendarOccurrence>)> = Vec::new();
    for occ in fetched {
        let day = day_floor(occ.start);
        match by_day.iter_mut().find(|(d, _)| *d == day) {
            Some((_, rows)) => rows.push(occ),
            None => by_day.push((day, vec![occ])),
        }
    }
    by_day.sort_by_key(|(d, _)| *d);
    let days = by_day
        .into_iter()
        .map(|(day, rows)| day_from_occurrences(rows, day))
        .collect();
    AgendaView { range_start, range_end, days }
}

/// Week view: exactly 7 day cells, Monday first (the ISO
/// convention, aligning with [`iso_week`]), covering
/// `[monday, monday + 7 days)`. The view's `iso_week_year` /
/// `iso_week` are the week's own ISO numbers (every day of an ISO
/// week shares them).
#[derive(Debug, Clone, PartialEq)]
pub struct WeekView {
    /// UTC midnight of the week's Monday.
    pub week_start: i64,
    pub iso_week_year: i64,
    pub iso_week: u32,
    pub days: Vec<DayView>,
}

fn week_view_from_occurrences(fetched: Vec<CalendarOccurrence>, monday: i64) -> WeekView {
    let (iso_week_year, iso_week) = iso_week(monday);
    let days = (0..7)
        .map(|i| {
            let day = monday + i * CAL_SECS_PER_DAY;
            let rows: Vec<CalendarOccurrence> =
                fetched.iter().filter(|o| day_floor(o.start) == day).cloned().collect();
            day_from_occurrences(rows, day)
        })
        .collect();
    WeekView { week_start: monday, iso_week_year, iso_week, days }
}

/// One cell of the month grid. `in_month` is false for the
/// leading/trailing days borrowed from adjacent months to complete
/// the grid's weeks — those days are real cells carrying their own
/// occurrences, marked as borrowed, never silently presented as
/// part of the month.
#[derive(Debug, Clone, PartialEq)]
pub struct MonthCell {
    pub day: DayView,
    pub in_month: bool,
}

/// Month view: the complete-weeks Monday-first grid covering the
/// month (see [`month_grid`]): 28, 35 or 42 cells, each carrying
/// its day's occurrences under the midnight-spanning rule.
#[derive(Debug, Clone, PartialEq)]
pub struct MonthView {
    pub year: i64,
    pub month: u32,
    /// UTC midnight of the grid's first (Monday) cell.
    pub grid_start: i64,
    /// Exclusive end of the grid (UTC midnight after its last cell).
    pub grid_end: i64,
    pub weeks: Vec<Vec<MonthCell>>,
}

fn month_view_from_occurrences(
    fetched: Vec<CalendarOccurrence>,
    grid_start: i64,
    grid_end: i64,
    year: i64,
    month: u32,
) -> MonthView {
    let total_days = ((grid_end - grid_start) / CAL_SECS_PER_DAY) as usize;
    let mut weeks = Vec::new();
    let mut cells = Vec::with_capacity(total_days);
    for i in 0..total_days {
        let day = grid_start + i as i64 * CAL_SECS_PER_DAY;
        let rows: Vec<CalendarOccurrence> =
            fetched.iter().filter(|o| day_floor(o.start) == day).cloned().collect();
        let day_view = day_from_occurrences(rows, day);
        let in_month = day_view.year == year && day_view.month == month;
        cells.push(MonthCell { day: day_view, in_month });
    }
    for chunk in cells.chunks(7) {
        weeks.push(chunk.to_vec());
    }
    MonthView { year, month, grid_start, grid_end, weeks }
}

/// The match rule of [`CalendarModuleClient::search_occurrences`],
/// as a pure function over a fetched set: trimmed query, empty
/// matches nothing, else a Unicode-lowercase substring match
/// against title / description / location. Result order is the
/// fetched set's (start) order.
pub fn search_in_occurrences(
    fetched: &[CalendarOccurrence],
    query: &str,
) -> Vec<CalendarOccurrence> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    fetched
        .iter()
        .filter(|o| {
            o.title.to_lowercase().contains(&needle)
                || o.description.as_deref().map(|d| d.to_lowercase().contains(&needle)).unwrap_or(false)
                || o.location.as_deref().map(|l| l.to_lowercase().contains(&needle)).unwrap_or(false)
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Render layer (C-11 remainder, lane L-151) — view models → HTML strings
// ---------------------------------------------------------------------------
//
// Pure-Rust renderers turning the L-139 view models (and the shell
// navigation) into semantic HTML strings. Rendering is a pure function
// of the view model: no I/O, no clock, no re-implemented expansion —
// the renderers consume exactly the occurrence sets the client already
// fetched and joined. Output is byte-deterministic for identical input
// (iteration follows the view models' own order throughout), pinned
// by the snapshot tests in `tests/calendar_render_flow.rs`.
//
// ESCAPING DISCIPLINE: every interpolated string — titles, locations,
// descriptions, module ids/titles, ids in attributes, the search
// query — goes through [`render::escape_html`], the ONE escaper owned
// by this module. The only other interpolations are integers and
// date/time strings this module formats itself from unix seconds
// (digits, `-`, `:`, `T`, `Z` only). Survey note: `il-docs-core` has
// an `html_escape`, but it is a private `fn` (not public, not
// reachable from this crate) and it does not escape `'`, so it could
// not be reused; the escaper here is hand-rolled to cover all five
// characters (`& < > " '`).

pub mod render {
    use super::{AgendaView, CalendarOccurrence, DayView, MonthView, WeekView};
    use super::{AccountSecurityEventView, AliasView, AuthenticatorDeviceView, BreachFindingView, ContactView, DnsProfileView, DocView, WriterJobView, DriveNode, HealthReport, ImportReport, Item, ItemData, FaxJobView, MailMessageView, MeetMeetingView, MessagingConversationView, OrgView, AssistantConversationView, PhoneNumberView, PhotoView, ReceptionistAttendantView, VoicemailMessageView, VpnNetworkView, WalletAccountView, WorkbookView};
    use super::{VaultRecord};
    use il_pass_core::{CustomField, ItemKind};
    use il_platform::modules::SuiteModule;

    /// The one HTML escaper for this module: `&` → `&amp;`, `<` →
    /// `&lt;`, `>` → `&gt;`, `"` → `&quot;`, `'` → `&#39;`. Applied
    /// to EVERY interpolated string, in text and in attribute values
    /// alike (the same treatment for URLs/attributes: a value that
    /// cannot break out of an attribute cannot break out of text).
    pub fn escape_html(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(ch),
            }
        }
        out
    }

    /// `2026-06-08` for the UTC day containing `ts`.
    fn fmt_date(ts: i64) -> String {
        let (y, m, d) = super::civil_date(ts);
        format!("{y:04}-{m:02}-{d:02}")
    }

    /// `09:30` (UTC) for `ts`.
    fn fmt_time(ts: i64) -> String {
        let secs = ts.rem_euclid(super::CAL_SECS_PER_DAY);
        format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
    }

    /// `2026-06-08T09:30:00Z` for `ts` (for `<time datetime>`).
    fn fmt_datetime(ts: i64) -> String {
        let secs = ts.rem_euclid(super::CAL_SECS_PER_DAY);
        format!(
            "{}T{:02}:{:02}:{:02}Z",
            fmt_date(ts),
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }

    const MONTH_NAMES: [&str; 12] = [
        "January", "February", "March", "April", "May", "June", "July",
        "August", "September", "October", "November", "December",
    ];

    fn month_name(month: u32) -> &'static str {
        MONTH_NAMES.get((month.wrapping_sub(1)) as usize).copied().unwrap_or("Unknown")
    }

    /// One occurrence as a list item. Title, location, description
    /// and both ids are escaped; the times are self-formatted.
    fn render_occurrence(occ: &CalendarOccurrence) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<li class=\"occurrence\" data-event-id=\"{}\" data-calendar-id=\"{}\">",
            escape_html(&occ.event_id),
            escape_html(&occ.calendar_id)
        ));
        s.push_str(&format!(
            "<span class=\"occurrence-title\">{}</span>",
            escape_html(&occ.title)
        ));
        if occ.all_day {
            s.push_str(" <span class=\"occurrence-all-day\">All day</span>");
            s.push_str(&format!(
                " <time class=\"occurrence-start\" datetime=\"{}\">{}</time>",
                fmt_datetime(occ.start),
                fmt_date(occ.start)
            ));
        } else {
            s.push_str(&format!(
                " <time class=\"occurrence-start\" datetime=\"{}\">{}</time>",
                fmt_datetime(occ.start),
                fmt_time(occ.start)
            ));
            s.push_str(&format!(
                "–<time class=\"occurrence-end\" datetime=\"{}\">{}</time>",
                fmt_datetime(occ.end),
                fmt_time(occ.end)
            ));
        }
        if let Some(location) = &occ.location {
            s.push_str(&format!(
                " <span class=\"occurrence-location\">{}</span>",
                escape_html(location)
            ));
        }
        if let Some(description) = &occ.description {
            s.push_str(&format!(
                " <span class=\"occurrence-description\">{}</span>",
                escape_html(description)
            ));
        }
        s.push_str("</li>");
        s
    }

    /// A day's occurrences as a `<ul>`, or the empty string when the
    /// day has none (the caller renders the named empty state where
    /// the view calls for one).
    fn render_occurrence_list(occurrences: &[CalendarOccurrence]) -> String {
        if occurrences.is_empty() {
            return String::new();
        }
        let mut s = String::from("<ul class=\"occurrences\">");
        for occ in occurrences {
            s.push_str(&render_occurrence(occ));
        }
        s.push_str("</ul>");
        s
    }

    /// The shell navigation: one link per module of the registry the
    /// client already exposes (`WebShell::navigation()`), in
    /// registry order. Ids ride both the fragment route and a
    /// `data-module-id` attribute; both are escaped.
    pub fn render_navigation(modules: &[&SuiteModule]) -> String {
        let mut s = String::from(
            "<nav class=\"shell-navigation\" aria-label=\"Prism modules\"><ul class=\"shell-navigation-list\">",
        );
        for module in modules {
            s.push_str(&format!(
                "<li class=\"shell-navigation-item\" data-module-id=\"{}\"><a href=\"#/{}\">{}</a></li>",
                escape_html(module.id),
                escape_html(module.id),
                escape_html(module.title)
            ));
        }
        s.push_str("</ul></nav>");
        s
    }

    /// Agenda view: days in the view's own (chronological) order,
    /// each a headed section of occurrence items. A range with no
    /// occurrences renders the named `agenda` empty state.
    pub fn render_agenda(view: &AgendaView) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"calendar-agenda\" data-range-start=\"{}\" data-range-end=\"{}\"><h2>Agenda</h2>",
            view.range_start, view.range_end
        ));
        if view.days.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"agenda\">No events in this range.</p>",
            );
        }
        for day in &view.days {
            s.push_str(&format!(
                "<section class=\"agenda-day\" data-date=\"{}\"><h3>{}</h3>",
                fmt_date(day.day_start),
                fmt_date(day.day_start)
            ));
            s.push_str(&render_occurrence_list(&day.occurrences));
            s.push_str("</section>");
        }
        s.push_str("</section>");
        s
    }

    /// Day view: the day's date + ISO week, then its occurrences. A
    /// day with no occurrences renders the named `day` empty state.
    pub fn render_day(view: &DayView) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"calendar-day\" data-date=\"{}\"><h2>{}</h2>",
            fmt_date(view.day_start),
            fmt_date(view.day_start)
        ));
        s.push_str(&format!(
            "<p class=\"iso-week\" data-iso-week-year=\"{}\" data-iso-week=\"{}\">ISO week {} of {}</p>",
            view.iso_week_year, view.iso_week, view.iso_week, view.iso_week_year
        ));
        if view.occurrences.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"day\">No events on this day.</p>",
            );
        } else {
            s.push_str(&render_occurrence_list(&view.occurrences));
        }
        s.push_str("</section>");
        s
    }

    /// Week view: the week's ISO numbers, then its 7 day sections
    /// (Monday first, the view model's own order). A week with no
    /// occurrences at all renders the named `week` empty state.
    pub fn render_week(view: &WeekView) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"calendar-week\" data-week-start=\"{}\" data-iso-week-year=\"{}\" data-iso-week=\"{}\"><h2>Week {} of {}</h2>",
            fmt_date(view.week_start),
            view.iso_week_year,
            view.iso_week,
            view.iso_week,
            view.iso_week_year
        ));
        if view.days.iter().all(|d| d.occurrences.is_empty()) {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"week\">No events this week.</p>",
            );
        }
        for day in &view.days {
            s.push_str(&format!(
                "<section class=\"week-day\" data-date=\"{}\"><h3>{}</h3>",
                fmt_date(day.day_start),
                fmt_date(day.day_start)
            ));
            s.push_str(&render_occurrence_list(&day.occurrences));
            s.push_str("</section>");
        }
        s.push_str("</section>");
        s
    }

    /// Month view: a real 7-column grid (one `<td>` per day, Monday
    /// first). Each row carries its ISO week number as the row's
    /// `data-iso-week` / `data-iso-week-year` — taken from the row's
    /// first cell's own view model, so the rendered numbers are the
    /// view model's numbers by construction. Borrowed
    /// leading/trailing days are marked `data-in-month="false"` and
    /// classed `out-of-month`, exactly as the view model marks them.
    /// A month with no occurrences at all renders the named `month`
    /// empty state above the grid.
    pub fn render_month(view: &MonthView) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"calendar-month\" data-year=\"{}\" data-month=\"{}\"><h2>{} {}</h2>",
            view.year,
            view.month,
            month_name(view.month),
            view.year
        ));
        let any = view
            .weeks
            .iter()
            .flatten()
            .any(|c| !c.day.occurrences.is_empty());
        if !any {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"month\">No events this month.</p>",
            );
        }
        s.push_str(
            "<table class=\"month-grid\"><thead><tr><th scope=\"col\">Mon</th><th scope=\"col\">Tue</th><th scope=\"col\">Wed</th><th scope=\"col\">Thu</th><th scope=\"col\">Fri</th><th scope=\"col\">Sat</th><th scope=\"col\">Sun</th></tr></thead><tbody>",
        );
        for week in &view.weeks {
            match week.first() {
                Some(first) => s.push_str(&format!(
                    "<tr data-iso-week-year=\"{}\" data-iso-week=\"{}\">",
                    first.day.iso_week_year, first.day.iso_week
                )),
                None => s.push_str("<tr>"),
            }
            for cell in week {
                let class = if cell.in_month { "month-cell" } else { "month-cell out-of-month" };
                s.push_str(&format!(
                    "<td class=\"{}\" data-date=\"{}\" data-in-month=\"{}\"><span class=\"day-number\">{}</span>",
                    class,
                    fmt_date(cell.day.day_start),
                    cell.in_month,
                    cell.day.day
                ));
                s.push_str(&render_occurrence_list(&cell.day.occurrences));
                s.push_str("</td>");
            }
            s.push_str("</tr>");
        }
        s.push_str("</tbody></table></section>");
        s
    }

    /// Search results: the (escaped) query, the result count, and
    /// exactly the occurrences handed in — the renderer's agreement
    /// with the client's search is by construction, and the flow
    /// test pins it against the client's own search over the same
    /// fixture. No matches render the named `search` empty state.
    pub fn render_search_results(query: &str, results: &[CalendarOccurrence]) -> String {
        let mut s = String::new();
        s.push_str("<section class=\"calendar-search\"><h2>Search results</h2>");
        s.push_str(&format!(
            "<p class=\"search-query\">Results for &quot;{}&quot;</p>",
            escape_html(query)
        ));
        s.push_str(&format!(
            "<p class=\"result-count\">{} result(s)</p>",
            results.len()
        ));
        if results.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"search\">No events match your search.</p>",
            );
        } else {
            s.push_str(&render_occurrence_list(results));
        }
        s.push_str("</section>");
        s
    }

    // -------------------------------------------------------------------
    // Pass renderers (P-4 / P-9 rendering remainder, lane L-R2)
    // -------------------------------------------------------------------
    //
    // Pass has NO L-139-style view-model layer in this client (named
    // remainder: a dedicated Pass view-model layer is outstanding).
    // These renderers therefore consume the core types the client
    // already exposes — [`VaultRecord`] + the caller-decrypted vault
    // name, the decrypted [`Item`] view, and the core
    // [`HealthReport`] — grouped by the zero-logic
    // [`PassVaultEntry`] render input below. No parallel model is
    // introduced: the entry carries references only, and every
    // semantic (kinds, health rules) stays in `il-pass-core`.
    //
    // SECRET-MASKING DISCIPLINE (item detail): a decrypted item is
    // plaintext in client memory, but its secrets are NEVER rendered
    // into HTML — passwords, TOTP secrets, card codes, SSH private
    // keys and passkey key material render as a masked marker naming
    // only that a value is set; a card number renders only its last
    // four digits. Everything else interpolated goes through the one
    // [`escape_html`] escaper, exactly as the calendar renderers do.

    /// One vault as the vault-list renderer's input: its stored
    /// record, its name AS DECRYPTED BY THE CALLER (via
    /// `VaultKey::decrypt_name` — the renderer never touches
    /// ciphertext or keys), and the vault's decrypted live items
    /// (the caller's join of `PassModule::decrypt_items` with the
    /// stored items' `vault_id`, by item id).
    pub struct PassVaultEntry<'a> {
        pub record: &'a VaultRecord,
        pub name: &'a str,
        pub items: &'a [Item],
    }

    /// The masked marker rendered in place of any secret value.
    const MASKED: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";

    fn pass_kind_slug(kind: ItemKind) -> &'static str {
        match kind {
            ItemKind::Login => "login",
            ItemKind::SecureNote => "secure_note",
            ItemKind::Card => "card",
            ItemKind::Identity => "identity",
            ItemKind::Totp => "totp",
            ItemKind::SshKey => "ssh_key",
            ItemKind::Passkey => "passkey",
        }
    }

    fn pass_kind_label(kind: ItemKind) -> &'static str {
        match kind {
            ItemKind::Login => "Login",
            ItemKind::SecureNote => "Secure note",
            ItemKind::Card => "Card",
            ItemKind::Identity => "Identity",
            ItemKind::Totp => "TOTP",
            ItemKind::SshKey => "SSH key",
            ItemKind::Passkey => "Passkey",
        }
    }

    /// Every `ItemData` variant carries its display `name`; this is
    /// the one place the renderers read it.
    fn item_data_name(data: &ItemData) -> &str {
        match data {
            ItemData::Login(d) => &d.name,
            ItemData::SecureNote(d) => &d.name,
            ItemData::Card(d) => &d.name,
            ItemData::Identity(d) => &d.name,
            ItemData::Totp(d) => &d.name,
            ItemData::SshKey(d) => &d.name,
            ItemData::Passkey(d) => &d.name,
        }
    }

    fn render_pass_item_row(item: &Item) -> String {
        let kind = item.data.kind();
        format!(
            "<li class=\"pass-item\" data-item-id=\"{}\" data-kind=\"{}\"><span class=\"pass-item-name\">{}</span> <span class=\"pass-item-kind\">{}</span></li>",
            escape_html(&item.id),
            pass_kind_slug(kind),
            escape_html(item_data_name(&item.data)),
            pass_kind_label(kind)
        )
    }

    /// Vault list view (P-4): every vault handed in, in the caller's
    /// order, with its decrypted name, live-item count and one row
    /// per item (name + kind only — no field values at list level).
    /// No vaults at all renders the named `pass-vaults` empty state;
    /// a vault with no items renders the named `pass-vault-items`
    /// empty state inside its entry.
    pub fn render_pass_vault_list(vaults: &[PassVaultEntry]) -> String {
        let mut s = String::from("<section class=\"pass-vaults\"><h2>Vaults</h2>");
        if vaults.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"pass-vaults\">No vaults yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"pass-vault-list\">");
            for entry in vaults {
                s.push_str(&format!(
                    "<li class=\"pass-vault\" data-vault-id=\"{}\"><span class=\"pass-vault-name\">{}</span> <span class=\"pass-vault-count\">{} item(s)</span>",
                    escape_html(&entry.record.id),
                    escape_html(entry.name),
                    entry.items.len()
                ));
                if entry.items.is_empty() {
                    s.push_str(
                        "<p class=\"empty-state\" data-empty-state=\"pass-vault-items\">This vault is empty.</p>",
                    );
                } else {
                    s.push_str("<ul class=\"pass-items\">");
                    for item in entry.items {
                        s.push_str(&render_pass_item_row(item));
                    }
                    s.push_str("</ul>");
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Drive file list view (W6 slice, driver run 2026-12-03):
    /// the nodes handed in, in the caller's order — folder/file
    /// kind, escaped name, and for files the registered size in
    /// bytes plus the modified date. The blob reference is never
    /// rendered (it is a capability-shaped locator, not display
    /// data); trashed nodes render marked, never hidden silently.
    /// No nodes at all renders the named `drive-files` empty state.
    pub fn render_drive_node_list(nodes: &[DriveNode]) -> String {
        let mut s = String::from("<section class=\"drive-files\"><h2>Files</h2>");
        if nodes.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"drive-files\">No files yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"drive-node-list\">");
            for node in nodes {
                let kind = if node.is_folder { "folder" } else { "file" };
                s.push_str(&format!(
                    "<li class=\"drive-node\" data-node-id=\"{}\" data-kind=\"{}\"{}><span class=\"drive-node-name\">{}</span> <span class=\"drive-node-kind\">{}</span>",
                    escape_html(&node.id),
                    kind,
                    if node.trashed { " data-trashed=\"true\"" } else { "" },
                    escape_html(&node.name),
                    kind
                ));
                if !node.is_folder {
                    if let Some(size) = node.size_bytes {
                        s.push_str(&format!(
                            " <span class=\"drive-node-size\">{} byte(s)</span>",
                            size
                        ));
                    }
                }
                s.push_str(&format!(
                    " <time class=\"drive-node-modified\" datetime=\"{}\">{}</time>",
                    fmt_datetime(node.modified_at),
                    fmt_date(node.modified_at)
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Contacts list view (W6 slice, driver run 2026-12-04):
    /// the contacts handed in, in the caller's order — escaped
    /// display name, org and title when present, typed email and
    /// phone values with their kind labels, and group labels.
    /// The photo reference is never rendered (it is an opaque
    /// blob locator, not display data); favorite and trashed
    /// contacts render marked, never hidden silently. No
    /// contacts at all renders the named `contacts` empty state.
    pub fn render_contact_list(contacts: &[ContactView]) -> String {
        let mut s = String::from("<section class=\"contacts\"><h2>Contacts</h2>");
        if contacts.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"contacts\">No contacts yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"contact-list\">");
            for contact in contacts {
                let mut attrs = String::new();
                if contact.favorite {
                    attrs.push_str(" data-favorite=\"true\"");
                }
                if contact.trashed {
                    attrs.push_str(" data-trashed=\"true\"");
                }
                s.push_str(&format!(
                    "<li class=\"contact\" data-contact-id=\"{}\" data-book-id=\"{}\"{}><span class=\"contact-name\">{}</span>",
                    escape_html(&contact.id),
                    escape_html(&contact.book_id),
                    attrs,
                    escape_html(&contact.fn_name)
                ));
                if let Some(org) = &contact.org {
                    s.push_str(&format!(
                        " <span class=\"contact-org\">{}</span>",
                        escape_html(org)
                    ));
                }
                if let Some(title) = &contact.title {
                    s.push_str(&format!(
                        " <span class=\"contact-title\">{}</span>",
                        escape_html(title)
                    ));
                }
                for email in &contact.emails {
                    s.push_str(&format!(
                        " <span class=\"contact-email\" data-kind=\"{}\">{}</span>",
                        escape_html(&email.kind),
                        escape_html(&email.value)
                    ));
                }
                for phone in &contact.phones {
                    s.push_str(&format!(
                        " <span class=\"contact-phone\" data-kind=\"{}\">{}</span>",
                        escape_html(&phone.kind),
                        escape_html(&phone.value)
                    ));
                }
                if !contact.groups.is_empty() {
                    s.push_str(&format!(
                        " <span class=\"contact-groups\">{}</span>",
                        escape_html(&contact.groups.join(", "))
                    ));
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Photos timeline list view (W6 slice, driver run
    /// 2026-12-04): the photos handed in, in the caller's order —
    /// escaped filename, mime type, pixel dimensions when both are
    /// known, and the effective date (capture time when known,
    /// else import time). The Drive blob reference is never
    /// rendered (it is an opaque locator, not display data);
    /// favorite and archived photos render marked, never hidden
    /// silently. No photos at all renders the named `photos`
    /// empty state.
    pub fn render_photo_list(photos: &[PhotoView]) -> String {
        let mut s = String::from("<section class=\"photos\"><h2>Photos</h2>");
        if photos.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"photos\">No photos yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"photo-list\">");
            for photo in photos {
                let mut attrs = String::new();
                if photo.favorite {
                    attrs.push_str(" data-favorite=\"true\"");
                }
                if photo.archived {
                    attrs.push_str(" data-archived=\"true\"");
                }
                s.push_str(&format!(
                    "<li class=\"photo\" data-photo-id=\"{}\"{}><span class=\"photo-filename\">{}</span> <span class=\"photo-mime\">{}</span>",
                    escape_html(&photo.id),
                    attrs,
                    escape_html(&photo.filename),
                    escape_html(&photo.mime)
                ));
                if let (Some(w), Some(h)) = (photo.width, photo.height) {
                    s.push_str(&format!(
                        " <span class=\"photo-dimensions\">{}×{}</span>",
                        w, h
                    ));
                }
                s.push_str(&format!(
                    " <time class=\"photo-date\" datetime=\"{}\">{}</time>",
                    fmt_datetime(photo.effective_at()),
                    fmt_date(photo.effective_at())
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Docs document list view (W6 slice, driver run
    /// 2026-12-04): the documents handed in, in the caller's
    /// order — escaped title, block count, revision, the caller's
    /// access when the service reports it, and the last-modified
    /// date. The Drive node reference is never rendered (it is an
    /// opaque locator, not display data), and block bodies are
    /// content, never list data. No documents at all renders the
    /// named `docs` empty state.
    pub fn render_doc_list(docs: &[DocView]) -> String {
        let mut s = String::from("<section class=\"docs\"><h2>Docs</h2>");
        if docs.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"docs\">No documents yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"doc-list\">");
            for doc in docs {
                s.push_str(&format!(
                    "<li class=\"doc\" data-doc-id=\"{}\"><span class=\"doc-title\">{}</span> <span class=\"doc-blocks\">{} blocks</span> <span class=\"doc-revision\">r{}</span>",
                    escape_html(&doc.id),
                    escape_html(&doc.title),
                    doc.block_count,
                    doc.revision
                ));
                if let Some(access) = &doc.access {
                    s.push_str(&format!(
                        " <span class=\"doc-access\">{}</span>",
                        escape_html(access)
                    ));
                }
                s.push_str(&format!(
                    " <time class=\"doc-updated\" datetime=\"{}\">{}</time>",
                    fmt_datetime(doc.updated_at),
                    fmt_date(doc.updated_at)
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Sheets workbook list view (W6 slice, driver run
    /// 2026-12-05): the workbooks handed in, in the caller's
    /// order — escaped title, sheet count, escaped sheet names,
    /// the caller's access when the service reports it, and the
    /// last-modified date. Cell values are content, never list
    /// data. No workbooks at all renders the named `sheets`
    /// empty state.
    pub fn render_workbook_list(books: &[WorkbookView]) -> String {
        let mut s = String::from("<section class=\"sheets\"><h2>Sheets</h2>");
        if books.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"sheets\">No workbooks yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"workbook-list\">");
            for book in books {
                s.push_str(&format!(
                    "<li class=\"workbook\" data-workbook-id=\"{}\"><span class=\"workbook-title\">{}</span> <span class=\"workbook-sheets\">{} sheets</span>",
                    escape_html(&book.id),
                    escape_html(&book.title),
                    book.sheet_names.len()
                ));
                if !book.sheet_names.is_empty() {
                    s.push_str(" <span class=\"workbook-sheet-names\">");
                    let names: Vec<String> = book.sheet_names.iter().map(|n| escape_html(n)).collect();
                    s.push_str(&names.join(", "));
                    s.push_str("</span>");
                }
                if let Some(access) = &book.access {
                    s.push_str(&format!(
                        " <span class=\"workbook-access\">{}</span>",
                        escape_html(access)
                    ));
                }
                s.push_str(&format!(
                    " <time class=\"workbook-updated\" datetime=\"{}\">{}</time>",
                    fmt_datetime(book.updated_at),
                    fmt_date(book.updated_at)
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Aliases list view (W6 slice, driver run 2026-12-05): the
    /// aliases handed in, in the caller's order — escaped alias
    /// address, kind, state, label when present, escaped
    /// forwarding target, forward count, and the last-modified
    /// date. No aliases at all renders the named `aliases`
    /// empty state.
    pub fn render_alias_list(aliases: &[AliasView]) -> String {
        let mut s = String::from("<section class=\"aliases\"><h2>Aliases</h2>");
        if aliases.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"aliases\">No aliases yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"alias-list\">");
            for alias in aliases {
                s.push_str(&format!(
                    "<li class=\"alias\" data-alias-id=\"{}\"><span class=\"alias-address\">{}</span> <span class=\"alias-kind\">{}</span> <span class=\"alias-state\">{}</span>",
                    escape_html(&alias.id),
                    escape_html(&alias.address),
                    escape_html(&alias.kind),
                    escape_html(&alias.state)
                ));
                if let Some(label) = &alias.label {
                    s.push_str(&format!(
                        " <span class=\"alias-label\">{}</span>",
                        escape_html(label)
                    ));
                }
                s.push_str(&format!(
                    " <span class=\"alias-target\">{}</span> <span class=\"alias-forwards\">{} forwards</span>",
                    escape_html(&alias.target),
                    alias.forward_count
                ));
                s.push_str(&format!(
                    " <time class=\"alias-updated\" datetime=\"{}\">{}</time>",
                    fmt_datetime(alias.updated_at),
                    fmt_date(alias.updated_at)
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// VPN network list (W6): one row per network — escaped
    /// name, the server address and subnet when the service
    /// reports them, the listen port when present, the DNS
    /// addresses, and the peer (device) count, dated by the
    /// network's creation time. The server public key is
    /// never rendered: it is key material for config
    /// distribution, not list data. An empty list renders
    /// the named `vpn-networks` empty state.
    pub fn render_vpn_network_list(networks: &[VpnNetworkView]) -> String {
        let mut s = String::from("<section class=\"vpn\"><h2>VPN</h2>");
        if networks.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"vpn-networks\">No VPN networks yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"vpn-network-list\">");
            for net in networks {
                s.push_str(&format!(
                    "<li class=\"vpn-network\" data-network-id=\"{}\"><span class=\"vpn-network-name\">{}</span>",
                    escape_html(&net.id),
                    escape_html(&net.name)
                ));
                if let Some(address) = &net.address {
                    s.push_str(&format!(
                        " <span class=\"vpn-network-address\">{}</span>",
                        escape_html(address)
                    ));
                }
                if let Some(subnet) = &net.subnet {
                    s.push_str(&format!(
                        " <span class=\"vpn-network-subnet\">{}</span>",
                        escape_html(subnet)
                    ));
                }
                if let Some(port) = net.listen_port {
                    s.push_str(&format!(
                        " <span class=\"vpn-network-port\">Port {}</span>",
                        port
                    ));
                }
                if !net.dns.is_empty() {
                    let dns = net.dns.iter().map(|d| escape_html(d)).collect::<Vec<_>>().join(", ");
                    s.push_str(&format!(
                        " <span class=\"vpn-network-dns\">{}</span>",
                        dns
                    ));
                }
                s.push_str(&format!(
                    " <span class=\"vpn-peer-count\">{} peers</span>",
                    net.peer_count
                ));
                s.push_str(&format!(
                    " <time class=\"vpn-network-created\" datetime=\"{}\">{}</time>",
                    fmt_datetime(net.created_at),
                    fmt_date(net.created_at)
                ));
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Wallet account list (W6): one row per account — escaped
    /// account id and each asset's formatted balance (asset id
    /// and amount both escaped). The raw scaled balances never
    /// enter the view, and the account owner is never rendered:
    /// neither is list data. An empty list renders the named
    /// `wallet-accounts` empty state.
    pub fn render_wallet_account_list(accounts: &[WalletAccountView]) -> String {
        let mut s = String::from("<section class=\"wallet\"><h2>Wallet</h2>");
        if accounts.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"wallet-accounts\">No wallet accounts yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"wallet-account-list\">");
            for account in accounts {
                s.push_str(&format!(
                    "<li class=\"wallet-account\" data-account-id=\"{}\"><span class=\"wallet-account-id\">{}</span>",
                    escape_html(&account.id),
                    escape_html(&account.id)
                ));
                for (asset, amount) in &account.balances {
                    s.push_str(&format!(
                        " <span class=\"wallet-balance\"><span class=\"wallet-balance-asset\">{}</span> <span class=\"wallet-balance-amount\">{}</span></span>",
                        escape_html(asset),
                        escape_html(amount)
                    ));
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Meet meeting list (W6): one row per meeting — escaped
    /// title, lifecycle state, scheduled start/end as
    /// self-formatted times, the room id when the meeting is
    /// bound to a room, and waiting-room / locked /
    /// password-protected markers only when the corresponding
    /// flag is set. Password material never enters the view
    /// (the service exposes only `has_password`). An empty list
    /// renders the named `meet-meetings` empty state.
    pub fn render_meet_meeting_list(meetings: &[MeetMeetingView]) -> String {
        let mut s = String::from("<section class=\"meet\"><h2>Meet</h2>");
        if meetings.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"meet-meetings\">No meetings yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"meet-meeting-list\">");
            for meeting in meetings {
                s.push_str(&format!(
                    "<li class=\"meet-meeting\" data-meeting-id=\"{}\"><span class=\"meet-meeting-title\">{}</span> <span class=\"meet-meeting-state\">{}</span>",
                    escape_html(&meeting.id),
                    escape_html(&meeting.title),
                    escape_html(&meeting.state)
                ));
                s.push_str(&format!(
                    " <time class=\"meet-meeting-start\" datetime=\"{}\">{} {}</time>",
                    fmt_datetime(meeting.scheduled_start),
                    fmt_date(meeting.scheduled_start),
                    fmt_time(meeting.scheduled_start)
                ));
                s.push_str(&format!(
                    "–<time class=\"meet-meeting-end\" datetime=\"{}\">{} {}</time>",
                    fmt_datetime(meeting.scheduled_end),
                    fmt_date(meeting.scheduled_end),
                    fmt_time(meeting.scheduled_end)
                ));
                if let Some(room_id) = &meeting.room_id {
                    s.push_str(&format!(
                        " <span class=\"meet-meeting-room\">{}</span>",
                        escape_html(room_id)
                    ));
                }
                if meeting.waiting_room {
                    s.push_str(" <span class=\"meet-meeting-waiting-room\">Waiting room</span>");
                }
                if meeting.locked {
                    s.push_str(" <span class=\"meet-meeting-locked\">Locked</span>");
                }
                if meeting.has_password {
                    s.push_str(
                        " <span class=\"meet-meeting-password\">Password protected</span>",
                    );
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Fax job list (W6): one row per job — escaped direction,
    /// sender, recipient, page count, service state, created
    /// date/time, and the contact label when present. Tenant
    /// identity, cover text, document metadata, and error
    /// detail never enter the view. An empty list renders the
    /// named `fax-jobs` empty state.
    pub fn render_fax_job_list(jobs: &[FaxJobView]) -> String {
        let mut s = String::from("<section class=\"fax\"><h2>Fax</h2>");
        if jobs.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"fax-jobs\">No faxes yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"fax-job-list\">");
            for job in jobs {
                s.push_str(&format!(
                    "<li class=\"fax-job\" data-fax-id=\"{}\"><span class=\"fax-job-direction\">{}</span> <span class=\"fax-job-from\">{}</span> <span class=\"fax-job-to\">{}</span> <span class=\"fax-job-pages\">{} pages</span> <span class=\"fax-job-state\">{}</span>",
                    escape_html(&job.id),
                    escape_html(&job.direction),
                    escape_html(&job.from),
                    escape_html(&job.to),
                    job.pages,
                    escape_html(&job.state)
                ));
                s.push_str(&format!(
                    " <time class=\"fax-job-created\" datetime=\"{}\">{} {}</time>",
                    fmt_datetime(job.created_at),
                    fmt_date(job.created_at),
                    fmt_time(job.created_at)
                ));
                if let Some(contact) = &job.contact {
                    s.push_str(&format!(
                        " <span class=\"fax-job-contact\">{}</span>",
                        escape_html(contact)
                    ));
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Authenticator device list (W6): one row per synced
    /// device — escaped name, enrolled date/time, last-sync
    /// date/time when the device has synced, and the revoked
    /// marker only when set. Account identity never enters the
    /// view, and no secret or key material exists in the device
    /// list shape. An empty list renders the named
    /// `authenticator-devices` empty state.
    pub fn render_authenticator_device_list(devices: &[AuthenticatorDeviceView]) -> String {
        let mut s = String::from("<section class=\"authenticator\"><h2>Authenticator</h2>");
        if devices.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"authenticator-devices\">No devices yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"authenticator-device-list\">");
            for device in devices {
                s.push_str(&format!(
                    "<li class=\"authenticator-device\" data-device-id=\"{}\"><span class=\"authenticator-device-name\">{}</span>",
                    escape_html(&device.id),
                    escape_html(&device.name)
                ));
                s.push_str(&format!(
                    " <time class=\"authenticator-device-enrolled\" datetime=\"{}\">Enrolled {} {}</time>",
                    fmt_datetime(device.enrolled_at),
                    fmt_date(device.enrolled_at),
                    fmt_time(device.enrolled_at)
                ));
                if let Some(last_sync) = device.last_sync_at {
                    s.push_str(&format!(
                        " <time class=\"authenticator-device-last-sync\" datetime=\"{}\">Last sync {} {}</time>",
                        fmt_datetime(last_sync),
                        fmt_date(last_sync),
                        fmt_time(last_sync)
                    ));
                }
                if device.revoked {
                    s.push_str(" <span class=\"authenticator-device-revoked\">Revoked</span>");
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Mail message list (W6): one row per message — escaped
    /// sender, recipients, and subject, the message date/time,
    /// the unread marker only when the message is unread, the
    /// starred marker only when set, and the attachment count
    /// only when the message carries attachments. Bodies never
    /// enter the list, and attachment blob references never
    /// enter the view at all. An empty list renders the named
    /// `mail-messages` empty state.
    pub fn render_mail_message_list(messages: &[MailMessageView]) -> String {
        let mut s = String::from("<section class=\"mail\"><h2>Mail</h2>");
        if messages.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"mail-messages\">No messages yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"mail-message-list\">");
            for message in messages {
                s.push_str(&format!(
                    "<li class=\"mail-message\" data-message-id=\"{}\"><span class=\"mail-message-from\">{}</span>",
                    escape_html(&message.id),
                    escape_html(&message.from)
                ));
                if !message.to.is_empty() {
                    s.push_str(&format!(
                        " <span class=\"mail-message-to\">{}</span>",
                        escape_html(&message.to.join(", "))
                    ));
                }
                s.push_str(&format!(
                    " <span class=\"mail-message-subject\">{}</span>",
                    escape_html(&message.subject)
                ));
                s.push_str(&format!(
                    " <time class=\"mail-message-date\" datetime=\"{}\">{} {}</time>",
                    fmt_datetime(message.date),
                    fmt_date(message.date),
                    fmt_time(message.date)
                ));
                if !message.read {
                    s.push_str(" <span class=\"mail-message-unread\">Unread</span>");
                }
                if message.starred {
                    s.push_str(" <span class=\"mail-message-starred\">Starred</span>");
                }
                if message.attachment_count > 0 {
                    s.push_str(&format!(
                        " <span class=\"mail-message-attachments\">{} attachments</span>",
                        message.attachment_count
                    ));
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Messaging conversation list (W6): one row per
    /// conversation — escaped local DID, remote party, and
    /// message count. Tenant identity never enters the view,
    /// and message bodies never enter the list. An empty list
    /// renders the named `messaging-conversations` empty state.
    pub fn render_messaging_conversation_list(conversations: &[MessagingConversationView]) -> String {
        let mut s = String::from("<section class=\"messaging\"><h2>Messaging</h2>");
        if conversations.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"messaging-conversations\">No conversations yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"messaging-conversation-list\">");
            for conversation in conversations {
                s.push_str(&format!(
                    "<li class=\"messaging-conversation\" data-conversation-id=\"{}\"><span class=\"messaging-conversation-local-did\">{}</span> <span class=\"messaging-conversation-remote-party\">{}</span> <span class=\"messaging-conversation-count\">{} messages</span></li>",
                    escape_html(&conversation.id),
                    escape_html(&conversation.local_did),
                    escape_html(&conversation.remote_party),
                    conversation.message_count
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Org list: escaped organization name, active member
    /// count, and created date. The owner account never
    /// enters this view (see [`OrgView`]), so it cannot be
    /// rendered. An empty list renders the named
    /// `orgs` empty state.
    pub fn render_org_list(orgs: &[OrgView]) -> String {
        let mut s = String::from("<section class=\"org\"><h2>Org</h2>");
        if orgs.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"orgs\">No organizations yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"org-list\">");
            for org in orgs {
                s.push_str(&format!(
                    "<li class=\"org-entry\" data-org-id=\"{}\"><span class=\"org-name\">{}</span> <span class=\"org-member-count\">{} members</span> <time class=\"org-created\" datetime=\"{}\">{}</time></li>",
                    escape_html(&org.id),
                    escape_html(&org.name),
                    org.member_count,
                    fmt_datetime(org.created_at),
                    fmt_date(org.created_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Assistant conversation list: escaped title (or the
    /// untitled marker when the conversation carries no
    /// title), session mode, message count, and last-updated
    /// date. The owner account never enters this view (see
    /// [`AssistantConversationView`]), so it cannot be
    /// rendered, and message bodies never enter the list.
    /// An empty list renders the named
    /// `assistant-conversations` empty state.
    pub fn render_assistant_conversation_list(conversations: &[AssistantConversationView]) -> String {
        let mut s = String::from("<section class=\"assistant\"><h2>Assistant</h2>");
        if conversations.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"assistant-conversations\">No conversations yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"assistant-conversation-list\">");
            for conversation in conversations {
                let title = conversation.title.as_deref().filter(|v| !v.is_empty()).unwrap_or("(untitled)");
                s.push_str(&format!(
                    "<li class=\"assistant-conversation\" data-conversation-id=\"{}\"><span class=\"assistant-conversation-title\">{}</span> <span class=\"assistant-conversation-mode\">{}</span> <span class=\"assistant-conversation-count\">{} messages</span> <time class=\"assistant-conversation-updated\" datetime=\"{}\">{}</time></li>",
                    escape_html(&conversation.id),
                    escape_html(title),
                    escape_html(&conversation.session_mode),
                    conversation.message_count,
                    fmt_datetime(conversation.updated_at),
                    fmt_date(conversation.updated_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Phone number list: escaped DID, kind, carrier, CNAM
    /// when present, rate center when present, the
    /// fax-capable marker only when set, and E911 status.
    /// The tenant identity and assignee never enter this
    /// view (see [`PhoneNumberView`]), so they cannot be
    /// rendered. An empty list renders the named
    /// `phone-numbers` empty state.
    pub fn render_phone_number_list(numbers: &[PhoneNumberView]) -> String {
        let mut s = String::from("<section class=\"phone\"><h2>Phone</h2>");
        if numbers.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"phone-numbers\">No phone numbers yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"phone-number-list\">");
            for number in numbers {
                s.push_str(&format!(
                    "<li class=\"phone-number\" data-phone-did=\"{}\"><span class=\"phone-number-did\">{}</span> <span class=\"phone-number-kind\">{}</span> <span class=\"phone-number-carrier\">{}</span>",
                    escape_html(&number.did),
                    escape_html(&number.did),
                    escape_html(&number.kind),
                    escape_html(&number.carrier)
                ));
                if let Some(cnam) = &number.cnam {
                    s.push_str(&format!(
                        " <span class=\"phone-number-cnam\">{}</span>",
                        escape_html(cnam)
                    ));
                }
                if let Some(rate_center) = &number.rate_center {
                    s.push_str(&format!(
                        " <span class=\"phone-number-rate-center\">{}</span>",
                        escape_html(rate_center)
                    ));
                }
                if number.fax_capable {
                    s.push_str(" <span class=\"phone-number-fax\">Fax capable</span>");
                }
                s.push_str(&format!(
                    " <span class=\"phone-number-e911\">{}</span></li>",
                    escape_html(&number.e911_status)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Voicemail message list: escaped caller, the callee
    /// extension when present, the message state, the duration
    /// only when the depositing adapter reported it (the
    /// service never invents one), and the deposit date/time.
    /// The tenant identity, box identity, audio reference, and
    /// transcript reference never enter this view (see
    /// [`VoicemailMessageView`]), so they cannot be rendered,
    /// and no audio is claimed — the service serves metadata
    /// only. An empty list renders the named
    /// `voicemail-messages` empty state.
    pub fn render_voicemail_message_list(messages: &[VoicemailMessageView]) -> String {
        let mut s = String::from("<section class=\"voicemail\"><h2>Voicemail</h2>");
        if messages.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"voicemail-messages\">No voicemail messages yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"voicemail-message-list\">");
            for message in messages {
                s.push_str(&format!(
                    "<li class=\"voicemail-message\" data-message-id=\"{}\"><span class=\"voicemail-message-caller\">{}</span>",
                    escape_html(&message.id),
                    escape_html(&message.caller)
                ));
                if let Some(callee) = &message.callee_extension {
                    s.push_str(&format!(
                        " <span class=\"voicemail-message-callee\">{}</span>",
                        escape_html(callee)
                    ));
                }
                s.push_str(&format!(
                    " <span class=\"voicemail-message-state\">{}</span>",
                    escape_html(&message.state)
                ));
                if let Some(duration) = message.duration_secs {
                    s.push_str(&format!(
                        " <span class=\"voicemail-message-duration\">{}s</span>",
                        duration
                    ));
                }
                s.push_str(&format!(
                    " <time class=\"voicemail-message-created\" datetime=\"{}\">{}</time></li>",
                    fmt_datetime(message.created_at),
                    fmt_date(message.created_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Receptionist attendant list: escaped name, entry DID,
    /// the scheduled-hours marker only when the attendant is
    /// bound to an hours schedule, and the created date/time.
    /// The tenant identity, root menu, fallback action, and
    /// hours schedule id never enter this view (see
    /// [`ReceptionistAttendantView`]), so they cannot be
    /// rendered. An empty list renders the named
    /// `receptionist-attendants` empty state.
    pub fn render_receptionist_attendant_list(attendants: &[ReceptionistAttendantView]) -> String {
        let mut s = String::from("<section class=\"receptionist\"><h2>Receptionist</h2>");
        if attendants.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"receptionist-attendants\">No receptionist attendants yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"receptionist-attendant-list\">");
            for attendant in attendants {
                s.push_str(&format!(
                    "<li class=\"receptionist-attendant\" data-attendant-id=\"{}\"><span class=\"receptionist-attendant-name\">{}</span> <span class=\"receptionist-attendant-did\">{}</span>",
                    escape_html(&attendant.id),
                    escape_html(&attendant.name),
                    escape_html(&attendant.entry_did)
                ));
                if attendant.has_hours_schedule {
                    s.push_str(" <span class=\"receptionist-attendant-hours\">Scheduled hours</span>");
                }
                s.push_str(&format!(
                    " <time class=\"receptionist-attendant-created\" datetime=\"{}\">{}</time></li>",
                    fmt_datetime(attendant.created_at),
                    fmt_date(attendant.created_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Account security event list: escaped event kind,
    /// device when the event carries one, the
    /// location-observed marker only when a location was
    /// observed, and the event date/time. The raw IP
    /// coordinates never enter this view (see
    /// [`AccountSecurityEventView`]), so they cannot be
    /// rendered. An empty list renders the named
    /// `account-security-events` empty state.
    pub fn render_account_security_event_list(events: &[AccountSecurityEventView]) -> String {
        let mut s = String::from("<section class=\"account\"><h2>Account</h2>");
        if events.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"account-security-events\">No account security events yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"account-security-event-list\">");
            for event in events {
                s.push_str(&format!(
                    "<li class=\"account-security-event\"><span class=\"account-security-event-kind\">{}</span>",
                    escape_html(&event.kind)
                ));
                if let Some(device) = &event.device_id {
                    s.push_str(&format!(
                        " <span class=\"account-security-event-device\">{}</span>",
                        escape_html(device)
                    ));
                }
                if event.has_geo {
                    s.push_str(" <span class=\"account-security-event-geo\">Location observed</span>");
                }
                s.push_str(&format!(
                    " <time class=\"account-security-event-at\" datetime=\"{}\">{}</time></li>",
                    fmt_datetime(event.at),
                    fmt_date(event.at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Breach finding list: escaped breach name, affected
    /// identifier, and breach date; the severity only when
    /// the feed reported one, the exposed data classes only
    /// when the feed named any, and the acknowledged marker
    /// only when the finding was acknowledged. The feed
    /// source, breach record id, reference URL, and matching
    /// watch ids never enter this view (see
    /// [`BreachFindingView`]), so they cannot be rendered.
    /// An empty list renders the named `breach-findings`
    /// empty state.
    pub fn render_breach_finding_list(findings: &[BreachFindingView]) -> String {
        let mut s = String::from("<section class=\"breach-watch\"><h2>Breach Watch</h2>");
        if findings.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"breach-findings\">No breach findings yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"breach-finding-list\">");
            for finding in findings {
                s.push_str(&format!(
                    "<li class=\"breach-finding\"><span class=\"breach-finding-name\">{}</span> <span class=\"breach-finding-identifier\">{}</span> <span class=\"breach-finding-date\">{}</span>",
                    escape_html(&finding.breach_name),
                    escape_html(&finding.identifier),
                    escape_html(&finding.breach_date)
                ));
                if let Some(severity) = &finding.severity {
                    s.push_str(&format!(
                        " <span class=\"breach-finding-severity\">{}</span>",
                        escape_html(severity)
                    ));
                }
                if !finding.data_classes.is_empty() {
                    let classes: Vec<String> =
                        finding.data_classes.iter().map(|c| escape_html(c)).collect();
                    s.push_str(&format!(
                        " <span class=\"breach-finding-data-classes\">{}</span>",
                        classes.join(", ")
                    ));
                }
                if finding.acked {
                    s.push_str(" <span class=\"breach-finding-acked\">Acknowledged</span>");
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// DNS filter profile list: escaped profile name, the
    /// filter mode the service reports, and the created
    /// date/time. The profile id and the owning account id
    /// never enter this view (see [`DnsProfileView`]), so
    /// they cannot be rendered; subscriptions, custom
    /// rules, and the query log are profile detail, never
    /// list data. An empty list renders the named
    /// `dns-profiles` empty state.
    pub fn render_dns_profile_list(profiles: &[DnsProfileView]) -> String {
        let mut s = String::from("<section class=\"dns-filter\"><h2>DNS Filter</h2>");
        if profiles.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"dns-profiles\">No DNS filter profiles yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"dns-profile-list\">");
            for profile in profiles {
                s.push_str(&format!(
                    "<li class=\"dns-profile\"><span class=\"dns-profile-name\">{}</span> <span class=\"dns-profile-mode\">{}</span>",
                    escape_html(&profile.name),
                    escape_html(&profile.mode)
                ));
                s.push_str(&format!(
                    " <time class=\"dns-profile-created\" datetime=\"{}\">{}</time></li>",
                    fmt_datetime(profile.created_at),
                    fmt_date(profile.created_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// Writer transcription job list: escaped source kind,
    /// language preference, and lifecycle state, the
    /// diarization marker only when diarization is set, and
    /// the created date/time. The job owner and the source
    /// blob reference never enter this view (see
    /// [`WriterJobView`]), so they cannot be rendered;
    /// transcript content is content, never list data. An
    /// empty list renders the named `writer-jobs` empty state.
    pub fn render_writer_job_list(jobs: &[WriterJobView]) -> String {
        let mut s = String::from("<section class=\"writer\"><h2>Writer</h2>");
        if jobs.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"writer-jobs\">No transcription jobs yet.</p>",
            );
        } else {
            s.push_str("<ul class=\"writer-job-list\">");
            for job in jobs {
                s.push_str(&format!(
                    "<li class=\"writer-job\"><span class=\"writer-job-source-kind\">{}</span> <span class=\"writer-job-language\">{}</span> <span class=\"writer-job-state\">{}</span>",
                    escape_html(&job.source_kind),
                    escape_html(&job.language),
                    escape_html(&job.state)
                ));
                if job.diarization {
                    s.push_str(" <span class=\"writer-job-diarization\">Diarization</span>");
                }
                s.push_str(&format!(
                    " <time class=\"writer-job-created\" datetime=\"{}\">{}</time></li>",
                    fmt_datetime(job.created_at),
                    fmt_date(job.created_at)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }

    /// One labelled field row of the item detail view. `value_html`
    /// is already escaped (or a masked marker) by the caller.
    fn detail_field(label: &str, value_html: String) -> String {
        format!(
            "<p class=\"pass-field\"><span class=\"pass-field-label\">{}</span> <span class=\"pass-field-value\">{}</span></p>",
            escape_html(label),
            value_html
        )
    }

    /// A secret's rendered form: the masked marker plus whether a
    /// value is set. The value itself is never interpolated.
    fn masked_secret(kind: &str, is_set: bool) -> String {
        if is_set {
            format!("<span class=\"pass-secret\" data-secret=\"{kind}\">{MASKED} (set)</span>")
        } else {
            "(not set)".to_string()
        }
    }

    fn render_custom_fields(fields: &[CustomField]) -> String {
        if fields.is_empty() {
            return String::new();
        }
        let mut s = String::from("<ul class=\"pass-custom-fields\">");
        for field in fields {
            let value = if field.concealed {
                masked_secret("custom-field", true)
            } else {
                escape_html(&field.value)
            };
            s.push_str(&format!(
                "<li class=\"pass-custom-field\"><span class=\"pass-field-label\">{}</span> <span class=\"pass-field-value\">{}</span></li>",
                escape_html(&field.name),
                value
            ));
        }
        s.push_str("</ul>");
        s
    }

    /// Item detail view (P-4): one decrypted item, field by field,
    /// under the secret-masking discipline above. Non-secret content
    /// (names, usernames, URIs, note text, identity fields, SSH
    /// public material, passkey relying-party id) is rendered
    /// escaped; secrets render only as masked set/not-set markers,
    /// and a card number renders masked except its last four digits.
    pub fn render_pass_item_detail(item: &Item) -> String {
        let kind = item.data.kind();
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"pass-item-detail\" data-item-id=\"{}\" data-kind=\"{}\"><h2>{}</h2>",
            escape_html(&item.id),
            pass_kind_slug(kind),
            escape_html(item_data_name(&item.data))
        ));
        s.push_str(&format!(
            "<p class=\"pass-item-kind\">{}</p>",
            pass_kind_label(kind)
        ));
        match &item.data {
            ItemData::Login(d) => {
                if let Some(username) = &d.username {
                    s.push_str(&detail_field("Username", escape_html(username)));
                }
                s.push_str(&detail_field(
                    "Password",
                    masked_secret("password", d.password.as_deref().is_some_and(|p| !p.is_empty())),
                ));
                if !d.uris.is_empty() {
                    let mut list = String::from("<ul class=\"pass-uris\">");
                    for uri in &d.uris {
                        list.push_str(&format!("<li>{}</li>", escape_html(uri)));
                    }
                    list.push_str("</ul>");
                    s.push_str(&detail_field("Websites", list));
                }
                s.push_str(&detail_field(
                    "Integrated TOTP",
                    if d.totp_secret.as_deref().is_some_and(|t| !t.is_empty()) {
                        "configured (secret never rendered)".to_string()
                    } else {
                        "not configured".to_string()
                    },
                ));
                if let Some(notes) = &d.notes {
                    s.push_str(&detail_field("Notes", escape_html(notes)));
                }
                s.push_str(&render_custom_fields(&d.custom_fields));
            }
            ItemData::SecureNote(d) => {
                s.push_str(&format!(
                    "<div class=\"pass-note-text\">{}</div>",
                    escape_html(&d.text)
                ));
            }
            ItemData::Card(d) => {
                s.push_str(&detail_field("Cardholder", escape_html(&d.holder)));
                if let Some(brand) = &d.brand {
                    s.push_str(&detail_field("Brand", escape_html(brand)));
                }
                let digits: String = d.number.chars().filter(|c| c.is_ascii_digit()).collect();
                let number_html = if digits.len() >= 4 {
                    format!(
                        "<span class=\"pass-secret\" data-secret=\"card-number\">{MASKED} {}</span>",
                        escape_html(&digits[digits.len() - 4..])
                    )
                } else {
                    masked_secret("card-number", !digits.is_empty())
                };
                s.push_str(&detail_field("Number", number_html));
                s.push_str(&detail_field(
                    "Expiry",
                    format!("{:02}/{}", d.exp_month, d.exp_year),
                ));
                s.push_str(&detail_field(
                    "Security code",
                    masked_secret("card-code", d.code.as_deref().is_some_and(|c| !c.is_empty())),
                ));
                if let Some(notes) = &d.notes {
                    s.push_str(&detail_field("Notes", escape_html(notes)));
                }
            }
            ItemData::Identity(d) => {
                if let Some(full_name) = &d.full_name {
                    s.push_str(&detail_field("Full name", escape_html(full_name)));
                }
                if let Some(email) = &d.email {
                    s.push_str(&detail_field("Email", escape_html(email)));
                }
                if let Some(phone) = &d.phone {
                    s.push_str(&detail_field("Phone", escape_html(phone)));
                }
                if let Some(address) = &d.address {
                    s.push_str(&detail_field("Address", escape_html(address)));
                }
                s.push_str(&render_custom_fields(&d.custom_fields));
            }
            ItemData::Totp(d) => {
                if let Some(issuer) = &d.issuer {
                    s.push_str(&detail_field("Issuer", escape_html(issuer)));
                }
                if let Some(account) = &d.account {
                    s.push_str(&detail_field("Account", escape_html(account)));
                }
                s.push_str(&detail_field(
                    "Secret",
                    masked_secret("totp-secret", !d.secret.is_empty()),
                ));
                s.push_str(&detail_field("Digits", d.digits.to_string()));
                s.push_str(&detail_field("Period (seconds)", d.period.to_string()));
            }
            ItemData::SshKey(d) => {
                if let Some(fingerprint) = &d.fingerprint {
                    s.push_str(&detail_field("Fingerprint", escape_html(fingerprint)));
                }
                if let Some(public_key) = &d.public_key {
                    s.push_str(&detail_field(
                        "Public key",
                        format!("<code>{}</code>", escape_html(public_key)),
                    ));
                }
                s.push_str(&detail_field(
                    "Private key",
                    masked_secret("ssh-private-key", !d.private_key.is_empty()),
                ));
            }
            ItemData::Passkey(d) => {
                s.push_str(&detail_field("Relying party", escape_html(&d.rp_id)));
                s.push_str(&detail_field("Sign count", d.sign_count.to_string()));
                s.push_str(&detail_field(
                    "Credential material",
                    format!(
                        "<span class=\"pass-secret\" data-secret=\"passkey-material\">{MASKED} (credential id {} bytes, private key {} bytes; never rendered)</span>",
                        d.credential_id.len(),
                        d.private_key.len()
                    ),
                ));
            }
        }
        s.push_str(&format!(
            "<p class=\"pass-item-times\">Created <time datetime=\"{}\">{}</time> \u{00b7} Updated <time datetime=\"{}\">{}</time></p>",
            fmt_datetime(item.created_at),
            fmt_datetime(item.created_at),
            fmt_datetime(item.updated_at),
            fmt_datetime(item.updated_at)
        ));
        s.push_str("</section>");
        s
    }

    fn render_health_rule(slug: &str, label: &str, count: usize, ids: &[String]) -> String {
        let mut s = format!(
            "<li class=\"health-rule\" data-rule=\"{slug}\" data-count=\"{count}\"><span class=\"health-rule-label\">{label}</span> <span class=\"health-rule-count\">{count}</span>"
        );
        if !ids.is_empty() {
            s.push_str("<ul class=\"health-affected\">");
            for id in ids {
                s.push_str(&format!(
                    "<li data-item-id=\"{}\">{}</li>",
                    escape_html(id),
                    escape_html(id)
                ));
            }
            s.push_str("</ul>");
        }
        s.push_str("</li>");
        s
    }

    /// Health-report dashboard view (P-9): the core
    /// [`HealthReport`] rendered exactly — totals from the report's
    /// own fields, one row per rule with the report's count and the
    /// report's affected item ids (ids only; the report carries no
    /// password material and neither does this rendering). The
    /// breach line is honest by construction: when the report says
    /// no breach check was performed (always, in this core), the
    /// dashboard says so and never presents a compromised count as
    /// a checked result.
    pub fn render_pass_health_dashboard(report: &HealthReport) -> String {
        let mut s = String::from("<section class=\"pass-health\"><h2>Vault health</h2>");
        s.push_str(&format!(
            "<p class=\"health-total\" data-total-items=\"{}\" data-login-items=\"{}\" data-total-issues=\"{}\">{} item(s), {} login(s), {} issue(s)</p>",
            report.total_items,
            report.login_items,
            report.total_issues(),
            report.total_items,
            report.login_items,
            report.total_issues()
        ));
        s.push_str("<ul class=\"health-rules\">");
        s.push_str(&render_health_rule(
            "weak",
            "Weak passwords",
            report.weak_passwords,
            &report.weak_password_ids,
        ));
        s.push_str(&render_health_rule(
            "reused",
            "Reused passwords",
            report.reused_passwords,
            &report.reused_password_ids,
        ));
        s.push_str(&render_health_rule(
            "missing-totp",
            "Missing TOTP",
            report.missing_totp,
            &report.missing_totp_ids,
        ));
        s.push_str(&render_health_rule(
            "old",
            "Old passwords",
            report.old_passwords,
            &report.old_password_ids,
        ));
        s.push_str("</ul>");
        if report.breach_check_performed {
            s.push_str(&format!(
                "<p class=\"health-breach\" data-breach-check=\"performed\">Breach check performed: {} compromised item(s).</p>",
                report.compromised_items
            ));
        } else {
            s.push_str(
                "<p class=\"health-breach\" data-breach-check=\"not-performed\">Breach check not performed: this report performs no breach-corpus lookup (that is the breach-watch service\u{2019}s job), so no compromised count is claimed.</p>",
            );
        }
        s.push_str("</section>");
        s
    }

    // -------------------------------------------------------------------
    // Pass screen layer completion (W2, driver run 2026-11-28):
    // item edit form, password generator screen, import screens
    // -------------------------------------------------------------------
    //
    // These renderers close the W2 vault-screen remainders named in
    // this crate's header docs: the item view/edit surface (the edit
    // form beside the L-R2 detail view), the generator screen (over
    // `il_pass_core::generate_password` / `generate_passphrase` —
    // the caller generates; the renderer is pure), and the import UI
    // wired to the W1/P-14 endpoint (the form the export JSON is
    // pasted/submitted into, plus the reconciliation report screen
    // rendering the [`ImportReport`] that
    // [`super::PassModule::import_proton`] returns).
    //
    // EDIT-FORM SECRET DISCIPLINE: the form NEVER pre-fills a secret.
    // Password, TOTP-secret, card-number/code, SSH-private-key and
    // concealed-custom-field inputs render EMPTY with a
    // set/not-set status attribute and a "leave blank to keep"
    // placeholder — the same masking discipline as the detail view,
    // extended to form values (a secret in a `value` attribute is
    // still a secret in the HTML). Non-secret fields pre-fill
    // escaped, in text and attribute values alike. Passkey items
    // render no edit form at all: they are created by the P-3
    // registration ceremony, and the screen says so instead of
    // offering fields that could corrupt credential material.
    //
    // The generator candidate is the ONE value rendered in full by
    // design: it is a fresh candidate the user is meant to read and
    // copy, generated by the caller from the core generators — it is
    // not a stored vault secret. It is still escaped like everything
    // else (generated symbols include `<` and `>`).

    /// One text input row of the edit form (value pre-filled,
    /// escaped).
    fn edit_text_field(name: &str, label: &str, value: &str) -> String {
        format!(
            "<p class=\"pass-edit-field\"><label>{} <input type=\"text\" name=\"{}\" value=\"{}\"></label></p>",
            escape_html(label),
            escape_html(name),
            escape_html(value)
        )
    }

    /// One optional text input row; `None` renders an empty input.
    fn edit_optional_field(name: &str, label: &str, value: Option<&str>) -> String {
        edit_text_field(name, label, value.unwrap_or(""))
    }

    /// One secret input row of the edit form: ALWAYS empty, carrying
    /// only whether a value is currently set.
    fn edit_secret_field(name: &str, label: &str, is_set: bool) -> String {
        format!(
            "<p class=\"pass-edit-field\"><label>{} <input type=\"password\" name=\"{}\" value=\"\" placeholder=\"{}\" data-secret-status=\"{}\"></label></p>",
            escape_html(label),
            escape_html(name),
            if is_set { "Leave blank to keep the current value" } else { "Not set" },
            if is_set { "set" } else { "not-set" }
        )
    }

    /// One textarea row of the edit form (content escaped).
    fn edit_textarea_field(name: &str, label: &str, value: &str) -> String {
        format!(
            "<p class=\"pass-edit-field\"><label>{} <textarea name=\"{}\">{}</textarea></label></p>",
            escape_html(label),
            escape_html(name),
            escape_html(value)
        )
    }

    fn edit_custom_fields(fields: &[CustomField]) -> String {
        let mut s = String::new();
        for (idx, field) in fields.iter().enumerate() {
            let input_name = format!("custom_field_{idx}");
            if field.concealed {
                s.push_str(&edit_secret_field(&input_name, &field.name, true));
            } else {
                s.push_str(&edit_text_field(&input_name, &field.name, &field.value));
            }
        }
        s
    }

    /// Item edit form (W2): one decrypted item as an editable form,
    /// under the edit-form secret discipline above. The form carries
    /// the item id + kind as data attributes; field names are stable
    /// (`name`, `username`, `password`, `uris`, `totp_secret`,
    /// `notes`, `text`, `holder`, `number`, `exp_month`, `exp_year`,
    /// `code`, `brand`, `full_name`, `email`, `phone`, `address`,
    /// `issuer`, `account`, `secret`, `digits`, `period`,
    /// `public_key`, `fingerprint`, `private_key`,
    /// `custom_field_<n>`) so the shell's submit wiring maps them
    /// back onto `ItemData` without guessing.
    pub fn render_pass_item_edit_form(item: &Item) -> String {
        let kind = item.data.kind();
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"pass-item-edit\" data-item-id=\"{}\" data-kind=\"{}\"><h2>Edit {}</h2>",
            escape_html(&item.id),
            pass_kind_slug(kind),
            escape_html(item_data_name(&item.data))
        ));
        if let ItemData::Passkey(d) = &item.data {
            s.push_str(&detail_field("Relying party", escape_html(&d.rp_id)));
            s.push_str(&detail_field("Sign count", d.sign_count.to_string()));
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"pass-edit-passkey\">Passkey items are created by the registration ceremony and cannot be edited here.</p>",
            );
            s.push_str("</section>");
            return s;
        }
        s.push_str(&format!(
            "<form class=\"pass-item-edit-form\" data-item-id=\"{}\" data-kind=\"{}\" method=\"post\">",
            escape_html(&item.id),
            pass_kind_slug(kind)
        ));
        s.push_str(&edit_text_field("name", "Name", item_data_name(&item.data)));
        match &item.data {
            ItemData::Login(d) => {
                s.push_str(&edit_optional_field("username", "Username", d.username.as_deref()));
                s.push_str(&edit_secret_field(
                    "password",
                    "Password",
                    d.password.as_deref().is_some_and(|p| !p.is_empty()),
                ));
                s.push_str(&edit_textarea_field("uris", "Websites", &d.uris.join("\n")));
                s.push_str(&edit_secret_field(
                    "totp_secret",
                    "Integrated TOTP secret",
                    d.totp_secret.as_deref().is_some_and(|t| !t.is_empty()),
                ));
                s.push_str(&edit_textarea_field("notes", "Notes", d.notes.as_deref().unwrap_or("")));
                s.push_str(&edit_custom_fields(&d.custom_fields));
            }
            ItemData::SecureNote(d) => {
                s.push_str(&edit_textarea_field("text", "Note text", &d.text));
            }
            ItemData::Card(d) => {
                s.push_str(&edit_text_field("holder", "Cardholder", &d.holder));
                s.push_str(&edit_secret_field("number", "Number", !d.number.is_empty()));
                s.push_str(&edit_text_field("exp_month", "Expiry month", &d.exp_month.to_string()));
                s.push_str(&edit_text_field("exp_year", "Expiry year", &d.exp_year.to_string()));
                s.push_str(&edit_secret_field(
                    "code",
                    "Security code",
                    d.code.as_deref().is_some_and(|c| !c.is_empty()),
                ));
                s.push_str(&edit_optional_field("brand", "Brand", d.brand.as_deref()));
                s.push_str(&edit_textarea_field("notes", "Notes", d.notes.as_deref().unwrap_or("")));
            }
            ItemData::Identity(d) => {
                s.push_str(&edit_optional_field("full_name", "Full name", d.full_name.as_deref()));
                s.push_str(&edit_optional_field("email", "Email", d.email.as_deref()));
                s.push_str(&edit_optional_field("phone", "Phone", d.phone.as_deref()));
                s.push_str(&edit_textarea_field("address", "Address", d.address.as_deref().unwrap_or("")));
                s.push_str(&edit_custom_fields(&d.custom_fields));
            }
            ItemData::Totp(d) => {
                s.push_str(&edit_optional_field("issuer", "Issuer", d.issuer.as_deref()));
                s.push_str(&edit_optional_field("account", "Account", d.account.as_deref()));
                s.push_str(&edit_secret_field("secret", "Secret", !d.secret.is_empty()));
                s.push_str(&edit_text_field("digits", "Digits", &d.digits.to_string()));
                s.push_str(&edit_text_field("period", "Period (seconds)", &d.period.to_string()));
            }
            ItemData::SshKey(d) => {
                s.push_str(&edit_optional_field("fingerprint", "Fingerprint", d.fingerprint.as_deref()));
                s.push_str(&edit_textarea_field("public_key", "Public key", d.public_key.as_deref().unwrap_or("")));
                s.push_str(&edit_secret_field("private_key", "Private key", !d.private_key.is_empty()));
            }
            ItemData::Passkey(_) => unreachable!("passkey handled above the form"),
        }
        s.push_str("<p class=\"pass-edit-actions\"><button type=\"submit\">Save changes</button></p>");
        s.push_str("</form>");
        s.push_str(
            "<p class=\"pass-edit-note\">Secret fields are never pre-filled. Leave a secret field blank to keep its current value.</p>",
        );
        s.push_str("</section>");
        s
    }

    /// The generator screen's mode: a random password of `size`
    /// characters, or a passphrase of `size` words (the core
    /// generators' own parameter meanings).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GeneratorMode {
        Password,
        Passphrase,
    }

    impl GeneratorMode {
        pub fn slug(&self) -> &'static str {
            match self {
                GeneratorMode::Password => "password",
                GeneratorMode::Passphrase => "passphrase",
            }
        }
        pub fn label(&self) -> &'static str {
            match self {
                GeneratorMode::Password => "Password",
                GeneratorMode::Passphrase => "Passphrase",
            }
        }
    }

    /// Password generator screen (W2, P-5 screen surface): the
    /// candidate the CALLER produced via `il_pass_core`'s generators,
    /// shown in full in a read-only field for copying (see the
    /// discipline note above), with the mode/size/symbols it was
    /// generated under carried as data attributes. An empty candidate
    /// renders the named `pass-generator` empty state.
    pub fn render_pass_generator(
        candidate: &str,
        mode: GeneratorMode,
        size: usize,
        symbols: bool,
    ) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"pass-generator\" data-mode=\"{}\" data-size=\"{}\" data-symbols=\"{}\"><h2>Generate a {}</h2>",
            mode.slug(),
            size,
            symbols,
            mode.label().to_lowercase()
        ));
        if candidate.is_empty() {
            s.push_str(
                "<p class=\"empty-state\" data-empty-state=\"pass-generator\">No candidate generated yet.</p>",
            );
        } else {
            s.push_str(&format!(
                "<p class=\"pass-generator-candidate\"><label>Generated {} <input type=\"text\" name=\"candidate\" value=\"{}\" readonly></label></p>",
                mode.label().to_lowercase(),
                escape_html(candidate)
            ));
            s.push_str(&format!(
                "<p class=\"pass-generator-meta\">{} characters</p>",
                candidate.chars().count()
            ));
        }
        s.push_str("</section>");
        s
    }

    /// Import form (W2): the screen the Proton export is submitted
    /// through — a file picker plus a paste area for the export JSON,
    /// wired by the shell to [`super::PassModule::import_proton`]
    /// (which parses + encrypts client-side and POSTs only ciphertext
    /// to the W1/P-14 `/api/v1/import` endpoint). The form itself
    /// carries no data; encrypted exports are refused by the core
    /// parser, and the form says so up front.
    pub fn render_pass_import_form() -> String {
        let mut s = String::from("<section class=\"pass-import\"><h2>Import from Proton Pass</h2>");
        s.push_str("<form class=\"pass-import-form\" method=\"post\">");
        s.push_str(
            "<p class=\"pass-import-field\"><label>Export file <input type=\"file\" name=\"export_file\" accept=\".json,application/json\"></label></p>",
        );
        s.push_str(
            "<p class=\"pass-import-field\"><label>Or paste the export JSON <textarea name=\"export_json\"></textarea></label></p>",
        );
        s.push_str("<p class=\"pass-import-actions\"><button type=\"submit\">Import</button></p>");
        s.push_str("</form>");
        s.push_str(
            "<p class=\"pass-import-note\">The export is parsed and encrypted on this device; only ciphertext is sent to the server. Encrypted exports are refused — export an unencrypted JSON from Proton Pass.</p>",
        );
        s.push_str("</section>");
        s
    }

    /// Import report screen (W2): the [`ImportReport`] rendered
    /// exactly — every count from the report's own fields, the
    /// stored-item total and reconciliation verdict from the
    /// report's own methods, and every skip reason (escaped). A
    /// non-reconciling report renders its verdict as FAILED, never
    /// rounded up to success.
    pub fn render_pass_import_report(report: &ImportReport) -> String {
        let reconciles = report.reconciles();
        let mut s = String::new();
        s.push_str(&format!(
            "<section class=\"pass-import-report\" data-vaults-seen=\"{}\" data-items-seen=\"{}\" data-items-imported=\"{}\" data-items-skipped=\"{}\" data-extra-items=\"{}\" data-stored-items=\"{}\" data-reconciles=\"{}\"><h2>Import report</h2>",
            report.vaults_seen,
            report.items_seen,
            report.items_imported,
            report.items_skipped,
            report.extra_items_created,
            report.stored_item_count(),
            reconciles
        ));
        s.push_str(&format!(
            "<p class=\"import-summary\">{} vault(s) seen; {} item(s) seen, {} imported, {} skipped, {} extra item(s) created ({} stored item(s) in total).</p>",
            report.vaults_seen,
            report.items_seen,
            report.items_imported,
            report.items_skipped,
            report.extra_items_created,
            report.stored_item_count()
        ));
        s.push_str("<ul class=\"import-kinds\">");
        for (slug, label, count) in [
            ("logins", "Logins", report.logins),
            ("notes", "Notes", report.notes),
            ("cards", "Cards", report.cards),
            ("identities", "Identities", report.identities),
            ("totps", "TOTPs", report.totps),
        ] {
            s.push_str(&format!(
                "<li class=\"import-kind\" data-kind=\"{slug}\" data-count=\"{count}\"><span class=\"import-kind-label\">{label}</span> <span class=\"import-kind-count\">{count}</span></li>"
            ));
        }
        s.push_str("</ul>");
        if reconciles {
            s.push_str(
                "<p class=\"import-verdict\" data-verdict=\"reconciled\">Reconciled: every seen item is accounted for.</p>",
            );
        } else {
            s.push_str(
                "<p class=\"import-verdict\" data-verdict=\"failed\">FAILED to reconcile: seen items do not equal imported plus skipped.</p>",
            );
        }
        if report.skip_reasons.is_empty() {
            s.push_str("<p class=\"import-skips\">No items were skipped.</p>");
        } else {
            s.push_str("<ul class=\"import-skip-reasons\">");
            for reason in &report.skip_reasons {
                s.push_str(&format!("<li>{}</li>", escape_html(reason)));
            }
            s.push_str("</ul>");
        }
        s.push_str("</section>");
        s
    }
}

// ---------------------------------------------------------------------------
// JSON → HTML export surface (lane L-R2) — the logic behind the Pass
// `wasm_bindgen` exports, kept OUTSIDE the cfg(wasm32) module so the
// native test suite covers it (the calendar stage-2 export joined
// this split 2026-12-11; no export parsing remains wasm-only).
// ---------------------------------------------------------------------------
//
// Each function takes the view data as JSON — the host page's side of
// the boundary, where the data has already been decrypted client-side
// by the module logic — and delegates to the stage-1 renderers above.
// A malformed payload yields a named error section (its message
// escaped through the render module's escaper), never a panic and
// never fabricated markup.

pub mod json_render {
    use super::render::{self, PassVaultEntry};
    use super::{HealthReport, Item, VaultRecord};
    use serde::Deserialize;

    fn error_section(message: &str) -> String {
        format!(
            "<section class=\"pass-error\"><p class=\"empty-state\" data-empty-state=\"error\">Invalid view-model JSON: {}</p></section>",
            render::escape_html(message)
        )
    }

    // Calendar agenda JSON bridge. Moved here from the wasm32-only
    // module (driver run 2026-12-11, W6 host-page exercise) so the
    // exact parsing the browser export runs is covered by native
    // tests; the wasm export is now a one-line delegate, like every
    // other export. Behaviour unchanged: same error section, same
    // field rules, same renderer.

    fn calendar_error_section(message: &str) -> String {
        format!(
            "<section class=\"calendar-error\"><p class=\"empty-state\" data-empty-state=\"error\">Invalid view-model JSON: {}</p></section>",
            render::escape_html(message)
        )
    }

    fn occurrence_from_json(row: &serde_json::Value) -> std::result::Result<super::CalendarOccurrence, String> {
        let field = |name: &str| -> std::result::Result<&serde_json::Value, String> {
            row.get(name).ok_or_else(|| format!("occurrence missing {name}"))
        };
        let text = |name: &str| -> std::result::Result<String, String> {
            field(name)?
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| format!("occurrence {name} is not a string"))
        };
        let int = |name: &str| -> std::result::Result<i64, String> {
            field(name)?.as_i64().ok_or_else(|| format!("occurrence {name} is not an integer"))
        };
        let opt_text = |name: &str| -> Option<String> {
            row.get(name).and_then(|v| v.as_str()).map(|s| s.to_string())
        };
        Ok(super::CalendarOccurrence {
            event_id: text("event_id")?,
            calendar_id: text("calendar_id")?,
            title: text("title")?,
            start: int("start")?,
            end: int("end")?,
            all_day: row.get("all_day").and_then(|v| v.as_bool()).unwrap_or(false),
            timezone: opt_text("timezone").unwrap_or_else(|| "UTC".to_string()),
            location: opt_text("location"),
            description: opt_text("description"),
        })
    }

    /// Render a calendar agenda view-model JSON to the stage-1
    /// agenda HTML string. Delegates to
    /// [`render::render_agenda`] over the agenda built by the same
    /// pure constructor the native client uses — no second view
    /// logic and no second renderer.
    pub fn render_calendar_agenda_json(json: &str) -> String {
        let parsed: serde_json::Value = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return calendar_error_section(&e.to_string()),
        };
        let range_start = match parsed.get("range_start").and_then(|v| v.as_i64()) {
            Some(v) => v,
            None => return calendar_error_section("missing integer range_start"),
        };
        let range_end = match parsed.get("range_end").and_then(|v| v.as_i64()) {
            Some(v) => v,
            None => return calendar_error_section("missing integer range_end"),
        };
        let rows = match parsed.get("occurrences").and_then(|v| v.as_array()) {
            Some(v) => v,
            None => return calendar_error_section("missing occurrences array"),
        };
        let mut occurrences = Vec::with_capacity(rows.len());
        for row in rows {
            match occurrence_from_json(row) {
                Ok(occ) => occurrences.push(occ),
                Err(message) => return calendar_error_section(&message),
            }
        }
        let agenda = super::agenda_from_occurrences(occurrences, range_start, range_end);
        render::render_agenda(&agenda)
    }

    #[derive(Deserialize)]
    struct VaultListJson {
        vaults: Vec<VaultJson>,
    }

    #[derive(Deserialize)]
    struct VaultJson {
        record: VaultRecord,
        name: String,
        items: Vec<Item>,
    }

    /// `{"vaults": [{"record": VaultRecord, "name": decrypted name,
    /// "items": [Item]}]}` → [`render::render_pass_vault_list`].
    pub fn render_pass_vault_list_json(json: &str) -> String {
        let parsed: VaultListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let entries: Vec<PassVaultEntry> = parsed
            .vaults
            .iter()
            .map(|v| PassVaultEntry { record: &v.record, name: &v.name, items: &v.items })
            .collect();
        render::render_pass_vault_list(&entries)
    }

    /// One decrypted [`Item`] as JSON → [`render::render_pass_item_detail`].
    pub fn render_pass_item_detail_json(json: &str) -> String {
        match serde_json::from_str::<Item>(json) {
            Ok(item) => render::render_pass_item_detail(&item),
            Err(e) => error_section(&e.to_string()),
        }
    }

    /// One core [`HealthReport`] as JSON →
    /// [`render::render_pass_health_dashboard`].
    pub fn render_pass_health_json(json: &str) -> String {
        match serde_json::from_str::<HealthReport>(json) {
            Ok(report) => render::render_pass_health_dashboard(&report),
            Err(e) => error_section(&e.to_string()),
        }
    }

    /// One decrypted [`Item`] as JSON →
    /// [`render::render_pass_item_edit_form`] (W2 screens).
    pub fn render_pass_item_edit_form_json(json: &str) -> String {
        match serde_json::from_str::<Item>(json) {
            Ok(item) => render::render_pass_item_edit_form(&item),
            Err(e) => error_section(&e.to_string()),
        }
    }

    #[derive(Deserialize)]
    struct GeneratorJson {
        candidate: String,
        mode: String,
        size: usize,
        #[serde(default)]
        symbols: bool,
    }

    /// `{"candidate": str, "mode": "password"|"passphrase",
    /// "size": usize, "symbols": bool}` →
    /// [`render::render_pass_generator`] (W2 screens). An unknown
    /// mode yields the named error section, never a guessed mode.
    pub fn render_pass_generator_json(json: &str) -> String {
        let parsed: GeneratorJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let mode = match parsed.mode.as_str() {
            "password" => render::GeneratorMode::Password,
            "passphrase" => render::GeneratorMode::Passphrase,
            other => return error_section(&format!("unknown generator mode {other}")),
        };
        render::render_pass_generator(&parsed.candidate, mode, parsed.size, parsed.symbols)
    }

    /// One core [`ImportReport`] as JSON →
    /// [`render::render_pass_import_report`] (W2 screens).
    pub fn render_pass_import_report_json(json: &str) -> String {
        match serde_json::from_str::<super::ImportReport>(json) {
            Ok(report) => render::render_pass_import_report(&report),
            Err(e) => error_section(&e.to_string()),
        }
    }

    /// The Drive service's node kind, exactly as
    /// `il-drive-core`'s `NodeKind` serializes (internally
    /// tagged on `type`, snake_case): `{"type": "folder"}`, or
    /// `{"type": "file", "size_bytes": .., "blob_ref": ..}`
    /// for a file. The blob reference is carried only to be
    /// dropped into the view — the renderer never renders it.
    #[derive(Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum DriveNodeKindJson {
        Folder,
        File {
            #[serde(default)]
            size_bytes: u64,
            #[serde(default)]
            blob_ref: String,
        },
    }

    #[derive(Deserialize)]
    struct DriveNodeJson {
        id: String,
        owner_id: String,
        #[serde(default)]
        parent: Option<String>,
        kind: DriveNodeKindJson,
        name: String,
        #[serde(default)]
        trashed: bool,
        #[serde(default)]
        effective_role: Option<String>,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        modified_at: i64,
    }

    /// `[Drive service node_json views]` →
    /// [`render::render_drive_node_list`] (W6 slice, driver run
    /// 2026-12-03; shape corrected 2026-12-16). The bridge's
    /// original `{"nodes": [...]}` envelope of flat view fields
    /// never matched the service: `GET /api/v1/children` on
    /// il-drive-service returns the bare array of its
    /// `node_json` views (the core `Node` serialization plus
    /// `effective_role`), whose kind is the nested `NodeKind`
    /// form above and whose parent field is named `parent`.
    /// The bridge maps that true shape onto the renderer's
    /// view: folder/file from the kind, the file size from the
    /// kind, `parent` as the parent id. Malformed JSON yields
    /// the named error section, never fabricated file markup.
    pub fn render_drive_node_list_json(json: &str) -> String {
        let parsed: Vec<DriveNodeJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let nodes: Vec<super::DriveNode> = parsed
            .into_iter()
            .map(|n| {
                let (is_folder, size_bytes, blob_ref) = match n.kind {
                    DriveNodeKindJson::Folder => (true, None, None),
                    DriveNodeKindJson::File {
                        size_bytes,
                        blob_ref,
                    } => (false, Some(size_bytes), Some(blob_ref)),
                };
                super::DriveNode {
                    id: n.id,
                    owner_id: n.owner_id,
                    parent_id: n.parent,
                    name: n.name,
                    is_folder,
                    size_bytes,
                    blob_ref,
                    trashed: n.trashed,
                    effective_role: n.effective_role,
                    created_at: n.created_at,
                    modified_at: n.modified_at,
                }
            })
            .collect();
        render::render_drive_node_list(&nodes)
    }

    #[derive(Deserialize)]
    struct ContactTypedValueJson {
        #[serde(default)]
        kind: String,
        value: String,
    }

    #[derive(Deserialize)]
    struct ContactJson {
        id: String,
        book_id: String,
        fn_name: String,
        #[serde(default)]
        org: Option<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        emails: Vec<ContactTypedValueJson>,
        #[serde(default)]
        phones: Vec<ContactTypedValueJson>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        photo_ref: Option<String>,
        #[serde(default)]
        favorite: bool,
        #[serde(default)]
        trashed: bool,
    }

    #[derive(Deserialize)]
    struct ContactListJson {
        contacts: Vec<ContactJson>,
    }

    /// `{"contacts": [Contact fields]}` →
    /// [`render::render_contact_list`] (W6 slice, driver run
    /// 2026-12-04). The input shape is the contacts service's
    /// contact view (the core record's fields plus its `favorite`
    /// / `trashed` markers); extra fields the service carries
    /// (etag, names, addresses, …) are ignored by serde, never
    /// rendered. Malformed JSON yields the named error section,
    /// never fabricated contact markup.
    pub fn render_contact_list_json(json: &str) -> String {
        let parsed: ContactListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let contacts: Vec<super::ContactView> = parsed
            .contacts
            .into_iter()
            .map(|c| super::ContactView {
                id: c.id,
                book_id: c.book_id,
                fn_name: c.fn_name,
                org: c.org,
                title: c.title,
                emails: c
                    .emails
                    .into_iter()
                    .map(|v| super::ContactTypedValue {
                        kind: v.kind,
                        value: v.value,
                    })
                    .collect(),
                phones: c
                    .phones
                    .into_iter()
                    .map(|v| super::ContactTypedValue {
                        kind: v.kind,
                        value: v.value,
                    })
                    .collect(),
                groups: c.groups,
                photo_ref: c.photo_ref,
                favorite: c.favorite,
                trashed: c.trashed,
            })
            .collect();
        render::render_contact_list(&contacts)
    }

    #[derive(Deserialize)]
    struct PhotoJson {
        id: String,
        #[serde(default)]
        owner: String,
        #[serde(default)]
        drive_blob_id: String,
        filename: String,
        #[serde(default)]
        mime: String,
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
        #[serde(default)]
        taken_at: Option<i64>,
        #[serde(default)]
        imported_at: i64,
        #[serde(default)]
        favorite: bool,
        #[serde(default)]
        archived: bool,
    }

    #[derive(Deserialize)]
    struct PhotoListJson {
        photos: Vec<PhotoJson>,
    }

    /// `{"photos": [Photo fields]}` →
    /// [`render::render_photo_list`] (W6 slice, driver run
    /// 2026-12-04). The input shape is the photos service's photo
    /// view; extra fields the service carries are ignored by
    /// serde, never rendered. Malformed JSON yields the named
    /// error section, never fabricated photo markup.
    pub fn render_photo_list_json(json: &str) -> String {
        let parsed: PhotoListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let photos: Vec<super::PhotoView> = parsed
            .photos
            .into_iter()
            .map(|p| super::PhotoView {
                id: p.id,
                owner: p.owner,
                drive_blob_id: p.drive_blob_id,
                filename: p.filename,
                mime: p.mime,
                width: p.width,
                height: p.height,
                taken_at: p.taken_at,
                imported_at: p.imported_at,
                favorite: p.favorite,
                archived: p.archived,
            })
            .collect();
        render::render_photo_list(&photos)
    }

    #[derive(Deserialize)]
    struct DocJson {
        id: String,
        #[serde(default)]
        owner: String,
        #[serde(default)]
        drive_node_id: Option<String>,
        title: String,
        /// The document's blocks: content, counted for the list
        /// view and never carried further.
        #[serde(default)]
        blocks: Vec<serde_json::Value>,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        updated_at: i64,
        #[serde(default)]
        revision: u64,
        #[serde(default)]
        access: Option<String>,
    }

    #[derive(Deserialize)]
    struct DocListJson {
        documents: Vec<DocJson>,
    }

    /// `{"documents": [Document fields + revision + access]}` →
    /// [`render::render_doc_list`] (W6 slice, driver run
    /// 2026-12-04). The input shape is the docs service's list
    /// view; extra fields the service carries are ignored by
    /// serde, never rendered. Malformed JSON yields the named
    /// error section, never fabricated document markup.
    pub fn render_doc_list_json(json: &str) -> String {
        let parsed: DocListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let docs: Vec<super::DocView> = parsed
            .documents
            .into_iter()
            .map(|d| super::DocView {
                id: d.id,
                owner: d.owner,
                drive_node_id: d.drive_node_id,
                title: d.title,
                block_count: d.blocks.len(),
                created_at: d.created_at,
                updated_at: d.updated_at,
                revision: d.revision,
                access: d.access,
            })
            .collect();
        render::render_doc_list(&docs)
    }

    #[derive(Deserialize)]
    struct WorkbookJson {
        id: String,
        #[serde(default)]
        owner: String,
        title: String,
        /// The workbook's sheet names: display data for the list
        /// view; cell values are never carried.
        #[serde(default)]
        sheets: Vec<String>,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        updated_at: i64,
        #[serde(default)]
        access: Option<String>,
    }

    #[derive(Deserialize)]
    struct WorkbookListJson {
        workbooks: Vec<WorkbookJson>,
    }

    /// `{"workbooks": [Workbook metadata fields]}` →
    /// [`render::render_workbook_list`] (W6 slice, driver run
    /// 2026-12-05). The input shape is the sheets service's list
    /// view (its `metadata_json` shape); extra fields the service
    /// carries (`sheet_count`, `grants`, the workbook body) are
    /// ignored by serde, never rendered — the sheet count is
    /// derived from the sheet names themselves. Malformed JSON
    /// yields the named error section, never fabricated workbook
    /// markup.
    pub fn render_workbook_list_json(json: &str) -> String {
        let parsed: WorkbookListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let books: Vec<super::WorkbookView> = parsed
            .workbooks
            .into_iter()
            .map(|b| super::WorkbookView {
                id: b.id,
                owner: b.owner,
                title: b.title,
                sheet_names: b.sheets,
                created_at: b.created_at,
                updated_at: b.updated_at,
                access: b.access,
            })
            .collect();
        render::render_workbook_list(&books)
    }

    #[derive(Deserialize)]
    struct AliasJson {
        id: String,
        #[serde(default)]
        account_id: String,
        address: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        state: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        forward_count: u64,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        updated_at: i64,
    }

    #[derive(Deserialize)]
    struct AliasListJson {
        aliases: Vec<AliasJson>,
    }

    /// `{"aliases": [Alias fields]}` →
    /// [`render::render_alias_list`] (W6 slice, driver run
    /// 2026-12-05). The input shape is the alias service's list
    /// view (its `alias_json` shape); extra fields the service
    /// carries (`reply_count`, `send_count`) are ignored by
    /// serde, never rendered. Malformed JSON yields the named
    /// error section, never fabricated alias markup.
    pub fn render_alias_list_json(json: &str) -> String {
        let parsed: AliasListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let aliases: Vec<super::AliasView> = parsed
            .aliases
            .into_iter()
            .map(|a| super::AliasView {
                id: a.id,
                account_id: a.account_id,
                address: a.address,
                kind: a.kind,
                target: a.target,
                state: a.state,
                label: a.label,
                forward_count: a.forward_count,
                created_at: a.created_at,
                updated_at: a.updated_at,
            })
            .collect();
        render::render_alias_list(&aliases)
    }

    #[derive(Deserialize)]
    struct VpnNetworkJson {
        id: String,
        #[serde(default)]
        owner: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        address: Option<String>,
        #[serde(default)]
        subnet: Option<String>,
        #[serde(default)]
        listen_port: Option<u16>,
        #[serde(default)]
        dns: Vec<String>,
        #[serde(default)]
        peer_count: usize,
        #[serde(default)]
        created_at: i64,
    }

    /// `[Network fields]` (the bare array the VPN control
    /// service's `GET /api/v1/networks` returns — its
    /// `network_json` records) →
    /// [`render::render_vpn_network_list`] (W6 slice, driver
    /// run 2026-12-05; shape corrected 2026-12-15: the bridge
    /// originally expected a `{"networks": [...]}` envelope
    /// the service never sent — the service's bare array is
    /// pinned by its own API tests, so the bridge now parses
    /// exactly what the service returns, like the Account
    /// Protection bridge). Extra fields the service carries
    /// (`server_public_key`, `addresses`) are ignored by
    /// serde, never rendered. Malformed JSON yields the
    /// named error section, never fabricated network markup.
    pub fn render_vpn_network_list_json(json: &str) -> String {
        let parsed: Vec<VpnNetworkJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let networks: Vec<super::VpnNetworkView> = parsed
            .into_iter()
            .map(|n| super::VpnNetworkView {
                id: n.id,
                owner: n.owner,
                name: n.name,
                address: n.address,
                subnet: n.subnet,
                listen_port: n.listen_port,
                dns: n.dns,
                peer_count: n.peer_count,
                created_at: n.created_at,
                server_public_key: String::new(),
            })
            .collect();
        render::render_vpn_network_list(&networks)
    }

    #[derive(Deserialize)]
    struct WalletAccountJson {
        id: String,
        #[serde(default)]
        owner: String,
        #[serde(default)]
        balances: std::collections::BTreeMap<String, String>,
    }

    #[derive(Deserialize)]
    struct WalletAccountListJson {
        accounts: Vec<WalletAccountJson>,
    }

    /// `{"accounts": [Account fields]}` ->
    /// [`render::render_wallet_account_list`] (W6 slice, driver
    /// run 2026-12-05). The input shape is the wallet service's
    /// list view (its `account_json` records); the raw
    /// `balances_scaled` integers are ignored by serde, never
    /// rendered. Balances render in asset-id order (the
    /// BTreeMap's order). Malformed JSON yields the named error
    /// section, never fabricated account markup.
    pub fn render_wallet_account_list_json(json: &str) -> String {
        let parsed: WalletAccountListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let accounts: Vec<super::WalletAccountView> = parsed
            .accounts
            .into_iter()
            .map(|a| super::WalletAccountView {
                id: a.id,
                owner: a.owner,
                balances: a.balances.into_iter().collect(),
            })
            .collect();
        render::render_wallet_account_list(&accounts)
    }

    #[derive(Deserialize)]
    struct MeetMeetingJson {
        id: String,
        #[serde(default)]
        title: String,
        #[serde(default)]
        state: String,
        #[serde(default)]
        scheduled_start: i64,
        #[serde(default)]
        scheduled_end: i64,
        #[serde(default)]
        room_id: Option<String>,
        #[serde(default)]
        waiting_room: bool,
        #[serde(default)]
        locked: bool,
        #[serde(default)]
        has_password: bool,
    }

    /// `[Meeting fields]` (a bare array, exactly as the Meet
    /// service's `GET /api/v1/meetings` returns its
    /// `meeting_json` records) ->
    /// [`render::render_meet_meeting_list`] (W6 slice, driver
    /// run 2026-12-06). The service's tenant/organizer identity
    /// fields, calendar-sync bookkeeping, recurrence detail,
    /// settings, and membership epoch are ignored by serde,
    /// never rendered. Malformed JSON yields the named error
    /// section, never fabricated meeting markup.
    pub fn render_meet_meeting_list_json(json: &str) -> String {
        let parsed: Vec<MeetMeetingJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let meetings: Vec<super::MeetMeetingView> = parsed
            .into_iter()
            .map(|m| super::MeetMeetingView {
                id: m.id,
                title: m.title,
                state: m.state,
                scheduled_start: m.scheduled_start,
                scheduled_end: m.scheduled_end,
                room_id: m.room_id,
                waiting_room: m.waiting_room,
                locked: m.locked,
                has_password: m.has_password,
            })
            .collect();
        render::render_meet_meeting_list(&meetings)
    }

    #[derive(Deserialize)]
    struct FaxJobJson {
        id: String,
        #[serde(default)]
        direction: String,
        #[serde(default)]
        from: String,
        #[serde(default)]
        to: String,
        #[serde(default)]
        pages: u32,
        #[serde(default)]
        state: String,
        #[serde(default)]
        created_at: i64,
        #[serde(default)]
        contact: Option<String>,
    }

    /// `[FaxJob fields]` (a bare array, exactly as the Fax
    /// service's `GET /api/v1/faxes` returns its job records)
    /// -> [`render::render_fax_job_list`] (W6 slice, driver
    /// run 2026-12-06). The service's tenant identity, cover
    /// text, document/attachment metadata, carrier
    /// bookkeeping, and error detail are ignored by serde,
    /// never rendered. Malformed JSON yields the named error
    /// section, never fabricated fax markup.
    pub fn render_fax_job_list_json(json: &str) -> String {
        let parsed: Vec<FaxJobJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let jobs: Vec<super::FaxJobView> = parsed
            .into_iter()
            .map(|j| super::FaxJobView {
                id: j.id,
                direction: j.direction,
                from: j.from,
                to: j.to,
                pages: j.pages,
                state: j.state,
                created_at: j.created_at,
                contact: j.contact,
            })
            .collect();
        render::render_fax_job_list(&jobs)
    }

    #[derive(Deserialize)]
    struct AuthenticatorDeviceJson {
        id: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        enrolled_at: i64,
        #[serde(default)]
        last_sync_at: Option<i64>,
        #[serde(default)]
        revoked: bool,
    }

    /// `[AuthenticatorDevice fields]` (a bare array, exactly as
    /// the Authenticator service's `GET /api/v1/devices` returns
    /// its `public_json` device records) ->
    /// [`render::render_authenticator_device_list`] (W6 slice,
    /// driver run 2026-12-06). The service's public view already
    /// omits the account identity; any extra fields are ignored
    /// by serde, never rendered. Malformed JSON yields the named
    /// error section, never fabricated device markup.
    pub fn render_authenticator_device_list_json(json: &str) -> String {
        let parsed: Vec<AuthenticatorDeviceJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let devices: Vec<super::AuthenticatorDeviceView> = parsed
            .into_iter()
            .map(|d| super::AuthenticatorDeviceView {
                id: d.id,
                name: d.name,
                enrolled_at: d.enrolled_at,
                last_sync_at: d.last_sync_at,
                revoked: d.revoked,
            })
            .collect();
        render::render_authenticator_device_list(&devices)
    }

    #[derive(Deserialize, Default)]
    struct MailFlagsJson {
        #[serde(default)]
        read: bool,
        #[serde(default)]
        starred: bool,
    }

    #[derive(Deserialize)]
    struct MailMessageJson {
        id: String,
        #[serde(default)]
        from: String,
        #[serde(default)]
        to: Vec<String>,
        #[serde(default)]
        subject: String,
        #[serde(default)]
        date: i64,
        #[serde(default)]
        flags: MailFlagsJson,
        #[serde(default)]
        attachments: Vec<serde_json::Value>,
    }

    #[derive(Deserialize)]
    struct MailMessageListJson {
        messages: Vec<MailMessageJson>,
    }

    /// `{"messages": [Message fields]}` (the envelope the Mail
    /// service's `GET /api/v1/messages` returns, each item in
    /// its `message_json` shape) ->
    /// [`render::render_mail_message_list`] (W6 slice, driver
    /// run 2026-12-06). Bodies, bcc, threading headers, send
    /// bookkeeping, and attachment records beyond their count
    /// are ignored by serde, never rendered. Malformed JSON
    /// yields the named error section, never fabricated mail
    /// markup.
    pub fn render_mail_message_list_json(json: &str) -> String {
        let parsed: MailMessageListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let messages: Vec<super::MailMessageView> = parsed
            .messages
            .into_iter()
            .map(|m| super::MailMessageView {
                id: m.id,
                from: m.from,
                to: m.to,
                subject: m.subject,
                date: m.date,
                read: m.flags.read,
                starred: m.flags.starred,
                attachment_count: m.attachments.len(),
            })
            .collect();
        render::render_mail_message_list(&messages)
    }

    #[derive(Deserialize)]
    struct MessagingConversationJson {
        id: String,
        #[serde(default)]
        local_did: String,
        #[serde(default)]
        remote_party: String,
        #[serde(default)]
        message_count: usize,
    }

    /// `[Conversation fields]` (the bare-array shape the
    /// Messaging service's `GET /api/v1/conversations`
    /// returns, each item in its `list_conversations` shape)
    /// -> [`render::render_messaging_conversation_list`]
    /// (W6 slice, driver run 2026-12-07). Tenant identity is
    /// ignored by serde, never rendered. Malformed JSON
    /// yields the named error section, never fabricated
    /// messaging markup.
    pub fn render_messaging_conversation_list_json(json: &str) -> String {
        let parsed: Vec<MessagingConversationJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let conversations: Vec<super::MessagingConversationView> = parsed
            .into_iter()
            .map(|c| super::MessagingConversationView {
                id: c.id,
                local_did: c.local_did,
                remote_party: c.remote_party,
                message_count: c.message_count,
            })
            .collect();
        render::render_messaging_conversation_list(&conversations)
    }

    #[derive(Deserialize)]
    struct OrgJson {
        id: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        member_count: usize,
        #[serde(default)]
        created_at: i64,
    }

    #[derive(Deserialize)]
    struct OrgListJson {
        #[serde(default)]
        orgs: Vec<OrgJson>,
    }

    /// `{"orgs": [Org fields]}` (the envelope shape the
    /// Org service's `GET /api/v1/orgs` returns, each item
    /// in its `org_summary_json` shape)
    /// -> [`render::render_org_list`]
    /// (W6 slice, driver run 2026-12-07). The owner account
    /// is ignored by serde, never rendered. Malformed JSON
    /// yields the named error section, never fabricated
    /// org markup.
    pub fn render_org_list_json(json: &str) -> String {
        let parsed: OrgListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let orgs: Vec<super::OrgView> = parsed
            .orgs
            .into_iter()
            .map(|o| super::OrgView {
                id: o.id,
                name: o.name,
                member_count: o.member_count,
                created_at: o.created_at,
            })
            .collect();
        render::render_org_list(&orgs)
    }

    #[derive(Deserialize)]
    struct AssistantConversationJson {
        id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        session_mode: String,
        #[serde(default)]
        message_count: usize,
        #[serde(default)]
        updated_at: i64,
    }

    #[derive(Deserialize)]
    struct AssistantConversationListJson {
        #[serde(default)]
        conversations: Vec<AssistantConversationJson>,
    }

    /// `{"conversations": [Conversation fields]}` (the envelope
    /// shape the Assistant service's `GET /api/v1/conversations`
    /// returns, each item in its `summary_json` shape)
    /// -> [`render::render_assistant_conversation_list`]
    /// (W6 slice, driver run 2026-12-07). The owner account
    /// is ignored by serde, never rendered. Malformed JSON
    /// yields the named error section, never fabricated
    /// assistant markup.
    pub fn render_assistant_conversation_list_json(json: &str) -> String {
        let parsed: AssistantConversationListJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let conversations: Vec<super::AssistantConversationView> = parsed
            .conversations
            .into_iter()
            .map(|c| super::AssistantConversationView {
                id: c.id,
                title: c.title,
                session_mode: c.session_mode,
                message_count: c.message_count,
                updated_at: c.updated_at,
            })
            .collect();
        render::render_assistant_conversation_list(&conversations)
    }

    #[derive(Deserialize)]
    struct PhoneNumberJson {
        did: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        carrier: String,
        #[serde(default)]
        cnam: Option<String>,
        #[serde(default)]
        rate_center: Option<String>,
        #[serde(default)]
        fax_capable: bool,
        #[serde(default)]
        e911_status: String,
    }

    /// `[PhoneNumber fields]` (a bare array, exactly as the
    /// Telephony service's `GET /api/v1/numbers` returns its
    /// `NumberRecord::json` records)
    /// -> [`render::render_phone_number_list`]
    /// (W6 slice, driver run 2026-12-07). The service's
    /// tenant identity, assignee, and attestation profile
    /// are ignored by serde, never rendered; no dispatchable
    /// E911 address exists in that JSON shape at all.
    /// Malformed JSON yields the named error section, never
    /// fabricated phone markup.
    pub fn render_phone_number_list_json(json: &str) -> String {
        let parsed: Vec<PhoneNumberJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let numbers: Vec<super::PhoneNumberView> = parsed
            .into_iter()
            .map(|n| super::PhoneNumberView {
                did: n.did,
                kind: n.kind,
                carrier: n.carrier,
                cnam: n.cnam,
                rate_center: n.rate_center,
                fax_capable: n.fax_capable,
                e911_status: n.e911_status,
            })
            .collect();
        render::render_phone_number_list(&numbers)
    }

    #[derive(Deserialize)]
    struct VoicemailMessageJson {
        id: String,
        #[serde(default)]
        caller: String,
        #[serde(default)]
        callee_extension: Option<String>,
        #[serde(default)]
        state: String,
        #[serde(default)]
        duration_secs: Option<u32>,
        #[serde(default)]
        created_at: i64,
    }

    /// `[VoicemailMessage fields]` (a bare array, exactly as the
    /// Telephony service's `GET /api/v1/voicemail-boxes/{id}/messages`
    /// returns its `VoicemailMessageRecord::json` records)
    /// -> [`render::render_voicemail_message_list`]
    /// (W6 slice, driver run 2026-12-08). The service's
    /// tenant identity, box identity, audio reference,
    /// transcript reference, and seam fields are ignored by
    /// serde, never rendered; no audio and no transcript text
    /// exists in that JSON shape's list fields at all.
    /// Malformed JSON yields the named error section, never
    /// fabricated voicemail markup.
    pub fn render_voicemail_message_list_json(json: &str) -> String {
        let parsed: Vec<VoicemailMessageJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let messages: Vec<super::VoicemailMessageView> = parsed
            .into_iter()
            .map(|m| super::VoicemailMessageView {
                id: m.id,
                caller: m.caller,
                callee_extension: m.callee_extension,
                state: m.state,
                duration_secs: m.duration_secs,
                created_at: m.created_at,
            })
            .collect();
        render::render_voicemail_message_list(&messages)
    }

    #[derive(Deserialize)]
    struct ReceptionistAttendantJson {
        id: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        entry_did: String,
        #[serde(default)]
        hours_schedule_id: Option<String>,
        #[serde(default)]
        created_at: i64,
    }

    /// `[Attendant fields]` (a bare array, exactly as the
    /// Receptionist service's `GET /api/v1/attendants` returns
    /// its `AttendantRecord::json` records)
    /// -> [`render::render_receptionist_attendant_list`]
    /// (W6 slice, driver run 2026-12-08). The service's
    /// tenant identity, root menu id, and fallback action are
    /// ignored by serde, never rendered; the hours schedule
    /// id is reduced to its presence, never rendered.
    /// Malformed JSON yields the named error section, never
    /// fabricated receptionist markup.
    pub fn render_receptionist_attendant_list_json(json: &str) -> String {
        let parsed: Vec<ReceptionistAttendantJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let attendants: Vec<super::ReceptionistAttendantView> = parsed
            .into_iter()
            .map(|a| super::ReceptionistAttendantView {
                id: a.id,
                name: a.name,
                entry_did: a.entry_did,
                has_hours_schedule: a.hours_schedule_id.is_some(),
                created_at: a.created_at,
            })
            .collect();
        render::render_receptionist_attendant_list(&attendants)
    }

    #[derive(Deserialize)]
    struct AccountSecurityEventJson {
        #[serde(default)]
        kind: String,
        #[serde(default)]
        at: i64,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        ip_geo: Option<serde_json::Value>,
    }

    /// `[Event fields]` (a bare array, exactly as the
    /// Account Protection service's `GET /api/v1/events`
    /// returns its ingested events)
    /// -> [`render::render_account_security_event_list`]
    /// (W6 slice, driver run 2026-12-08). The raw IP
    /// coordinates are reduced to their presence, never
    /// rendered — the same discipline as the service's
    /// own `security_events_view`. Malformed JSON yields
    /// the named error section, never fabricated account
    /// markup.
    pub fn render_account_security_event_list_json(json: &str) -> String {
        let parsed: Vec<AccountSecurityEventJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let events: Vec<super::AccountSecurityEventView> = parsed
            .into_iter()
            .map(|e| super::AccountSecurityEventView {
                kind: e.kind,
                device_id: e.device_id,
                has_geo: e.ip_geo.is_some(),
                at: e.at,
            })
            .collect();
        render::render_account_security_event_list(&events)
    }

    #[derive(Deserialize)]
    struct BreachFindingJson {
        #[serde(default)]
        breach_name: String,
        #[serde(default)]
        identifier: String,
        #[serde(default)]
        breach_date: String,
        #[serde(default)]
        severity: Option<String>,
        #[serde(default)]
        data_classes: Vec<String>,
        #[serde(default)]
        acked: bool,
    }

    #[derive(Deserialize)]
    struct BreachFindingsEnvelopeJson {
        #[serde(default)]
        findings: Vec<BreachFindingJson>,
    }

    /// `{"findings": [Finding fields]}` (the envelope shape,
    /// exactly as the Breach Watch service's
    /// `GET /api/v1/findings` returns its derived findings;
    /// the envelope's count fields are ignored)
    /// -> [`render::render_breach_finding_list`]
    /// (W6 slice, driver run 2026-12-08). The feed source,
    /// breach record id, reference URL, and matching watch
    /// ids are ignored by serde and never rendered.
    /// Malformed JSON yields the named error section, never
    /// fabricated breach markup.
    pub fn render_breach_finding_list_json(json: &str) -> String {
        let parsed: BreachFindingsEnvelopeJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let findings: Vec<super::BreachFindingView> = parsed
            .findings
            .into_iter()
            .map(|f| super::BreachFindingView {
                breach_name: f.breach_name,
                identifier: f.identifier,
                breach_date: f.breach_date,
                severity: f.severity,
                data_classes: f.data_classes,
                acked: f.acked,
            })
            .collect();
        render::render_breach_finding_list(&findings)
    }

    #[derive(Deserialize)]
    struct DnsProfileJson {
        #[serde(default)]
        name: String,
        #[serde(default)]
        mode: String,
        #[serde(default)]
        created_at: i64,
    }

    #[derive(Deserialize)]
    struct DnsProfilesEnvelopeJson {
        #[serde(default)]
        profiles: Vec<DnsProfileJson>,
    }

    /// `{"profiles": [FilterProfile fields]}` (the envelope
    /// shape, exactly as the DNS Filter service's
    /// `GET /api/v1/profiles` returns its profiles)
    /// -> [`render::render_dns_profile_list`]
    /// (W6 slice, driver run 2026-12-09). The profile id
    /// and the owning account id are ignored by serde and
    /// never rendered. Malformed JSON yields the named
    /// error section, never fabricated profile markup.
    pub fn render_dns_profile_list_json(json: &str) -> String {
        let parsed: DnsProfilesEnvelopeJson = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let profiles: Vec<super::DnsProfileView> = parsed
            .profiles
            .into_iter()
            .map(|p| super::DnsProfileView {
                name: p.name,
                mode: p.mode,
                created_at: p.created_at,
            })
            .collect();
        render::render_dns_profile_list(&profiles)
    }

    #[derive(Deserialize, Default)]
    struct WriterSourceJson {
        #[serde(default)]
        kind: String,
    }

    #[derive(Deserialize)]
    struct WriterJobJson {
        #[serde(default)]
        source: WriterSourceJson,
        #[serde(default)]
        language: String,
        #[serde(default)]
        diarization: bool,
        #[serde(default)]
        state: String,
        #[serde(default)]
        created_at: i64,
    }

    /// `[TranscriptionJob fields]` (the bare-array shape,
    /// exactly as the Writer service's `GET /api/v1/jobs`
    /// returns its jobs) ->
    /// [`render::render_writer_job_list`]
    /// (W6 slice, driver run 2026-12-09). The job id, the
    /// owner, and the source blob reference / duration / mime
    /// are ignored by serde and never rendered. Malformed
    /// JSON yields the named error section, never fabricated
    /// job markup.
    pub fn render_writer_job_list_json(json: &str) -> String {
        let parsed: Vec<WriterJobJson> = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(e) => return error_section(&e.to_string()),
        };
        let jobs: Vec<super::WriterJobView> = parsed
            .into_iter()
            .map(|j| super::WriterJobView {
                source_kind: j.source.kind,
                language: j.language,
                diarization: j.diarization,
                state: j.state,
                created_at: j.created_at,
            })
            .collect();
        render::render_writer_job_list(&jobs)
    }
}

// ---------------------------------------------------------------------------
// Live data wiring (W6 slice, driver run 2026-12-11)
// ---------------------------------------------------------------------------
//
// The host page boots every panel from the page's own EMPTY_*
// literals; this module is the first live wiring behind those
// panels. It is deliberately narrow and honest:
//
// - [`LIVE_PANELS`] registers exactly the panels whose service
//   list response IS the [`json_render`] bridge's input shape, so
//   a successful fetch renders real service data with no
//   adaptation layer in between. Org was the first registered
//   panel (2026-12-11): `GET /api/v1/orgs` on il-org-service
//   returns the `{"orgs": [...]}` envelope of
//   `org_summary_json` views — exactly what
//   [`json_render::render_org_list_json`] parses. DNS Filter
//   is the second (2026-12-12): `GET /api/v1/profiles` on
//   il-dns-filter returns the `{"profiles": [...]}` envelope
//   of `FilterProfile` views — exactly what
//   [`json_render::render_dns_profile_list_json`] parses, and
//   the service scopes the list to the Bearer token's account,
//   so no owner parameter is needed or sent. Aliases is the
//   third (2026-12-12): `GET /api/v1/aliases` on
//   il-alias-service returns the `{"aliases": [...]}` envelope
//   of alias views — exactly what
//   [`json_render::render_alias_list_json`] parses, and the
//   service scopes the list to the authenticated caller's
//   account, so no owner parameter is needed or sent. Breach
//   Watch is the fourth (2026-12-12): `GET /api/v1/findings`
//   on il-breach-watch returns the `{"findings": [...]}`
//   envelope of `Finding` views — exactly what
//   [`json_render::render_breach_finding_list_json`] parses,
//   and the service derives the list from the authenticated
//   caller's own active watches, so no owner parameter is
//   needed or sent. (The corpus the findings derive from is
//   populated only through the service's feed seam — the
//   production feed is NotWired and owner-gated, so a live
//   panel over an empty corpus truthfully renders the named
//   empty state.) Account Protection is the fifth
//   (2026-12-12): `GET /api/v1/events` on
//   il-account-protection returns the bare `[Event fields]`
//   array — exactly what
//   [`json_render::render_account_security_event_list_json`]
//   parses, and the service scopes the list to the
//   authenticated token's account (tokens are issued per
//   account at registration), so no owner parameter is
//   needed or sent. The bridge reduces raw IP coordinates
//   to their presence, never rendering them. Authenticator
//   is the sixth (2026-12-14): `GET /api/v1/devices` on
//   il-authenticator-service returns the bare `[public_json]`
//   array — exactly what
//   [`json_render::render_authenticator_device_list_json`]
//   parses, and the service scopes the list to the
//   authenticated token's account (account isolation is by
//   Bearer token, never by client-supplied identity), so no
//   owner parameter is needed or sent. The service's public
//   view already omits the account identity. Wallet is the
//   seventh (2026-12-14): `GET /api/v1/accounts` on
//   il-wallet-service returns the `{"accounts": [...]}`
//   envelope of `account_json` views — exactly what
//   [`json_render::render_wallet_account_list_json`] parses,
//   and the service scopes the list to the authenticated
//   token's own accounts (the Bearer token IS the account
//   owner), so no owner parameter is needed or sent. The
//   bridge carries the owner field only to drop it — the
//   renderer never renders it — and the raw `balances_scaled`
//   integers are ignored by serde, never rendered; only the
//   core's formatted balances render. This wiring is the
//   read-only list only: no deposit, transfer or withdrawal
//   is fetched or performed here, and live rails stay
//   testnet-only / owner-gated. Assistant is the
//   eighth (2026-12-15): `GET /api/v1/conversations` on
//   il-assistant-service returns the
//   `{"conversations": [...]}` envelope of `summary_json`
//   views — exactly what
//   [`json_render::render_assistant_conversation_list_json`]
//   parses, and the service scopes the list to the
//   authenticated caller's own conversations (the list
//   handler filters on the caller identity the Bearer
//   <redacted> resolves to), so no owner parameter is needed
//   or sent. The bridge carries the owner field only to
//   drop it — the bridge's conversation struct has no
//   owner field, so the owner is ignored by serde and
//   never rendered. This wiring is the read-only list
//   only: no conversation is created, no message is
//   appended and no completion is requested here — in
//   production the service's provider is the core's
//   NotWired provider and no completion is fabricated
//   anywhere in this layer. VPN is the tenth (2026-12-15):
//   `GET /api/v1/networks` on il-vpn-control returns the
//   bare `[network_json]` array — exactly what
//   [`json_render::render_vpn_network_list_json`] parses
//   (the bridge's original `{"networks": [...]}` envelope
//   expectation was corrected to the service's true shape
//   this slice; the service's bare array is pinned by its
//   own API tests), and the service scopes the list to the
//   authenticated token's own networks (the Bearer token
//   resolves to the owner's identity server-side), so no
//   owner parameter is needed or sent. The bridge drops
//   the server public key into an empty view field — key
//   material is never list data — and the owner is carried
//   by the view but never rendered. This wiring is the
//   read-only list only: no network or peer is created,
//   no client config is fetched and no server config is
//   read here. Docs is the eleventh (2026-12-15):
//   `GET /api/v1/documents` on il-docs-service returns the
//   `{"documents": [...]}` envelope of `document_json` views
//   (core Document fields plus `revision`/`access`) — exactly
//   what [`json_render::render_doc_list_json`] parses, and
//   the service scopes the list to the authenticated caller's
//   own documents plus documents shared with them (the list
//   handler resolves the caller from the Bearer <redacted> and
//   annotates each entry with the caller's effective access),
//   so no owner parameter is needed or sent. The bridge
//   counts the blocks and never carries them further — block
//   bodies are content, never list data — and the owner and
//   Drive node reference are carried by the view but never
//   rendered. This wiring is the read-only list only: no
//   document is created, edited or deleted here. Drive is
//   the twelfth (2026-12-16): `GET /api/v1/children` on
//   il-drive-service returns the bare `[node_json]` array —
//   exactly what [`json_render::render_drive_node_list_json`]
//   parses (the bridge's original `{"nodes": [...]}` envelope
//   of flat view fields was corrected to the service's true
//   shape this slice: the core `Node` serialization plus
//   `effective_role`, with the nested `NodeKind` kind and the
//   `parent` field name), and the service scopes the root
//   listing server-side to the nodes the authenticated token
//   holds a role on, so no owner parameter is needed or
//   sent. The bridge carries the file blob reference only
//   to drop it — the renderer never renders it — and the
//   owner is carried by the view but never rendered. This
//   wiring is the read-only root list only: no node is
//   created, renamed, moved or deleted, and no blob is
//   fetched here. Every other panel stays boot-empty until
//   its own wiring slice verifies the same shape match
//   (Writer's list is owner-parameter-scoped rather than
//   token-scoped, so it is not registered either).
// - A fetch NEVER fabricates panel data. [`LiveOutcome`] is
//   typed: only a 2xx response whose body renders through the
//   real bridge without an error section is `Rendered`;
//   401/403 is `AuthRequired`; any other HTTP status is
//   `Unavailable`; an unparseable or bridge-refused body is
//   `Malformed`; a transport failure is `Transport`. Every
//   non-`Rendered` outcome instructs the caller to KEEP the
//   boot empty state — a panel that could not load live data
//   shows its named empty state, never invented rows and never
//   an error section dressed as data.
// - The native transport is the crate's existing std-TCP
//   [`http`] helper (`http://` bases, the suite's local /
//   self-hosted shape); the browser host page performs the
//   same GET with `fetch` and hands the body to the same wasm
//   export, so both surfaces render through identical code.
// - The Bearer token is the caller's suite session token,
//   passed per call and never stored by this module. Pass
//   decryption stays out of this layer entirely: no live Pass
//   panel is registered, and encrypted item payloads are never
//   fetched here.

pub mod live {
    use super::{http, json_render, WebClientError};
    use serde_json::Value;

    /// One panel wired for live loading: the host-page mount
    /// element, the service list endpoint (a parameterless GET
    /// whose response body is the bridge's input shape), and
    /// the wasm export the browser surface renders through.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LivePanel {
        /// Stable panel identifier (the suite module id).
        pub id: &'static str,
        /// Host-page element id the panel renders into.
        pub mount_id: &'static str,
        /// Service list endpoint path, e.g. `/api/v1/orgs`.
        pub endpoint: &'static str,
        /// The [`super::WASM_EXPORTS`] name rendering this panel.
        pub export_name: &'static str,
    }

    /// Aliases: il-alias-service `GET /api/v1/aliases`
    /// returns `{"aliases": [alias views]}` — the exact
    /// envelope [`json_render::render_alias_list_json`]
    /// parses (the Aliases renderer lane designed the bridge
    /// over that view; the account id is ignored by the
    /// bridge and never rendered, while the forwarding
    /// target IS list data by the renderer's design).
    pub const ALIASES_PANEL: LivePanel = LivePanel {
        id: "aliases",
        mount_id: "aliases-list",
        endpoint: "/api/v1/aliases",
        export_name: "render_alias_list_json",
    };

    /// Org: il-org-service `GET /api/v1/orgs` returns
    /// `{"orgs": [org_summary_json]}` — the exact envelope
    /// [`json_render::render_org_list_json`] parses (the Org
    /// renderer lane designed the bridge over that view).
    pub const ORG_PANEL: LivePanel = LivePanel {
        id: "org",
        mount_id: "org-list",
        endpoint: "/api/v1/orgs",
        export_name: "render_org_list_json",
    };

    /// DNS Filter: il-dns-filter `GET /api/v1/profiles`
    /// returns `{"profiles": [FilterProfile]}` — the exact
    /// envelope [`json_render::render_dns_profile_list_json`]
    /// parses (the DNS renderer lane designed the bridge over
    /// that view; the profile id and owning account id are
    /// ignored by the bridge and never rendered).
    pub const DNS_PANEL: LivePanel = LivePanel {
        id: "dns",
        mount_id: "dns-profiles",
        endpoint: "/api/v1/profiles",
        export_name: "render_dns_profile_list_json",
    };

    /// Every panel with verified live wiring, in host-page
    /// order. Panels not listed here are NOT live-wired; the
    /// host page must not fetch for them.
    /// Breach Watch: il-breach-watch `GET /api/v1/findings`
    /// returns `{"findings": [Finding views]}` — the exact
    /// envelope [`json_render::render_breach_finding_list_json`]
    /// parses (the Breach renderer lane designed the bridge
    /// over that view; the breach id, source, reference and
    /// watch ids are ignored by the bridge and never
    /// rendered). Findings are derived server-side from the
    /// authenticated caller's own active watches only.
    pub const BREACH_PANEL: LivePanel = LivePanel {
        id: "breach",
        mount_id: "breach-findings",
        endpoint: "/api/v1/findings",
        export_name: "render_breach_finding_list_json",
    };

    /// Account Protection: il-account-protection
    /// `GET /api/v1/events` returns `[Event fields]` — the
    /// exact bare array
    /// [`json_render::render_account_security_event_list_json`]
    /// parses (the Account renderer lane designed the bridge
    /// over that view; raw IP coordinates are reduced by the
    /// bridge to their presence and never rendered).
    /// Events are scoped server-side to the authenticated
    /// token's account only.
    pub const ACCOUNT_PANEL: LivePanel = LivePanel {
        id: "account",
        mount_id: "account-security-events",
        endpoint: "/api/v1/events",
        export_name: "render_account_security_event_list_json",
    };

    /// Authenticator: il-authenticator-service
    /// `GET /api/v1/devices` returns `[public_json]` — the
    /// exact bare array
    /// [`json_render::render_authenticator_device_list_json`]
    /// parses (the Authenticator renderer lane designed the
    /// bridge over that view; the service's public view
    /// already omits the account identity). Devices are
    /// scoped server-side to the authenticated token's
    /// account only.
    pub const AUTHENTICATOR_PANEL: LivePanel = LivePanel {
        id: "authenticator",
        mount_id: "authenticator-devices",
        endpoint: "/api/v1/devices",
        export_name: "render_authenticator_device_list_json",
    };

    /// Wallet: il-wallet-service `GET /api/v1/accounts`
    /// returns `{"accounts": [account_json views]}` — the
    /// exact envelope
    /// [`json_render::render_wallet_account_list_json`]
    /// parses (the Wallet renderer lane designed the bridge
    /// over that view; the owner is carried by the bridge
    /// only to be dropped — the renderer never renders
    /// it — and the raw `balances_scaled` integers are
    /// ignored by serde, never rendered). Accounts are
    /// scoped server-side to the authenticated token's own
    /// accounts only (the Bearer token IS the account
    /// owner). Read-only list wiring: no deposit, transfer
    /// or withdrawal is performed here.
    pub const WALLET_PANEL: LivePanel = LivePanel {
        id: "wallet",
        mount_id: "wallet-accounts",
        endpoint: "/api/v1/accounts",
        export_name: "render_wallet_account_list_json",
    };

    /// Assistant: il-assistant-service
    /// `GET /api/v1/conversations` returns
    /// `{"conversations": [summary_json views]}` — the
    /// exact envelope
    /// [`json_render::render_assistant_conversation_list_json`]
    /// parses (the Assistant renderer lane designed the
    /// bridge over that view; the owner is ignored by the
    /// bridge and never rendered). Conversations are
    /// scoped server-side to the authenticated caller's
    /// own conversations only. Read-only list wiring: no
    /// conversation is created, no message is appended
    /// and no completion is requested here.
    pub const ASSISTANT_PANEL: LivePanel = LivePanel {
        id: "assistant",
        mount_id: "assistant-conversations",
        endpoint: "/api/v1/conversations",
        export_name: "render_assistant_conversation_list_json",
    };

    /// Mail: il-mail-portal `GET /api/v1/messages`
    /// returns `{"messages": [message_json views], ...}`
    /// — the exact envelope
    /// [`json_render::render_mail_message_list_json`]
    /// parses (the Mail renderer lane designed the bridge
    /// over that view; bodies, bcc, threading headers and
    /// send bookkeeping are ignored by the bridge and
    /// never rendered — only the attachment count is
    /// derived). Messages are scoped server-side to the
    /// authenticated caller's own mailbox only (the
    /// parameterless list; a `folder_id` query is never
    /// sent). Read-only list wiring: no message is
    /// created, moved or sent here.
    pub const MAIL_PANEL: LivePanel = LivePanel {
        id: "mail",
        mount_id: "mail-messages",
        endpoint: "/api/v1/messages",
        export_name: "render_mail_message_list_json",
    };

    /// VPN: il-vpn-control `GET /api/v1/networks` returns
    /// `[network_json views]` — the exact bare array
    /// [`json_render::render_vpn_network_list_json`] parses
    /// (the VPN renderer lane designed the bridge over that
    /// view; the server public key and address list are
    /// ignored by the bridge and never rendered, and the
    /// owner is carried by the view but never rendered).
    /// Networks are scoped server-side to the authenticated
    /// token's own networks only (the token resolves to the
    /// owner's identity; another owner's networks are
    /// invisible). Read-only list wiring: no network or
    /// peer is created, no client config is fetched and no
    /// server config is read here.
    pub const VPN_PANEL: LivePanel = LivePanel {
        id: "vpn",
        mount_id: "vpn-networks",
        endpoint: "/api/v1/networks",
        export_name: "render_vpn_network_list_json",
    };

    /// Docs: il-docs-service `GET /api/v1/documents`
    /// returns `{"documents": [document_json views]}` — the
    /// exact envelope
    /// [`json_render::render_doc_list_json`] parses (the
    /// Docs renderer lane designed the bridge over that
    /// view; blocks are counted by the bridge, never
    /// carried, and the owner and Drive node reference are
    /// never rendered). Documents are scoped server-side
    /// to the authenticated caller's own documents plus
    /// documents shared with them, each annotated with the
    /// caller's effective access. Read-only list wiring:
    /// no document is created, edited or deleted here.
    pub const DOCS_PANEL: LivePanel = LivePanel {
        id: "docs",
        mount_id: "docs-list",
        endpoint: "/api/v1/documents",
        export_name: "render_doc_list_json",
    };

    /// Drive: il-drive-service `GET /api/v1/children` returns
    /// `[node_json views]` — the exact bare array
    /// [`json_render::render_drive_node_list_json`] parses
    /// (the Drive renderer lane designed the bridge over that
    /// view once its shape was corrected to the service's true
    /// form this slice; the file blob reference is carried by
    /// the bridge only to be dropped — the renderer never
    /// renders it — and the owner is carried by the view but
    /// never rendered). The root listing is scoped
    /// server-side to the nodes the authenticated token holds
    /// a role on only. Read-only list wiring: no node is
    /// created, renamed, moved or deleted, and no blob is
    /// fetched here.
    pub const DRIVE_PANEL: LivePanel = LivePanel {
        id: "drive",
        mount_id: "drive-files",
        endpoint: "/api/v1/children",
        export_name: "render_drive_node_list_json",
    };

    pub const LIVE_PANELS: &[LivePanel] = &[
        ALIASES_PANEL,
        ORG_PANEL,
        DNS_PANEL,
        BREACH_PANEL,
        ACCOUNT_PANEL,
        AUTHENTICATOR_PANEL,
        WALLET_PANEL,
        ASSISTANT_PANEL,
        MAIL_PANEL,
        VPN_PANEL,
        DOCS_PANEL,
        DRIVE_PANEL,
    ];

    /// The typed result of one live panel load. Only
    /// `Rendered` carries markup; every other variant means
    /// "keep the panel's boot empty state".
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LiveOutcome {
        /// 2xx + a body the real bridge rendered without an
        /// error section: replace the mount's contents.
        Rendered(String),
        /// 401/403: no (or no longer) authorized session.
        AuthRequired,
        /// Any other HTTP status from the service.
        Unavailable { status: u16 },
        /// The body was not the bridge's shape (unparseable, or
        /// the bridge answered its error section).
        Malformed(String),
        /// No HTTP response at all (connect/read failure, or a
        /// base URL the native transport cannot use).
        Transport(String),
    }

    impl LiveOutcome {
        /// The markup to mount, if and only if live data
        /// actually rendered. `None` = keep the boot state.
        pub fn rendered_html(&self) -> Option<&str> {
            match self {
                LiveOutcome::Rendered(html) => Some(html),
                _ => None,
            }
        }
    }

    /// Render one live panel from a response body exactly as
    /// the service returned it (already JSON-parsed by the
    /// transport). The body is re-serialized and run through
    /// the panel's real [`json_render`] bridge; a bridge error
    /// section is a typed `Malformed`, never mounted.
    pub fn render_live_body(panel: &LivePanel, body: &Value) -> LiveOutcome {
        let text = body.to_string();
        let html = match panel.id {
            "aliases" => json_render::render_alias_list_json(&text),
            "org" => json_render::render_org_list_json(&text),
            "dns" => json_render::render_dns_profile_list_json(&text),
            "breach" => json_render::render_breach_finding_list_json(&text),
            "account" => json_render::render_account_security_event_list_json(&text),
            "authenticator" => json_render::render_authenticator_device_list_json(&text),
            "wallet" => json_render::render_wallet_account_list_json(&text),
            "assistant" => json_render::render_assistant_conversation_list_json(&text),
            "mail" => json_render::render_mail_message_list_json(&text),
            "vpn" => json_render::render_vpn_network_list_json(&text),
            "docs" => json_render::render_doc_list_json(&text),
            "drive" => json_render::render_drive_node_list_json(&text),
            other => {
                return LiveOutcome::Malformed(format!(
                    "panel {other} is registered but has no bridge dispatch"
                ))
            }
        };
        if html.contains("data-empty-state=\"error\"") {
            return LiveOutcome::Malformed(format!(
                "service body for panel {} did not match the bridge shape",
                panel.id
            ));
        }
        LiveOutcome::Rendered(html)
    }

    /// Classify a transport-level result into a [`LiveOutcome`]:
    /// the single place HTTP status becomes panel state.
    pub fn classify_live_result(
        panel: &LivePanel,
        result: Result<(u16, Value), WebClientError>,
    ) -> LiveOutcome {
        match result {
            Ok((_status, body)) => render_live_body(panel, &body),
            Err(WebClientError::Http(status, _)) if status == 401 || status == 403 => {
                LiveOutcome::AuthRequired
            }
            Err(WebClientError::Http(status, _)) => LiveOutcome::Unavailable { status },
            Err(WebClientError::Malformed(message)) => LiveOutcome::Malformed(message),
            Err(other) => LiveOutcome::Transport(other.to_string()),
        }
    }

    /// The native live client: one service base URL, fetched
    /// through the crate's std-TCP transport.
    pub struct LiveClient {
        base: String,
    }

    impl LiveClient {
        pub fn new(base: impl Into<String>) -> LiveClient {
            LiveClient { base: base.into() }
        }

        /// GET the panel's endpoint with the caller's session
        /// token and classify the result. Never panics, never
        /// fabricates: every failure is a typed [`LiveOutcome`].
        pub fn load_panel(&self, panel: &LivePanel, session_token: Option<&str>) -> LiveOutcome {
            let result = http(&self.base, "GET", panel.endpoint, session_token, None);
            classify_live_result(panel, result)
        }
    }
}


/// The `#[wasm_bindgen]` export names of the [`wasm`] module (on
/// wasm32) — the complete set the browser host page
/// (`clients/web/host/index.html`) may call. Kept outside the
/// cfg(wasm32) module so native tests can pin the host page's
/// referenced names against it and against the wasm module's source.
pub const WASM_EXPORTS: &[&str] = &[
    "render_calendar_agenda_json",
    "render_navigation_html",
    "render_pass_vault_list_json",
    "render_pass_item_detail_json",
    "render_pass_health_json",
    "render_pass_item_edit_form_json",
    "render_pass_generator_json",
    "render_pass_import_form_html",
    "render_pass_import_report_json",
    "render_drive_node_list_json",
    "render_contact_list_json",
    "render_photo_list_json",
    "render_doc_list_json",
    "render_workbook_list_json",
    "render_alias_list_json",
    "render_vpn_network_list_json",
    "render_wallet_account_list_json",
    "render_meet_meeting_list_json",
    "render_fax_job_list_json",
    "render_authenticator_device_list_json",
    "render_mail_message_list_json",
    "render_messaging_conversation_list_json",
    "render_org_list_json",
    "render_assistant_conversation_list_json",
    "render_phone_number_list_json",
    "render_voicemail_message_list_json",
    "render_receptionist_attendant_list_json",
    "render_account_security_event_list_json",
    "render_breach_finding_list_json",
    "render_dns_profile_list_json",
    "render_writer_job_list_json",
];

// ---------------------------------------------------------------------------
// WASM binding (C-11 stage 2, lane L-151) — wasm32 only
// ---------------------------------------------------------------------------
//
// The `#[wasm_bindgen]` exports (the full set is [`WASM_EXPORTS`]):
// the host page hands a view-model JSON to an export and sets
// `innerHTML` from the returned stage-1 HTML string — the calendar
// agenda export (L-151) plus, since lane L-R2, the shell navigation
// and the three Pass exports, whose JSON logic lives in
// [`json_render`] so native tests cover it. That pattern needs
// wasm-bindgen ONLY — no web-sys, and none is depended on. The
// whole module is
// `cfg(target_arch = "wasm32")`: the native build and tests never
// compile it, and the `wasm-bindgen` dependency is target-gated in
// `clients/web/Cargo.toml` to match.
//
// Input JSON (the agenda view model, occurrence rows enriched as
// [`CalendarOccurrence`] carries them):
// `{ "range_start": i64, "range_end": i64, "occurrences":
// [{ "event_id", "calendar_id", "title", "start", "end", "all_day",
// "timezone", "location"?, "description"? }] }`.
// A malformed payload yields a named error section (its message
// escaped through the render module's escaper), never a panic and
// never fabricated agenda markup.

#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::render;
    use wasm_bindgen::prelude::wasm_bindgen;

    /// Render a calendar agenda view-model JSON to the stage-1
    /// agenda HTML string. Delegates to
    /// [`super::json_render::render_calendar_agenda_json`] (the
    /// parsing moved there 2026-12-11 so native tests cover the
    /// exact code this export runs).
    #[wasm_bindgen]
    pub fn render_calendar_agenda_json(json: &str) -> String {
        super::json_render::render_calendar_agenda_json(json)
    }

    /// The shell navigation HTML, rendered from the canonical
    /// registry the client already exposes — no input: the registry
    /// is compiled in. Delegates to [`render::render_navigation`]
    /// over [`super::WebShell::navigation`]. (Lane L-R2.)
    #[wasm_bindgen]
    pub fn render_navigation_html() -> String {
        render::render_navigation(&super::WebShell::navigation())
    }

    /// Pass vault list: view JSON → [`super::json_render`], which
    /// delegates to [`render::render_pass_vault_list`]. (Lane L-R2.)
    #[wasm_bindgen]
    pub fn render_pass_vault_list_json(json: &str) -> String {
        super::json_render::render_pass_vault_list_json(json)
    }

    /// Pass item detail: item JSON → [`super::json_render`], which
    /// delegates to [`render::render_pass_item_detail`]. (Lane L-R2.)
    #[wasm_bindgen]
    pub fn render_pass_item_detail_json(json: &str) -> String {
        super::json_render::render_pass_item_detail_json(json)
    }

    /// Pass health dashboard: health-report JSON →
    /// [`super::json_render`], which delegates to
    /// [`render::render_pass_health_dashboard`]. (Lane L-R2.)
    #[wasm_bindgen]
    pub fn render_pass_health_json(json: &str) -> String {
        super::json_render::render_pass_health_json(json)
    }

    /// Pass item edit form: item JSON → [`super::json_render`],
    /// which delegates to [`render::render_pass_item_edit_form`].
    /// (W2 screens, driver run 2026-11-28.)
    #[wasm_bindgen]
    pub fn render_pass_item_edit_form_json(json: &str) -> String {
        super::json_render::render_pass_item_edit_form_json(json)
    }

    /// Pass generator screen: generator JSON → [`super::json_render`],
    /// which delegates to [`render::render_pass_generator`].
    /// (W2 screens, driver run 2026-11-28.)
    #[wasm_bindgen]
    pub fn render_pass_generator_json(json: &str) -> String {
        super::json_render::render_pass_generator_json(json)
    }

    /// Pass import form HTML — no input: the form is static and
    /// delegates to [`render::render_pass_import_form`].
    /// (W2 screens, driver run 2026-11-28.)
    #[wasm_bindgen]
    pub fn render_pass_import_form_html() -> String {
        render::render_pass_import_form()
    }

    /// Pass import report: report JSON → [`super::json_render`],
    /// which delegates to [`render::render_pass_import_report`].
    /// (W2 screens, driver run 2026-11-28.)
    #[wasm_bindgen]
    pub fn render_pass_import_report_json(json: &str) -> String {
        super::json_render::render_pass_import_report_json(json)
    }

    /// Drive file list: node-list JSON → [`super::json_render`],
    /// which delegates to [`render::render_drive_node_list`].
    /// (W6 slice, driver run 2026-12-03.)
    #[wasm_bindgen]
    pub fn render_drive_node_list_json(json: &str) -> String {
        super::json_render::render_drive_node_list_json(json)
    }

    /// Contacts list: contact-list JSON → [`super::json_render`],
    /// which delegates to [`render::render_contact_list`].
    /// (W6 slice, driver run 2026-12-04.)
    #[wasm_bindgen]
    pub fn render_contact_list_json(json: &str) -> String {
        super::json_render::render_contact_list_json(json)
    }

    /// Photos timeline list: photo-list JSON →
    /// [`super::json_render`], which delegates to
    /// [`render::render_photo_list`].
    /// (W6 slice, driver run 2026-12-04.)
    #[wasm_bindgen]
    pub fn render_photo_list_json(json: &str) -> String {
        super::json_render::render_photo_list_json(json)
    }

    /// Docs document list: document-list JSON →
    /// [`super::json_render`], which delegates to
    /// [`render::render_doc_list`].
    /// (W6 slice, driver run 2026-12-04.)
    #[wasm_bindgen]
    pub fn render_doc_list_json(json: &str) -> String {
        super::json_render::render_doc_list_json(json)
    }

    /// Sheets workbook list: workbook-list JSON →
    /// [`super::json_render`], which delegates to
    /// [`render::render_workbook_list`].
    /// (W6 slice, driver run 2026-12-05.)
    #[wasm_bindgen]
    pub fn render_workbook_list_json(json: &str) -> String {
        super::json_render::render_workbook_list_json(json)
    }

    /// Aliases list: alias-list JSON → [`super::json_render`],
    /// which delegates to [`render::render_alias_list`].
    /// (W6 slice, driver run 2026-12-05.)
    #[wasm_bindgen]
    pub fn render_alias_list_json(json: &str) -> String {
        super::json_render::render_alias_list_json(json)
    }

    /// VPN network list: network-list JSON → [`super::json_render`],
    /// which delegates to [`render::render_vpn_network_list`].
    /// (W6 slice, driver run 2026-12-05.)
    #[wasm_bindgen]
    pub fn render_vpn_network_list_json(json: &str) -> String {
        super::json_render::render_vpn_network_list_json(json)
    }

    /// Wallet account list: account-list JSON -> [`super::json_render`],
    /// which delegates to [`render::render_wallet_account_list`].
    /// (W6 slice, driver run 2026-12-05.)
    #[wasm_bindgen]
    pub fn render_wallet_account_list_json(json: &str) -> String {
        super::json_render::render_wallet_account_list_json(json)
    }

    /// Meet meeting list: meeting-list JSON -> [`super::json_render`],
    /// which delegates to [`render::render_meet_meeting_list`].
    /// (W6 slice, driver run 2026-12-06.)
    #[wasm_bindgen]
    pub fn render_meet_meeting_list_json(json: &str) -> String {
        super::json_render::render_meet_meeting_list_json(json)
    }

    /// Fax job list: fax-list JSON -> [`super::json_render`],
    /// which delegates to [`render::render_fax_job_list`].
    /// (W6 slice, driver run 2026-12-06.)
    #[wasm_bindgen]
    pub fn render_fax_job_list_json(json: &str) -> String {
        super::json_render::render_fax_job_list_json(json)
    }

    /// Authenticator device list: device-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_authenticator_device_list`].
    /// (W6 slice, driver run 2026-12-06.)
    #[wasm_bindgen]
    pub fn render_authenticator_device_list_json(json: &str) -> String {
        super::json_render::render_authenticator_device_list_json(json)
    }

    /// Mail message list: message-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_mail_message_list`].
    /// (W6 slice, driver run 2026-12-06.)
    #[wasm_bindgen]
    pub fn render_mail_message_list_json(json: &str) -> String {
        super::json_render::render_mail_message_list_json(json)
    }

    /// Messaging conversation list: conversation-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_messaging_conversation_list`].
    /// (W6 slice, driver run 2026-12-07.)
    #[wasm_bindgen]
    pub fn render_messaging_conversation_list_json(json: &str) -> String {
        super::json_render::render_messaging_conversation_list_json(json)
    }

    /// Org list: org-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_org_list`].
    /// (W6 slice, driver run 2026-12-07.)
    #[wasm_bindgen]
    pub fn render_org_list_json(json: &str) -> String {
        super::json_render::render_org_list_json(json)
    }

    /// Assistant conversation list: conversation-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_assistant_conversation_list`].
    /// (W6 slice, driver run 2026-12-07.)
    #[wasm_bindgen]
    pub fn render_assistant_conversation_list_json(json: &str) -> String {
        super::json_render::render_assistant_conversation_list_json(json)
    }

    /// Phone number list: number-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_phone_number_list`].
    /// (W6 slice, driver run 2026-12-07.)
    #[wasm_bindgen]
    pub fn render_phone_number_list_json(json: &str) -> String {
        super::json_render::render_phone_number_list_json(json)
    }

    /// Voicemail message list: message-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_voicemail_message_list`].
    /// (W6 slice, driver run 2026-12-08.)
    #[wasm_bindgen]
    pub fn render_voicemail_message_list_json(json: &str) -> String {
        super::json_render::render_voicemail_message_list_json(json)
    }

    /// Receptionist attendant list: attendant-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_receptionist_attendant_list`].
    /// (W6 slice, driver run 2026-12-08.)
    #[wasm_bindgen]
    pub fn render_receptionist_attendant_list_json(json: &str) -> String {
        super::json_render::render_receptionist_attendant_list_json(json)
    }

    /// Account security event list: event-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_account_security_event_list`].
    /// (W6 slice, driver run 2026-12-08.)
    #[wasm_bindgen]
    pub fn render_account_security_event_list_json(json: &str) -> String {
        super::json_render::render_account_security_event_list_json(json)
    }

    /// Breach finding list: finding-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_breach_finding_list`].
    /// (W6 slice, driver run 2026-12-08.)
    #[wasm_bindgen]
    pub fn render_breach_finding_list_json(json: &str) -> String {
        super::json_render::render_breach_finding_list_json(json)
    }

    /// DNS filter profile list: profile-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_dns_profile_list`].
    /// (W6 slice, driver run 2026-12-09.)
    #[wasm_bindgen]
    pub fn render_dns_profile_list_json(json: &str) -> String {
        super::json_render::render_dns_profile_list_json(json)
    }

    /// Writer transcription job list: job-list JSON ->
    /// [`super::json_render`], which delegates to
    /// [`render::render_writer_job_list`].
    /// (W6 slice, driver run 2026-12-09.)
    #[wasm_bindgen]
    pub fn render_writer_job_list_json(json: &str) -> String {
        super::json_render::render_writer_job_list_json(json)
    }
}

// ---------------------------------------------------------------------------
// Autofill core (P-4 slice, driver run 2026-11-27)
// ---------------------------------------------------------------------------

/// The autofill decision core shared by every Prism shell (P-4:
/// "browser extensions + desktop + iOS/Android apps, autofill
/// everywhere, biometric unlock").
///
/// This module is the *policy* layer of autofill: given the page a
/// shell is looking at and the caller's decrypted login items, it
/// decides — per item — whether credentials may be filled, may be
/// filled only after an explicit user confirmation, or must be
/// refused, and it produces the fill payload only for an unqualified
/// `Fill` decision against an unlocked vault. Every shell (the
/// browser extension, the desktop app, the mobile apps) drives its
/// platform fill UI from these decisions instead of re-implementing
/// origin matching, which is exactly where credential-phishing bugs
/// live.
///
/// Discipline, pinned by the tests in `tests/autofill_flow.rs`:
///
/// - **Origin = (scheme, host, effective port).** Hosts compare
///   case-insensitively with one trailing dot stripped. No public-
///   suffix / registrable-domain logic exists in this tree, and none
///   is faked: the only relations recognised are exact host,
///   page-is-a-subdomain-of-the-stored-host, and
///   stored-is-a-subdomain-of-the-page.
/// - **Scheme downgrade is a hard refusal:** an `https` credential
///   is never offered to an `http` page, even on the exact host.
/// - **A stored host more specific than the page is a hard
///   refusal:** a credential stored for `login.example.com` is
///   never offered on `example.com` (the page is broader than the
///   credential's scope).
/// - **A page deeper than the stored host needs confirmation:** a
///   credential stored for `example.com` is offered on
///   `login.example.com` only as `Confirm(SubdomainOfStoredHost)`.
/// - **IP-literal hosts match exactly only** — no subdomain
///   relation is ever derived for them.
/// - **A locked vault yields nothing:** no candidates (not even
///   item names/usernames — a locked vault does not leak its
///   metadata to a page query) and no payload. "Unlocked" here is
///   the shell-asserted state, the same discipline as P-15's lock
///   policy: a shell that completed a biometric unlock asserts
///   `Unlocked`; this core never performs or fakes a biometric
///   check itself.
/// - **Candidates carry no password.** The payload is produced
///   separately by [`autofill::fill_payload`], which recomputes the
///   decision and releases the password only on `Fill`.
/// - **TOTP codes are NOT part of the payload.** Integrated-
///   authenticator filling (P-2) goes through the authenticator
///   path, and Q-21 stands: the vault account's own 2FA is never
///   held by the integrated authenticator.
///
/// The extension surface in this slice is the manifest template
/// ([`autofill::EXTENSION_MANIFEST_JSON`]): a Manifest V3 manifest
/// requesting only `activeTab` + `scripting` (fill happens on a
/// user gesture against the active tab; no host permissions are
/// requested up front and `<all_urls>` appears nowhere). NOT built
/// in this slice, named so it is never rounded up: the extension's
/// background/content-script runtime wiring, the native desktop
/// app, the native iOS/Android shells and their OS autofill
/// providers (W6, last by plan), store packaging, and any hardware
/// biometric prompt (shell scope, asserted into this core as the
/// unlock state).
pub mod autofill {
    use il_pass_core::{Item, ItemData};

    /// The browser-extension manifest template (Manifest V3). The
    /// extension shell ships this manifest with its background and
    /// content scripts; the autofill decisions it acts on come from
    /// this module. Pinned by test: it parses, it is MV3, and its
    /// permission set is exactly the minimal gesture-driven set.
    pub const EXTENSION_MANIFEST_JSON: &str = r#"{
  "manifest_version": 3,
  "name": "Prism — by Interstitium Labs",
  "version": "0.1.0",
  "description": "Prism Pass autofill. Decisions are computed by the il-web-client autofill core; the extension holds no vault logic of its own.",
  "permissions": ["activeTab", "scripting"],
  "host_permissions": [],
  "action": { "default_title": "Prism Pass" },
  "background": { "service_worker": "background.js" }
}"#;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Scheme {
        Http,
        Https,
    }

    impl Scheme {
        pub fn default_port(&self) -> u16 {
            match self {
                Scheme::Http => 80,
                Scheme::Https => 443,
            }
        }
        pub fn as_str(&self) -> &'static str {
            match self {
                Scheme::Http => "http",
                Scheme::Https => "https",
            }
        }
    }

    #[derive(Debug, thiserror::Error, PartialEq, Eq)]
    pub enum OriginError {
        #[error("URL has no scheme separator: {0}")]
        Malformed(String),
        #[error("unsupported URL scheme: {0}")]
        UnsupportedScheme(String),
        #[error("URL carries userinfo, which autofill never trusts: {0}")]
        UserinfoNotAllowed(String),
        #[error("URL has an empty host: {0}")]
        EmptyHost(String),
        #[error("URL has an invalid port: {0}")]
        InvalidPort(String),
    }

    /// A parsed page origin: the only thing autofill ever matches
    /// against. Paths, queries and fragments are not part of an
    /// origin and are discarded at parse time.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PageOrigin {
        pub scheme: Scheme,
        pub host: String,
        /// The effective port (explicit, or the scheme default).
        pub port: u16,
    }

    fn normalize_host(raw: &str) -> String {
        let lower = raw.trim().to_ascii_lowercase();
        lower.strip_suffix('.').unwrap_or(&lower).to_string()
    }

    fn is_ip_host(host: &str) -> bool {
        if host.contains(':') {
            return true; // IPv6 literal (stored without brackets)
        }
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Split an authority (`host`, `host:port`, `[v6]`, `[v6]:port`)
    /// into a normalized host and an optional explicit port.
    fn split_authority(authority: &str, whole: &str) -> Result<(String, Option<u16>), OriginError> {
        if authority.contains('@') {
            return Err(OriginError::UserinfoNotAllowed(whole.to_string()));
        }
        let (host_raw, port) = if let Some(rest) = authority.strip_prefix('[') {
            let close = rest
                .find(']')
                .ok_or_else(|| OriginError::Malformed(whole.to_string()))?;
            let host = &rest[..close];
            let tail = &rest[close + 1..];
            if tail.is_empty() {
                (host.to_string(), None)
            } else if let Some(p) = tail.strip_prefix(':') {
                let parsed = p
                    .parse::<u16>()
                    .map_err(|_| OriginError::InvalidPort(whole.to_string()))?;
                (host.to_string(), Some(parsed))
            } else {
                return Err(OriginError::Malformed(whole.to_string()));
            }
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                // A bare IPv6 literal without brackets is not a
                // valid authority; refuse rather than guess.
                return Err(OriginError::Malformed(whole.to_string()));
            }
            let parsed = p
                .parse::<u16>()
                .map_err(|_| OriginError::InvalidPort(whole.to_string()))?;
            (h.to_string(), Some(parsed))
        } else {
            (authority.to_string(), None)
        };
        let host = normalize_host(&host_raw);
        if host.is_empty() {
            return Err(OriginError::EmptyHost(whole.to_string()));
        }
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(OriginError::Malformed(whole.to_string()));
        }
        Ok((host, port))
    }

    fn authority_of(url: &str) -> &str {
        let end = url
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(url.len());
        &url[..end]
    }

    impl PageOrigin {
        pub fn parse(url: &str) -> Result<PageOrigin, OriginError> {
            let trimmed = url.trim();
            let (scheme_raw, rest) = trimmed
                .split_once("://")
                .ok_or_else(|| OriginError::Malformed(url.to_string()))?;
            let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
                "http" => Scheme::Http,
                "https" => Scheme::Https,
                other => return Err(OriginError::UnsupportedScheme(other.to_string())),
            };
            let (host, port) = split_authority(authority_of(rest), url)?;
            Ok(PageOrigin {
                scheme,
                host,
                port: port.unwrap_or_else(|| scheme.default_port()),
            })
        }

        pub fn origin_string(&self) -> String {
            if self.port == self.scheme.default_port() {
                format!("{}://{}", self.scheme.as_str(), self.host)
            } else {
                format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
            }
        }
    }

    /// A stored item URI, parsed leniently: Proton exports and
    /// hand-entered items alike carry scheme-less hosts
    /// (`github.com`), which are meaningful autofill scopes and are
    /// kept — with the scheme recorded as unspecified rather than
    /// invented.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct StoredOrigin {
        scheme: Option<Scheme>,
        host: String,
        port: Option<u16>,
    }

    fn parse_stored_uri(uri: &str) -> Option<StoredOrigin> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
            let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
                "http" => Scheme::Http,
                "https" => Scheme::Https,
                _ => return None,
            };
            let (host, port) = split_authority(authority_of(rest), uri).ok()?;
            Some(StoredOrigin {
                scheme: Some(scheme),
                host,
                port,
            })
        } else {
            let (host, port) = split_authority(authority_of(trimmed), uri).ok()?;
            Some(StoredOrigin {
                scheme: None,
                host,
                port,
            })
        }
    }

    /// The shell-asserted vault unlock state. A biometric unlock
    /// completed by a shell (P-15 discipline: biometrics are
    /// shell-asserted proof, never performed in core) is asserted
    /// to this core as `Unlocked`, identically to a password
    /// unlock — this enum deliberately does not distinguish them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VaultUnlockState {
        Locked,
        Unlocked,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConfirmReason {
        /// The page is a subdomain of the stored host.
        SubdomainOfStoredHost,
        /// The stored URI is `http` and the page is `https` on the
        /// exact host (an upgrade — safe, but the user confirms the
        /// credential's scope widens to the secure origin).
        SchemeUpgrade,
        /// The stored URI named no scheme and the page is `http`:
        /// the credential would be exposed to a plaintext page the
        /// item never scoped.
        UnschemedStoredUriOnHttpPage,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RefuseReason {
        /// No host relation at all — the item is not a candidate.
        NoHostRelation,
        /// An `https` credential was requested by an `http` page.
        SchemeDowngrade,
        /// The stored host is a subdomain of the page host: the
        /// page is broader than the credential's scope.
        StoredMoreSpecificThanPage,
        /// Both sides name ports and they differ (after default
        /// normalization): a different origin.
        PortMismatch,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FillDecision {
        Fill,
        Confirm(ConfirmReason),
        Refuse(RefuseReason),
    }

    impl FillDecision {
        fn rank(&self) -> u8 {
            match self {
                FillDecision::Fill => 2,
                FillDecision::Confirm(_) => 1,
                FillDecision::Refuse(_) => 0,
            }
        }
    }

    /// The decision for one stored origin against the page. Pure:
    /// same inputs, same decision, pinned by tests.
    fn decide(page: &PageOrigin, stored: &StoredOrigin) -> FillDecision {
        // Host relation first.
        let exact = page.host == stored.host;
        let page_is_sub = !exact
            && !is_ip_host(&page.host)
            && !is_ip_host(&stored.host)
            && page.host.ends_with(&format!(".{}", stored.host));
        let stored_is_sub = !exact
            && !is_ip_host(&page.host)
            && !is_ip_host(&stored.host)
            && stored.host.ends_with(&format!(".{}", page.host));
        if !exact && !page_is_sub && !stored_is_sub {
            return FillDecision::Refuse(RefuseReason::NoHostRelation);
        }
        if stored_is_sub {
            return FillDecision::Refuse(RefuseReason::StoredMoreSpecificThanPage);
        }
        // Scheme downgrade is refused before any confirm is
        // considered: an https credential never goes to http.
        if stored.scheme == Some(Scheme::Https) && page.scheme == Scheme::Http {
            return FillDecision::Refuse(RefuseReason::SchemeDowngrade);
        }
        // An explicit stored port that differs from the page's
        // effective port is a different origin.
        if let Some(stored_port) = stored.port {
            if stored_port != page.port {
                return FillDecision::Refuse(RefuseReason::PortMismatch);
            }
        }
        if page_is_sub {
            return FillDecision::Confirm(ConfirmReason::SubdomainOfStoredHost);
        }
        match (stored.scheme, page.scheme) {
            (Some(Scheme::Http), Scheme::Https) => {
                FillDecision::Confirm(ConfirmReason::SchemeUpgrade)
            }
            (None, Scheme::Http) => {
                FillDecision::Confirm(ConfirmReason::UnschemedStoredUriOnHttpPage)
            }
            _ => FillDecision::Fill,
        }
    }

    /// One item offered for a page. Carries NO password: the shell
    /// lists candidates, and the payload is released separately by
    /// [`fill_payload`] only on an unqualified `Fill`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AutofillCandidate {
        pub item_id: String,
        pub name: String,
        pub username: Option<String>,
        pub decision: FillDecision,
        /// The stored URI that produced this (best) decision.
        pub matched_uri: String,
    }

    /// All fillable candidates for a page, best decisions first
    /// (`Fill` before `Confirm`), then by name. A locked vault
    /// yields an empty vec — a page query against a locked vault
    /// learns nothing, not even which items exist.
    pub fn candidates(
        page: &PageOrigin,
        items: &[Item],
        unlock: VaultUnlockState,
    ) -> Vec<AutofillCandidate> {
        if unlock == VaultUnlockState::Locked {
            return Vec::new();
        }
        let mut out = Vec::new();
        for item in items {
            let login = match &item.data {
                ItemData::Login(login) => login,
                _ => continue,
            };
            if login.username.is_none() && login.password.is_none() {
                continue;
            }
            let mut best: Option<(FillDecision, &str)> = None;
            for uri in &login.uris {
                let Some(stored) = parse_stored_uri(uri) else {
                    continue; // a malformed stored URI scopes nothing
                };
                let decision = decide(page, &stored);
                if decision == FillDecision::Refuse(RefuseReason::NoHostRelation) {
                    continue;
                }
                let better = match &best {
                    None => true,
                    Some((current, _)) => decision.rank() > current.rank(),
                };
                if better {
                    best = Some((decision, uri));
                }
            }
            if let Some((decision, matched_uri)) = best {
                if matches!(decision, FillDecision::Fill | FillDecision::Confirm(_)) {
                    out.push(AutofillCandidate {
                        item_id: item.id.clone(),
                        name: login.name.clone(),
                        username: login.username.clone(),
                        decision,
                        matched_uri: matched_uri.to_string(),
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            b.decision
                .rank()
                .cmp(&a.decision.rank())
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    #[derive(Debug, thiserror::Error, PartialEq, Eq)]
    pub enum AutofillError {
        #[error("the vault is locked; autofill releases nothing")]
        Locked,
        #[error("this fill requires explicit user confirmation: {0:?}")]
        ConfirmationRequired(ConfirmReason),
        #[error("autofill refused for this page: {0:?}")]
        Refused(RefuseReason),
        #[error("the item is not a login item")]
        NotALogin,
    }

    /// The credentials a shell types into the page. TOTP is
    /// deliberately absent (see the module docs).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FillPayload {
        pub username: Option<String>,
        pub password: Option<String>,
    }

    /// Release the fill payload for one item on one page. The
    /// decision is recomputed here — a shell cannot talk this
    /// function into releasing a password for a page the item does
    /// not scope to, and a `Confirm` decision releases nothing
    /// until the shell has collected the confirmation and re-asks
    /// through its own confirmed path (which is this same check
    /// with the confirmation recorded shell-side; the core's
    /// contract is that only `Fill` releases).
    pub fn fill_payload(
        page: &PageOrigin,
        item: &Item,
        unlock: VaultUnlockState,
    ) -> Result<FillPayload, AutofillError> {
        if unlock == VaultUnlockState::Locked {
            return Err(AutofillError::Locked);
        }
        let login = match &item.data {
            ItemData::Login(login) => login,
            _ => return Err(AutofillError::NotALogin),
        };
        let mut best: Option<FillDecision> = None;
        for uri in &login.uris {
            let Some(stored) = parse_stored_uri(uri) else {
                continue;
            };
            let decision = decide(page, &stored);
            if decision == FillDecision::Refuse(RefuseReason::NoHostRelation) {
                continue;
            }
            let better = match &best {
                None => true,
                Some(current) => decision.rank() > current.rank(),
            };
            if better {
                best = Some(decision);
            }
        }
        match best {
            Some(FillDecision::Fill) => Ok(FillPayload {
                username: login.username.clone(),
                password: login.password.clone(),
            }),
            Some(FillDecision::Confirm(reason)) => {
                Err(AutofillError::ConfirmationRequired(reason))
            }
            Some(FillDecision::Refuse(reason)) => Err(AutofillError::Refused(reason)),
            None => Err(AutofillError::Refused(RefuseReason::NoHostRelation)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_navigation_is_the_full_web_suite() {
        let nav = WebShell::navigation();
        assert_eq!(nav.len(), il_platform::modules::SUITE_MODULES.len());
        assert!(nav.iter().any(|m| m.id == "pass"));
        assert!(nav.iter().any(|m| m.id == "fax"));
        assert_eq!(WebShell::surface(), Surface::Web);
    }

    // -- C-11 (lane L-139) -------------------------------------------------

    fn cal_ts(y: i64, m: u32, d: u32, h: i64) -> i64 {
        cal_days_from_civil(y, m, d) * CAL_SECS_PER_DAY + h * 3600
    }

    fn occ(event_id: &str, title: &str, start: i64, end: i64) -> CalendarOccurrence {
        CalendarOccurrence {
            event_id: event_id.to_string(),
            calendar_id: "cal-1".to_string(),
            title: title.to_string(),
            start,
            end,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
        }
    }

    /// ISO week fixtures, each verified lane L-139 against the
    /// system `date -d <date> '+%V %G'` (GNU coreutils): the
    /// week-of-year (%V) and week-year (%G) below are that command's
    /// output, not hand-computed values.
    #[test]
    fn iso_week_fixtures_verified_against_system_date() {
        // (date, ISO week, ISO week-year) — `date +%V %G` output.
        let fixtures: &[((i64, u32, u32), i64, u32)] = &[
            // A 53-week year (2020): its last day is in its own W53.
            ((2020, 12, 31), 2020, 53),
            // First days of January in W53 of the PREVIOUS week-year.
            ((2021, 1, 1), 2020, 53),
            ((2021, 1, 3), 2020, 53),
            ((2021, 1, 4), 2021, 1),
            // Last days of December in W01 of the NEXT week-year.
            ((2019, 12, 30), 2020, 1),
            ((2019, 12, 29), 2019, 52),
            // Another 53-week year boundary (2026).
            ((2026, 12, 31), 2026, 53),
            ((2027, 1, 1), 2026, 53),
            // 53-week years 2015 and 2004, January spillover.
            ((2015, 12, 31), 2015, 53),
            ((2016, 1, 1), 2015, 53),
            ((2005, 1, 1), 2004, 53),
            // An ordinary mid-year week.
            ((2026, 1, 1), 2026, 1),
        ];
        for &((y, m, d), want_year, want_week) in fixtures {
            assert_eq!(
                iso_week(cal_ts(y, m, d, 12)),
                (want_year, want_week),
                "ISO week of {y}-{m:02}-{d:02}"
            );
        }
    }

    #[test]
    fn week_view_starts_on_monday() {
        // 2026-06-10 is a Wednesday; its week starts Monday 2026-06-08.
        let wed = cal_ts(2026, 6, 10, 12);
        assert_eq!(week_monday(wed), cal_ts(2026, 6, 8, 0));
        let view = week_view_from_occurrences(Vec::new(), week_monday(wed));
        assert_eq!(view.days.len(), 7);
        assert_eq!((view.days[0].year, view.days[0].month, view.days[0].day), (2026, 6, 8));
        assert_eq!((view.days[6].year, view.days[6].month, view.days[6].day), (2026, 6, 14));
        // Every day of the week carries the week's ISO numbers.
        assert!(view.days.iter().all(|d| (d.iso_week_year, d.iso_week) == (view.iso_week_year, view.iso_week)));
    }

    /// The midnight-spanning rule: an occurrence 23:00 → 01:00 is
    /// placed ONLY in its start day's cell — the next day's view,
    /// built from a fetched set that (per the service's overlap
    /// semantics) includes it, does not repeat it.
    #[test]
    fn midnight_spanning_occurrence_placed_on_start_day_only() {
        let night = occ("e-night", "Night Shift", cal_ts(2026, 6, 12, 23), cal_ts(2026, 6, 13, 1));
        let fetched = vec![night];
        let friday = day_from_occurrences(fetched.clone(), cal_ts(2026, 6, 12, 0));
        assert_eq!(friday.occurrences.len(), 1);
        let saturday = day_from_occurrences(fetched, cal_ts(2026, 6, 13, 0));
        assert!(saturday.occurrences.is_empty());
    }

    /// Month-grid rule: complete Monday-first weeks; borrowed
    /// leading/trailing days are present and marked `in_month ==
    /// false`. June 2026 starts on a Monday (no leading borrow) and
    /// ends mid-week (5 trailing days, Jul 1..5). February 2026
    /// starts on a Sunday (6 leading days, Jan 26..31) and ends on
    /// a Saturday (1 trailing day, Mar 1). Weekdays verified with
    /// the system `date` lane L-139.
    #[test]
    fn month_grid_complete_weeks_with_marked_borrowed_days() {
        let (start, end, y, m) = month_grid(cal_ts(2026, 6, 15, 0));
        assert_eq!((y, m), (2026, 6));
        assert_eq!(start, cal_ts(2026, 6, 1, 0));
        assert_eq!(end, cal_ts(2026, 7, 6, 0));
        let view = month_view_from_occurrences(Vec::new(), start, end, y, m);
        let cells: Vec<&MonthCell> = view.weeks.iter().flatten().collect();
        assert_eq!(cells.len(), 35);
        assert!(cells[..30].iter().all(|c| c.in_month));
        assert!(cells[30..].iter().all(|c| !c.in_month));
        assert_eq!((cells[34].day.month, cells[34].day.day), (7, 5));

        let (start, end, y, m) = month_grid(cal_ts(2026, 2, 10, 0));
        assert_eq!((y, m), (2026, 2));
        assert_eq!(start, cal_ts(2026, 1, 26, 0));
        assert_eq!(end, cal_ts(2026, 3, 2, 0));
        let view = month_view_from_occurrences(Vec::new(), start, end, y, m);
        let cells: Vec<&MonthCell> = view.weeks.iter().flatten().collect();
        assert_eq!(cells.len(), 35);
        assert!(cells[..6].iter().all(|c| !c.in_month));
        assert!(cells[6..34].iter().all(|c| c.in_month));
        assert!(!cells[34].in_month);
        assert_eq!((cells[34].day.month, cells[34].day.day), (3, 1));
    }

    #[test]
    fn agenda_groups_by_start_day_chronological() {
        let a = occ("e-a", "A", cal_ts(2026, 6, 9, 9), cal_ts(2026, 6, 9, 10));
        let b = occ("e-b", "B", cal_ts(2026, 6, 8, 15), cal_ts(2026, 6, 8, 16));
        let c = occ("e-c", "C", cal_ts(2026, 6, 8, 9), cal_ts(2026, 6, 8, 10));
        // Deliberately unordered input; the agenda sorts it.
        let view = agenda_from_occurrences(vec![a, b, c], cal_ts(2026, 6, 8, 0), cal_ts(2026, 6, 15, 0));
        assert_eq!(view.days.len(), 2);
        assert_eq!(view.days[0].day, 8);
        assert_eq!(
            view.days[0].occurrences.iter().map(|o| o.title.as_str()).collect::<Vec<_>>(),
            vec!["C", "B"]
        );
        assert_eq!(view.days[1].day, 9);
    }

    // -- C-9 client half (lane L-150) --------------------------------------

    /// The pure Drive-file → attachment mapping: filename, blob
    /// ref (verbatim), registered size and declared content type
    /// land in the core attachment shape unchanged.
    #[test]
    fn attachment_for_file_is_a_pure_field_mapping() {
        let file = DriveFileSummary {
            node_id: "node-1".to_string(),
            filename: "agenda.pdf".to_string(),
            reference: "att-0123456789abcdef0123456789abcdef".to_string(),
            size_bytes: 42,
            content_type: Some("application/pdf".to_string()),
        };
        let att = attachment_for_file(&file);
        assert_eq!(att.filename, "agenda.pdf");
        assert_eq!(att.reference, "att-0123456789abcdef0123456789abcdef");
        assert_eq!(att.size_bytes, Some(42));
        assert_eq!(att.content_type.as_deref(), Some("application/pdf"));
    }

    /// Blob refs minted for uploads are single URL-safe path
    /// segments (`att-` + 32 lowercase hex chars) and unique per
    /// mint.
    #[test]
    fn minted_blob_refs_are_url_safe_segments_and_unique() {
        let a = new_blob_ref();
        let b = new_blob_ref();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert!(a.starts_with("att-"));
        assert!(a[4..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    /// Search match rule: title / description / location, substring,
    /// Unicode-lowercase case-insensitive; absent fields never match;
    /// an empty (or whitespace) query matches nothing.
    #[test]
    fn search_match_rule_fields_and_case() {
        let mut by_title = occ("e-1", "Dentist Appointment", cal_ts(2026, 6, 10, 14), cal_ts(2026, 6, 10, 15));
        by_title.location = Some("Riverside Clinic".to_string());
        by_title.description = Some("Annual checkup and cleaning".to_string());
        let other = occ("e-2", "Standup", cal_ts(2026, 6, 10, 9), cal_ts(2026, 6, 10, 10));
        let set = vec![by_title, other];
        assert_eq!(search_in_occurrences(&set, "DENTIST").len(), 1);
        assert_eq!(search_in_occurrences(&set, "riverside").len(), 1);
        assert_eq!(search_in_occurrences(&set, "Cleaning").len(), 1);
        assert_eq!(search_in_occurrences(&set, "standup").len(), 1);
        assert!(search_in_occurrences(&set, "").is_empty());
        assert!(search_in_occurrences(&set, "   ").is_empty());
        assert!(search_in_occurrences(&set, "nomatch").is_empty());
    }
}
