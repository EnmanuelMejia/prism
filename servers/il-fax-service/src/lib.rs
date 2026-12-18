//! `il-fax-service` — Interstitium Fax: the suite's digital fax service
//! (spec §2.11, register G-F1, rows F-1..F-8), built as the service layer
//! over `il-carrier-core` (spec §2.13).
//!
//! Implemented in this slice (Lane L-6, 2026-11-17):
//!
//! - **Outbound fax jobs (F-1 send path, F-8 states)** — `POST
//!   /api/v1/faxes` creates a carrier-core [`FaxJob`] after validating the
//!   sending DID against the canonical registry: the DID must resolve
//!   tenant-scoped, must be fax-capable, and must pass the STIR/SHAKEN
//!   guard ([`il_carrier_core::attest`]) on its home carrier. Refusals
//!   surface as typed errors (`{error, code}` JSON with a 4xx status),
//!   never as a silent downgrade or a fake send.
//! - **The carrier seam, honestly** — the send path calls
//!   [`CarrierAdapter::send_fax`]. An unconfigured adapter returns
//!   `SeamNotConfigured`; the service then records the job as
//!   `BlockedOnCarrierConfig` (core state `Failed`, so the carrier-core
//!   retry edge stays legal). A job reaches `Delivered` ONLY when an
//!   adapter returns `Ok` — i.e. a carrier delivery confirmation (machine
//!   receipt, F-4/Q-39) — which in this build happens only in tests with a
//!   mock adapter. No network calls, no signups, no purchases.
//! - **Cover pages (F-4/F-5 slice)** — a [`CoverPage`] (to/from/company/
//!   subject/message) rendered to a plain-text first page stored on the
//!   job record; the confidentiality notice is on by default (F-6
//!   minimum-necessary default). A `cover_note` shorthand fills the
//!   message field.
//! - **Inbound faxes (F-2 slice)** — `POST /api/v1/faxes/inbound`
//!   (webhook-shaped; adapter-fed) records a received fax with page count
//!   and caller ID after validating the receiving DID.
//! - **Number management (F-7 slice)** — `POST /api/v1/numbers` registers
//!   a DID into this service's persisted copy of the canonical registry
//!   (the registry *type* and its rules are carrier-core's; each service
//!   persists its own instance in this wave).
//! - **Retry (F-8)** — `POST /api/v1/faxes/{id}/retry` is legal only from
//!   `Failed`/`BlockedOnCarrierConfig`; legality is governed by the
//!   carrier-core state machine (`Failed -> Queued`), so retrying a
//!   `Delivered` job is a typed 409.
//!
//! NOT claimed here: document rendering for F-1 beyond the text
//! renderer (document intake + multi-document merge landed in
//! L-105, below; F-1 *text* rendering landed in L-156, at the
//! bottom). PDF/image/office rendering stays a named remainder.
//! The PSTN leg stays PARTNER-GATED at the adapter seam.
//!
//! Added in this slice (Lane L-48, 2026-11-17) — the F-1/F-6/F-7/F-8
//! depth remainders, all service-level (no gateway is faked):
//!
//! - **F-1 scheduled + batch send** — a send job may carry
//!   `scheduled_at`; it then sits at service status `Scheduled` (core
//!   `Queued`, no send attempted) until due. [`job_is_due`] is a pure
//!   function; `POST /api/v1/faxes/scheduled/release` (optional `now`)
//!   moves due jobs into the send path — no background daemon exists
//!   or is claimed. Contact groups (`POST/GET/DELETE
//!   /api/v1/fax-groups`) hold name + member numbers; `POST
//!   /api/v1/faxes/batch` creates one job per recipient in a single
//!   store mutation under a shared `batch_id`; a bad member number
//!   fails THAT job typed (`invalid_destination_number`), never the
//!   batch silently.
//! - **F-8 retry/backoff + per-page partials** — every outbound job
//!   carries a [`RetryPolicy`] (data: max attempts, base secs,
//!   multiplier, cap); [`retry_next_attempt_at`] is a pure bounded
//!   function of attempt count (no sleeping anywhere). Gateway events
//!   (`POST /api/v1/faxes/{id}/events`, adapter/webhook-fed — no real
//!   gateway is wired) report `pages_sent`/`pages_total`; a terminal
//!   report with `pages_sent < pages_total` is a FAILURE
//!   (`partial_transmission`), never a success, with a resume path:
//!   `POST /api/v1/faxes/{id}/resume` creates a continuation job
//!   referencing the original and carrying only the remaining pages.
//!   Retryable failure classes (busy / no-answer) schedule
//!   `next_attempt_at` per policy; non-retryable classes are terminal
//!   immediately.
//! - **F-7 routing + blocklist** — per-number routing rules
//!   (`POST/GET/DELETE /api/v1/numbers/{did}/routing`: route target
//!   user | team | folder, target as data) are resolved on inbound and
//!   recorded on the inbound record. The sender blocklist
//!   (`POST/GET /api/v1/blocklist`, `DELETE /api/v1/blocklist/{id}`,
//!   per tenant, optionally per receiving number) records a blocked
//!   sender's inbound fax as `Blocked` — visible in the archive with
//!   its reason — and never routes or email-delivers it.
//! - **F-6 per-fax access audit log** — an append-only persisted audit
//!   trail: read / export / send / retry / resume / block actions on a
//!   fax append `{fax_id, actor, action, at, detail}`; `GET
//!   /api/v1/faxes/{id}/audit` reads it tenant-scoped. There are NO
//!   update/delete routes for audit entries. The F-6 defaults above
//!   (confidentiality notice on, no content thumbnails in
//!   notifications) are untouched.
//!
//! NOT claimed for L-48: document rendering for F-1 (document
//! intake + multi-document merge landed in L-105, below; text
//! rendering landed in L-156), real
//! gateway events for F-8 (events arrive through the endpoint above,
//! fed by an adapter that does not exist in this build), or Mail/Drive
//! landing for F-2-class flows.
//!
//! Added in this slice (Lane L-105, 2026-11-17) — F-1 document intake
//! + multi-document merge on the DIRECT send path (`POST
//! /api/v1/faxes`, the L-6 API — not the F-3 email path):
//!
//! - **Document intake** — a send request may carry `documents`: one
//!   or more `{name, content_type, pages, content_base64}`. Each is
//!   recorded on the job as a [`FaxDocument`]: caller-supplied name,
//!   media type gated by the SAME supported-type set as F-3
//!   attachments ([`attachment_type_supported`], now factored through
//!   [`document_media_class`]: PDF / image / office / plain text —
//!   anything else is refused typed `unsupported_document`, no job
//!   created), byte length and hex SHA-256 computed from the decoded
//!   bytes (the bytes themselves are NEVER stored — this store holds
//!   hashes + metadata only; there is no blob facility in this
//!   service and none is invented), and a page count. Page-count
//!   honesty, following the F-5 `supplied_text` precedent: without a
//!   renderer no page count can be derived here, so every document's
//!   count is caller-supplied and labeled `page_count_source =
//!   "supplied"` — never relabeled as derived.
//! - **Merge** — multiple documents on one send merge into ONE
//!   transmission: one job, documents kept in caller order, the job's
//!   `pages` is the sum of the document pages. A single document
//!   behaves exactly as the pre-existing send (plus its document
//!   record). An absent or empty `documents` list falls back to the
//!   existing no-document send, which still requires `pages` — that
//!   is the documented choice for the empty case. An explicit `pages`
//!   that disagrees with the document sum is refused typed
//!   (`pages_documents_mismatch`), never silently reconciled. The
//!   merged job flows through the existing send path unchanged
//!   (cover page, attestation, carrier seam): an unconfigured seam
//!   still yields `BlockedOnCarrierConfig`, never a fake `Delivered`,
//!   and a scheduled merged send releases as ONE job.
//! - **Render** — at L-105 time, rendering documents to fax image
//!   format stayed at the gateway/renderer seam: NOT built, NOT
//!   faked. Every document record (and the job) carried
//!   `render_state = "not_wired_renderer_seam_only"` saying exactly
//!   that. SUPERSEDED IN PART by L-156 (below): text documents now
//!   render for real when a renderer is configured; the default
//!   (unconfigured) behavior above is unchanged.
//!
//! NOT claimed for L-105: document rendering (L-156, below, for
//! text), a blob/object store for document bytes, or batch-send
//! document carriage (batch keeps its existing `pages` shape;
//! documents ride the direct + scheduled send paths).
//!
//! Added in this slice (Lane L-106, 2026-11-17) — the F-2 landing and
//! F-8 alert remainders named open in the ledger:
//!
//! - **F-2 Mail/Drive landing** — every non-blocked inbound fax
//!   creates TWO [`FaxLandingRecord`]s at receive time: a
//!   `mail_inbox` landing through the existing mail seam (a new
//!   default-blocked operation on [`FaxMailAdapter`], sharing the
//!   F-3 seam's adapter, config and `BlockedOnMailConfig` state —
//!   but a record type of its own, because a suite-inbox landing is
//!   not an external email copy: it exists for every routed inbound
//!   fax, names the inbox owner derived from the F-7 routing target,
//!   and needs no `notify_email`), and a `drive_archive` landing
//!   through a NEW drive seam ([`FaxDriveAdapter`], default
//!   `BlockedOnDriveConfig`). Each record carries fax id,
//!   destination, sender number, page count and its seam state. A
//!   blocked seam never blocks the receive: the fax is still
//!   `Received` in this service, exactly as a blocked F-3 mail seam
//!   never blocks a receive. A BLOCKED (F-7 blocklist) inbound is
//!   never landed — no landing records at all, as it is never
//!   routed or emailed.
//! - **F-8 real-time alerts** — [`FaxAlertRecord`]s over a NEW
//!   notification seam ([`FaxNotificationAdapter`], default
//!   `BlockedOnNotificationConfig`), emitted synchronously at the
//!   event inside the service (that is what "real-time" means at
//!   this layer; no daemon, push gateway or Mail delivery is
//!   claimed — the seam state says so). Exactly two event points:
//!   (a) inbound receive, after routing/blocklist resolution, to
//!   the routing target only — a blocked fax raises NO receive
//!   alert, and no security/ops alert is invented for it; (b) an
//!   outbound fax reaching a FINAL delivery state (`Delivered`, or
//!   terminal `Failed` incl. the L-48 per-page partial terminal,
//!   whose alert carries `pages_sent`/`pages_total`). Non-final
//!   transitions (sending / confirming / retry-scheduled, and the
//!   carrier seam's retryable `BlockedOnCarrierConfig`) emit NO
//!   delivery alert, and at most one `delivery_final` alert exists
//!   per fax: a fax that retries then delivers emits exactly one.
//!
//! NOT claimed for L-106: a live Mail inbox, Drive archive, or
//! notification channel behind those seams (each stops at its
//! named blocked state until a deployment wires an adapter; success
//! states are reached only through test doubles in this build),
//! or F-1 document rendering (at the time the sole F-row remainder
//! after this slice; text rendering landed in L-156, below).
//!
//! Added in this slice (Lane L-39, 2026-11-17) — the F-3 and F-5 slices
//! L-6 deliberately left unexposed:
//!
//! - **Email-to-fax (F-3 send side)** — `POST /api/v1/faxes/email-to-fax`
//!   is the Stalwart-hook-shaped ingress for mail addressed to
//!   `<number>@fax.<domain>` (the row's `<number>@fax` on his domain):
//!   [`parse_fax_email_address`] extracts and normalizes the destination
//!   number, attachments become the fax body (their declared page counts
//!   sum to the transmission's pages; a body-only mail becomes one text
//!   page), and the resulting job traverses the exact outbound path
//!   above — registry/attestation validation, then the carrier seam, so
//!   an unconfigured carrier still yields `BlockedOnCarrierConfig`,
//!   never a fake send. Unsupported attachment types are refused typed.
//! - **Fax-to-email (F-3 receive side)** — an inbound fax may name a
//!   `notify_email`; the service then creates a [`FaxEmailDelivery`]
//!   whose subject/body identify the sender's number and whose single
//!   attachment descriptor is the received fax as PDF. Delivery goes
//!   through the mail seam ([`FaxMailAdapter`]): the default adapter is
//!   unconfigured (no Stalwart/SMTP wiring in this build), so the record
//!   stops at `BlockedOnMailConfig`; it reaches `Emailed` ONLY when an
//!   adapter returns `Ok` — in this build, only test doubles do. The
//!   same delivery can be (re)requested with
//!   `POST /api/v1/faxes/{id}/email` and listed with
//!   `GET /api/v1/faxes/{id}/email-deliveries`.
//! - **Searchable fax archive (F-5)** — `POST /api/v1/faxes/{id}/archive`
//!   archives a sent or received fax. Text enters the index two honest
//!   ways only: caller-supplied document text (`text_source =
//!   "supplied_text"` — text the hook/adapter already holds, NOT OCR),
//!   or the OCR seam ([`FaxOcrAdapter`]), whose default adapter is
//!   unconfigured: the archive entry is then created metadata-only with
//!   `ocr_status = BlockedOnOcrConfig` (searchable by number, contact
//!   and date; NOT by content — no text was ever extracted). A real OCR
//!   engine returning text in tests is a named test double.
//!   `GET /api/v1/faxes/archive/search` searches by content tokens,
//!   number, contact, date range and direction over the persisted
//!   archive entries. Retention is policy data on the entry
//!   (`retention_policy` / `retain_until`, the E-14 org retention
//!   engine's service-side remainder — the engine itself is not in this
//!   service); `POST /api/v1/faxes/archive/purge-expired` removes only
//!   entries whose `retain_until` has passed. Export:
//!   `GET /api/v1/faxes/{id}/archive/export?format=original` returns the
//!   indexed text the service actually holds; `format=pdf` stops at the
//!   document/object-store seam (`BlockedOnDocumentStore`) because no
//!   PDF bytes or Garage object fetch are wired in this service.
//!
//! NOT claimed for F-3/F-5: a live Stalwart hook or SMTP send, a real
//! OCR engine, Garage object storage/fetch, PDF rendering, or the E-14
//! retention engine itself. Each stops at its named seam above.
//!
//! Added in this slice (Lane L-156, 2026-11-18) — F-1 document
//! rendering: the renderer seam plus a real text renderer.
//!
//! - **Renderer seam** — [`FaxRenderAdapter`] beside the existing
//!   F-2/F-3/F-5/F-8 seams, injected through [`FaxConfig`] exactly
//!   like them. The default is [`UnconfiguredRenderAdapter`], which
//!   preserves the pre-L-156 behavior byte-for-byte: every document
//!   keeps `render_state = "not_wired_renderer_seam_only"` and its
//!   caller-supplied page count. Seam failures are typed
//!   [`FaxSeamError`] variants: `NotConfigured`,
//!   `UnsupportedMediaClass`, `RenderFailed`.
//! - **Text renderer** — [`TextFaxRenderer`] renders media class
//!   `"text"` (plain-text documents, and cover-page text through
//!   the same adapter path) to bilevel fax pages: 1728 px wide
//!   (the T.4 standard line length) × 2156 px high (US Letter at
//!   the fine vertical resolution, 196 dpi), laid out with a
//!   hand-authored 5×7 monospace bitmap font defined as data in
//!   this file (scaled ×3 into an 18×30 px cell, 90 columns × 67
//!   rows per page). Output is a hand-rolled little-endian TIFF:
//!   Compression = 3 (CCITT T.4 Group 3, 1-D Modified Huffman,
//!   encoded by hand from the T.4 terminating + makeup tables,
//!   one EOL per line), PhotometricInterpretation = 0
//!   (WhiteIsZero), XResolution = 204, YResolution = 196,
//!   ResolutionUnit = inch, one strip per page, IFD chain for
//!   multi-page documents. The render constants live at
//!   [`FAX_PAGE_WIDTH_PX`] and its neighbours in the renderer
//!   section of this file.
//! - **Wiring** — when the configured renderer renders a text
//!   document on the direct send path, the document's
//!   `render_state` becomes `"rendered_text_tiff_g3"`, its `pages`
//!   becomes the TRUE rendered page count (labeled
//!   `page_count_source = "rendered"`), and the job's page total
//!   and job-level `render_state` derive from the documents (the
//!   job claims `rendered_text_tiff_g3` only when EVERY document
//!   rendered; a mix is `"partially_rendered_text_tiff_g3"`).
//!   Cover-page text on any outbound job renders through the same
//!   adapter and is recorded as `cover_render_state` /
//!   `cover_rendered_pages` on the job. PDF/image/office documents
//!   keep the not-wired state with ANY renderer configured — the
//!   adapter answers them with a typed `UnsupportedMediaClass`;
//!   their rasterizers are named remainders, never faked.
//! - **Artifact honesty** — there is NO blob/object store in this
//!   service and none is invented: a rendered TIFF is held IN
//!   MEMORY on the document (or job, for a cover) record only,
//!   labeled `render_artifact_storage =
//!   "in_memory_on_record_not_persisted"`, and surfaced in the
//!   document/job view as `rendered_tiff_base64` +
//!   `rendered_byte_len`. It is deliberately NOT written into the
//!   persisted JSON store (`#[serde(skip)]`): after a restart the
//!   metadata remains but no artifact is claimed.
//!
//! NOT claimed for L-156: PDF, image or office rasterizers (typed
//! `UnsupportedMediaClass` remainders), T.6/MMR 2-D encoding (the
//! encoder is T.4 1-D MH only), or blob persistence of rendered
//! artifacts.
//!
//! Auth: Bearer tokens, the suite pattern — tokens are validated against
//! the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured (exactly as `il-pass-service`
//! honors suite sessions), and/or against service tokens injected via
//! configuration (`IL_FAX_SERVICE_TOKENS`, comma-separated; tests inject
//! theirs directly). Missing/invalid token -> 401 on every API route.
//!
//! Persistence rides `il-platform`'s JSON document store (the
//! pass-service store approach, shared): one JSON document, atomically
//! rewritten per mutation; jobs and registry survive restarts.

use il_carrier_core::{
    attest, AttestationProfile, Carrier, CarrierAdapter, CarrierError, E911Registration,
    E911Status, FaxJob, FaxState, FaxTransport, Number, NumberKind, NumberRegistry, TelnyxAdapter,
};
use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Tenant used when a request does not name one (the launch business
/// tenant, spec §2.12/§2.13).
pub const DEFAULT_TENANT: &str = "interstitium-labs";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern)
// ---------------------------------------------------------------------------

/// Bearer-token validation for this service. Holds only SHA-256 hashes of
/// accepted service tokens; suite sessions are honored through the auth
/// service's introspection endpoint when configured.
#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<String>,
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(tokens: &[&str], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_hashes: tokens.iter().map(|t| session_hash(t)).collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let tokens: Vec<String> = std::env::var("IL_FAX_SERVICE_TOKENS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        ServiceAuth {
            token_hashes: tokens.iter().map(|t| session_hash(t)).collect(),
            introspect_url: std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        }
    }

    fn authenticate(&self, request: &Request) -> Result<String, PlatformError> {
        let token = request
            .bearer_token()
            .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
        let hash = session_hash(token);
        if self.token_hashes.iter().any(|h| h == &hash) {
            return Ok("service-token".to_string());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(PlatformError::unauthorized("invalid or expired session"))
    }
}

/// Ask the suite auth service whether `token` is a live suite session
/// (same mechanism as `il-pass-service`'s suite-session check).
fn introspect(url: &str, token: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    let body = json!({ "token": token }).to_string();
    let mut stream = TcpStream::connect(host).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let body_text = raw.split("\r\n\r\n").nth(1)?;
    let value: Value = serde_json::from_str(body_text).ok()?;
    if value["active"].as_bool() == Some(true) {
        value["identity_id"].as_str().map(|s| s.to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Service configuration: auth + the carrier adapter behind the seam.
/// The default adapter is an unconfigured Telnyx adapter — every send
/// stops at the credential seam until a deployment wires a real one.
pub struct FaxConfig {
    pub auth: ServiceAuth,
    pub adapter: Arc<dyn CarrierAdapter + Send + Sync>,
    /// F-3 mail seam (Stalwart/SMTP). Unconfigured by default.
    pub mail_adapter: Arc<dyn FaxMailAdapter + Send + Sync>,
    /// F-5 OCR seam. Unconfigured by default.
    pub ocr_adapter: Arc<dyn FaxOcrAdapter + Send + Sync>,
    /// F-2 Drive-archive landing seam (L-106). Unconfigured by default.
    pub drive_adapter: Arc<dyn FaxDriveAdapter + Send + Sync>,
    /// F-8 alert notification seam (L-106). Unconfigured by default.
    pub notification_adapter: Arc<dyn FaxNotificationAdapter + Send + Sync>,
    /// F-1 document renderer seam (L-156). Unconfigured by default —
    /// the unconfigured adapter preserves the pre-L-156 behavior
    /// exactly (documents stay `not_wired_renderer_seam_only`).
    pub render_adapter: Arc<dyn FaxRenderAdapter + Send + Sync>,
}

impl FaxConfig {
    pub fn from_env() -> FaxConfig {
        FaxConfig {
            auth: ServiceAuth::from_env(),
            adapter: Arc::new(TelnyxAdapter::new()),
            mail_adapter: Arc::new(UnconfiguredMailAdapter),
            ocr_adapter: Arc::new(UnconfiguredOcrAdapter),
            drive_adapter: Arc::new(UnconfiguredDriveAdapter),
            notification_adapter: Arc::new(UnconfiguredNotificationAdapter),
            render_adapter: Arc::new(UnconfiguredRenderAdapter),
        }
    }

    /// Test/deploy constructor with an explicit adapter (mock in tests).
    /// The F-3/F-5 seams stay unconfigured.
    pub fn with_adapter(
        auth: ServiceAuth,
        adapter: Arc<dyn CarrierAdapter + Send + Sync>,
    ) -> FaxConfig {
        FaxConfig {
            auth,
            adapter,
            mail_adapter: Arc::new(UnconfiguredMailAdapter),
            ocr_adapter: Arc::new(UnconfiguredOcrAdapter),
            drive_adapter: Arc::new(UnconfiguredDriveAdapter),
            notification_adapter: Arc::new(UnconfiguredNotificationAdapter),
            render_adapter: Arc::new(UnconfiguredRenderAdapter),
        }
    }

    /// Test/deploy constructor with an explicit carrier adapter and
    /// an explicit F-1 renderer (L-156); every other seam stays
    /// unconfigured. `FaxConfig::with_adapter(..)` plus a
    /// `render_adapter` field assignment is the equivalent spelling.
    pub fn with_renderer(
        auth: ServiceAuth,
        adapter: Arc<dyn CarrierAdapter + Send + Sync>,
        render_adapter: Arc<dyn FaxRenderAdapter + Send + Sync>,
    ) -> FaxConfig {
        FaxConfig {
            auth,
            adapter,
            mail_adapter: Arc::new(UnconfiguredMailAdapter),
            ocr_adapter: Arc::new(UnconfiguredOcrAdapter),
            drive_adapter: Arc::new(UnconfiguredDriveAdapter),
            notification_adapter: Arc::new(UnconfiguredNotificationAdapter),
            render_adapter,
        }
    }

    /// Test/deploy constructor with all three seams explicit (test
    /// doubles for mail/OCR in tests; real adapters in a deployment).
    pub fn with_seams(
        auth: ServiceAuth,
        adapter: Arc<dyn CarrierAdapter + Send + Sync>,
        mail_adapter: Arc<dyn FaxMailAdapter + Send + Sync>,
        ocr_adapter: Arc<dyn FaxOcrAdapter + Send + Sync>,
    ) -> FaxConfig {
        FaxConfig {
            auth,
            adapter,
            mail_adapter,
            ocr_adapter,
            drive_adapter: Arc::new(UnconfiguredDriveAdapter),
            notification_adapter: Arc::new(UnconfiguredNotificationAdapter),
            render_adapter: Arc::new(UnconfiguredRenderAdapter),
        }
    }

    /// Test/deploy constructor with every seam explicit, including
    /// the L-106 F-2 Drive landing seam and F-8 notification seam
    /// (test doubles for those in tests; real adapters in a
    /// deployment).
    pub fn with_extended_seams(
        auth: ServiceAuth,
        adapter: Arc<dyn CarrierAdapter + Send + Sync>,
        mail_adapter: Arc<dyn FaxMailAdapter + Send + Sync>,
        ocr_adapter: Arc<dyn FaxOcrAdapter + Send + Sync>,
        drive_adapter: Arc<dyn FaxDriveAdapter + Send + Sync>,
        notification_adapter: Arc<dyn FaxNotificationAdapter + Send + Sync>,
    ) -> FaxConfig {
        FaxConfig {
            auth,
            adapter,
            mail_adapter,
            ocr_adapter,
            drive_adapter,
            notification_adapter,
            render_adapter: Arc::new(UnconfiguredRenderAdapter),
        }
    }
}

// ---------------------------------------------------------------------------
// F-3 / F-5 seams (mail delivery + OCR) — same honesty discipline as the
// carrier seam: unconfigured adapters make NO network call and confirm
// NOTHING; a delivery/extraction exists only when an adapter returns Ok.
// ---------------------------------------------------------------------------

/// A named seam failure: the operation stopped at the seam, or the
/// adapter reported a real failure. Never a silent success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaxSeamError {
    NotConfigured { operation: &'static str },
    Failed { operation: &'static str, reason: String },
    /// F-1 renderer seam (L-156): the adapter does not render this
    /// media class. A typed remainder, never a fake render — the
    /// document keeps its not-wired state.
    UnsupportedMediaClass { operation: &'static str, media_class: String },
    /// F-1 renderer seam (L-156): the adapter attempted the render
    /// and failed for a real reason.
    RenderFailed { operation: &'static str, reason: String },
}

impl std::fmt::Display for FaxSeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FaxSeamError::NotConfigured { operation } => {
                write!(f, "seam not configured (operation: {operation})")
            }
            FaxSeamError::Failed { operation, reason } => {
                write!(f, "seam operation {operation} failed: {reason}")
            }
            FaxSeamError::UnsupportedMediaClass { operation, media_class } => {
                write!(
                    f,
                    "seam operation {operation} does not support media class {media_class}"
                )
            }
            FaxSeamError::RenderFailed { operation, reason } => {
                write!(f, "seam operation {operation} render failed: {reason}")
            }
        }
    }
}

impl std::error::Error for FaxSeamError {}

pub type SeamResult<T> = Result<T, FaxSeamError>;

/// F-3 mail seam: hand one fax-to-email delivery to the mail system
/// (Stalwart hook / SMTP in a deployment). `Ok` means the mail system
/// accepted the message — the only way a delivery reaches `Emailed`.
pub trait FaxMailAdapter {
    /// Adapter name recorded on deliveries it confirms (test doubles are
    /// named as test doubles).
    fn name(&self) -> &str;
    fn send_fax_email(&self, delivery: &FaxEmailDelivery) -> SeamResult<()>;
    /// F-2 Mail-inbox landing (L-106): place one inbound fax into the
    /// suite Mail inbox of `landing.destination`. This SHARES the
    /// F-3 mail seam (same adapter, same config, same
    /// `BlockedOnMailConfig` blocked state) because both are Mail
    /// system deliveries — but it is a distinct operation carrying a
    /// distinct record ([`FaxLandingRecord`], not
    /// [`FaxEmailDelivery`]): a landing exists for every non-blocked
    /// inbound fax and names an inbox owner, not an email address.
    /// The default is the seam's blocked state: an adapter that has
    /// not implemented inbox landing confirms NOTHING, exactly as an
    /// unconfigured adapter confirms no email.
    fn land_in_mail_inbox(&self, _landing: &FaxLandingRecord) -> SeamResult<()> {
        Err(FaxSeamError::NotConfigured { operation: "land_in_mail_inbox" })
    }
}

/// The default mail adapter: no Stalwart/SMTP wiring exists in this
/// build, so every delivery stops at the seam as `BlockedOnMailConfig`.
pub struct UnconfiguredMailAdapter;

impl FaxMailAdapter for UnconfiguredMailAdapter {
    fn name(&self) -> &str {
        "unconfigured-mail"
    }
    fn send_fax_email(&self, _delivery: &FaxEmailDelivery) -> SeamResult<()> {
        Err(FaxSeamError::NotConfigured { operation: "send_fax_email" })
    }
}

/// F-5 OCR seam: extract the text of one fax's document. `document_ref`
/// is the stored-object reference recorded on the archive request (a
/// Garage object key in a deployment); this service holds no object
/// bytes and fetches nothing itself.
pub trait FaxOcrAdapter {
    /// Engine name recorded on archive entries it indexes (test doubles
    /// are named as test doubles).
    fn name(&self) -> &str;
    fn extract_text(
        &self,
        job: &FaxJobRecord,
        document_ref: Option<&str>,
    ) -> SeamResult<String>;
}

/// F-2 Drive seam (L-106): archive one inbound fax into the suite
/// Drive at `landing.destination` (the archive location derived
/// from the F-7 routing target). `Ok` means the Drive system
/// accepted the archive copy — the only way a Drive landing reaches
/// `Landed`.
pub trait FaxDriveAdapter {
    /// Adapter name recorded on landings it confirms (test doubles
    /// are named as test doubles).
    fn name(&self) -> &str;
    fn archive_in_drive(&self, landing: &FaxLandingRecord) -> SeamResult<()>;
}

/// The default Drive adapter: no Drive (Garage/suite-Drive) wiring
/// for fax landing exists in this build, so every Drive landing
/// stops at the seam as `BlockedOnDriveConfig`.
pub struct UnconfiguredDriveAdapter;

impl FaxDriveAdapter for UnconfiguredDriveAdapter {
    fn name(&self) -> &str {
        "unconfigured-drive"
    }
    fn archive_in_drive(&self, _landing: &FaxLandingRecord) -> SeamResult<()> {
        Err(FaxSeamError::NotConfigured { operation: "archive_in_drive" })
    }
}

/// F-8 notification seam (L-106): hand one alert record to the
/// notification channel (Mail/push in a deployment, per spec F-8).
/// `Ok` means the channel accepted the alert — the only way an
/// alert reaches `Notified`. The alert RECORD is created
/// synchronously at the event regardless; the seam state says
/// whether any channel carried it.
pub trait FaxNotificationAdapter {
    /// Adapter name recorded on alerts it confirms (test doubles
    /// are named as test doubles).
    fn name(&self) -> &str;
    fn notify_alert(&self, alert: &FaxAlertRecord) -> SeamResult<()>;
}

/// The default notification adapter: no notification channel is
/// wired in this build, so every alert stops at the seam as
/// `BlockedOnNotificationConfig` — the record exists (emitted
/// synchronously at the event), no push/Mail delivery is claimed.
pub struct UnconfiguredNotificationAdapter;

impl FaxNotificationAdapter for UnconfiguredNotificationAdapter {
    fn name(&self) -> &str {
        "unconfigured-notification"
    }
    fn notify_alert(&self, _alert: &FaxAlertRecord) -> SeamResult<()> {
        Err(FaxSeamError::NotConfigured { operation: "notify_alert" })
    }
}

// ---------------------------------------------------------------------------
// F-1 renderer seam (L-156) — same honesty discipline as the other
// seams: the unconfigured adapter renders NOTHING and every document
// keeps its pre-L-156 state; a document is `rendered` only when an
// adapter returns Ok with a real artifact.
// ---------------------------------------------------------------------------

/// One document handed to the renderer: its media class plus its
/// text/bytes as the record carries them. `text` is set when the
/// caller already holds the document's text (cover-page text, a
/// plain-text body); otherwise the adapter works from `bytes`.
#[derive(Debug, Clone, Copy)]
pub struct FaxRenderRequest<'a> {
    /// Document name (diagnostics only).
    pub name: &'a str,
    /// "pdf" | "image" | "office" | "text" — from
    /// [`document_media_class`].
    pub media_class: &'a str,
    pub text: Option<&'a str>,
    pub bytes: &'a [u8],
}

/// A rendered fax artifact: the TIFF bytes, the TRUE page count the
/// renderer produced, and the format label recorded on the document.
#[derive(Debug, Clone)]
pub struct RenderedFaxArtifact {
    /// TIFF bytes (CCITT T.4 Group 3 for [`TextFaxRenderer`]).
    pub tiff_bytes: Vec<u8>,
    pub pages: u32,
    /// Format label — [`RENDER_FORMAT_TIFF_G3`] for the text renderer.
    pub format: &'static str,
    /// Truthful render_state for a document rendered this way.
    pub render_state: &'static str,
}

/// Format label recorded for artifacts of [`TextFaxRenderer`].
pub const RENDER_FORMAT_TIFF_G3: &str = "image/tiff; CCITT T.4 Group 3 1-D Modified Huffman";

/// `render_state` of a document the configured renderer rendered.
pub const RENDER_STATE_RENDERED_TEXT_TIFF: &str = "rendered_text_tiff_g3";

/// Job-level `render_state` when SOME documents rendered and others
/// stayed not-wired: the job claims exactly what rendered, no more.
pub const RENDER_STATE_PARTIALLY_RENDERED_TEXT_TIFF: &str = "partially_rendered_text_tiff_g3";
/// `render_state` of a PDF document rendered by [`PdfTextFaxRenderer`].
pub const RENDER_STATE_RENDERED_PDF_TIFF: &str = "rendered_pdf_tiff_g3";
/// Job-level state when every document rendered but not all via the same renderer.
pub const RENDER_STATE_RENDERED_TIFF: &str = "rendered_tiff_g3";
/// Job-level partial state when rendered documents include a PDF render.
pub const RENDER_STATE_PARTIALLY_RENDERED_TIFF: &str = "partially_rendered_tiff_g3";
/// True when a document render_state is any rendered state.
pub fn is_rendered_state(state: &str) -> bool {
    state == RENDER_STATE_RENDERED_TEXT_TIFF || state == RENDER_STATE_RENDERED_PDF_TIFF || state == RENDER_STATE_RENDERED_TIFF
}

/// Page-count source label for a document whose count was derived
/// by the renderer (the rendered counterpart of
/// [`PAGE_COUNT_SOURCE_SUPPLIED`]).
pub const PAGE_COUNT_SOURCE_RENDERED: &str = "rendered";

/// Where a rendered artifact lives: in memory on the record only.
/// This service has no blob/object store (see the crate header), so
/// the TIFF is never written to the persisted JSON store and never
/// claimed to be persisted.
pub const RENDER_ARTIFACT_STORAGE: &str = "in_memory_on_record_not_persisted";

/// F-1 renderer seam: render one document to fax image format.
/// `Ok` means a real rendered artifact exists — the only way a
/// document reaches [`RENDER_STATE_RENDERED_TEXT_TIFF`].
pub trait FaxRenderAdapter {
    /// Adapter name recorded for diagnostics (test doubles are named
    /// as test doubles).
    fn name(&self) -> &str;
    fn render_document(&self, request: &FaxRenderRequest) -> SeamResult<RenderedFaxArtifact>;
}

/// The default renderer adapter: no renderer is wired by default in
/// this build, so every render attempt stops at the seam as
/// `NotConfigured` and documents keep their pre-L-156 behavior
/// exactly (`render_state = "not_wired_renderer_seam_only"`,
/// caller-supplied page counts).
pub struct UnconfiguredRenderAdapter;

impl FaxRenderAdapter for UnconfiguredRenderAdapter {
    fn name(&self) -> &str {
        "unconfigured-render"
    }
    fn render_document(&self, _request: &FaxRenderRequest) -> SeamResult<RenderedFaxArtifact> {
        Err(FaxSeamError::NotConfigured { operation: "render_document" })
    }
}

/// The real F-1 text renderer (L-156): plain-text documents (media
/// class `"text"`, including cover-page text through the same entry
/// point) rendered to bilevel TIFF fax pages with CCITT T.4 Group 3
/// 1-D Modified Huffman compression, all hand-rolled below — the
/// bitmap font, the rasterizer, the MH encoder and the TIFF writer
/// are original code in this file, std-only, no new crates. Other
/// media classes are answered with a typed
/// [`FaxSeamError::UnsupportedMediaClass`]: their rasterizers are
/// named remainders, never faked.
pub struct TextFaxRenderer;

impl FaxRenderAdapter for TextFaxRenderer {
    fn name(&self) -> &str {
        "text-fax-renderer-t4"
    }
    fn render_document(&self, request: &FaxRenderRequest) -> SeamResult<RenderedFaxArtifact> {
        if request.media_class != "text" {
            return Err(FaxSeamError::UnsupportedMediaClass {
                operation: "render_document",
                media_class: request.media_class.to_string(),
            });
        }
        let owned: String;
        let text: &str = match request.text {
            Some(t) => t,
            None => {
                owned = String::from_utf8_lossy(request.bytes).into_owned();
                &owned
            }
        };
        let pages = rasterize_text(text);
        let tiff_bytes = build_fax_tiff(&pages);
        Ok(RenderedFaxArtifact {
            pages: pages.len() as u32,
            tiff_bytes,
            format: RENDER_FORMAT_TIFF_G3,
            render_state: RENDER_STATE_RENDERED_TEXT_TIFF,
        })
    }
}

/// Extract the text layer of a PDF from its uncompressed content streams.
/// Handles literal strings with escapes, hex strings, Tj/TJ/'/" operators and
/// Td/TD/T* line moves (rendered as newlines). FlateDecode streams are skipped:
/// if no text is extractable, a typed RenderFailed names that remainder.
pub fn extract_pdf_text(bytes: &[u8]) -> Result<String, FaxSeamError> {
    let fail = |reason: &str| FaxSeamError::RenderFailed { operation: "render_document", reason: reason.to_string() };
    if !bytes.windows(5).any(|w| w == b"%PDF-") { return Err(fail("not a PDF: missing %PDF- header")); }
    let text_all = String::from_utf8_lossy(bytes).into_owned();
    let has_flate = text_all.contains("FlateDecode");
    // collect stream bodies
    let mut streams: Vec<String> = Vec::new();
    let mut idx = 0usize;
    let b = text_all.as_bytes();
    while let Some(pos) = find_subslice(&b[idx..], b"stream") {
        let start = idx + pos + 6;
        // skip EOL after 'stream'
        let mut st = start;
        if st < b.len() && b[st] == b'\r' { st += 1; }
        if st < b.len() && b[st] == b'\n' { st += 1; }
        if let Some(endpos) = find_subslice(&b[st..], b"endstream") {
            let end = st + endpos;
            // determine if this stream's dict (preceding 300 chars) says FlateDecode
            let dict_start = (idx+pos).saturating_sub(400);
            let dict = &text_all[dict_start..idx+pos];
            if !dict.contains("FlateDecode") {
                streams.push(text_all[st..end].to_string());
            }
            idx = end + 9;
        } else { break; }
    }
    let mut out = String::new();
    for stream in &streams { extract_from_content_stream(stream, &mut out); }
    // fallback: if no streams, scan whole file (very simple PDFs in tests/tools)
    if streams.is_empty() { extract_from_content_stream(&text_all, &mut out); }
    let cleaned = out.trim().to_string();
    if cleaned.is_empty() {
        if has_flate { return Err(fail("no extractable text: FlateDecode content streams are a named remainder (no inflate in this build)")); }
        return Err(fail("no extractable text layer: scanned/image-only PDF rasterization is a named remainder"));
    }
    Ok(cleaned)
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> { hay.windows(needle.len()).position(|w| w==needle) }

fn extract_from_content_stream(stream: &str, out: &mut String) {
    let bytes = stream.as_bytes(); let mut i=0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let (txt, ni) = parse_literal_string(bytes, i); out.push_str(&txt); i = ni;
            }
            b'<' if i+1 < bytes.len() && bytes[i+1] != b'<' => {
                if let Some(end) = find_subslice(&bytes[i..], b">") {
                    let hex: String = stream[i+1..i+end].chars().filter(|c| c.is_ascii_hexdigit()).collect();
                    let mut j=0; while j+1 < hex.len() { if let Ok(v)=u8::from_str_radix(&hex[j..j+2],16) { out.push(v as char); } j+=2; }
                    i += end+1;
                } else { i+=1; }
            }
            b'T' if i+1 < bytes.len() && (bytes[i+1]==b'd'||bytes[i+1]==b'D'||bytes[i+1]==b'*') => { out.push('\n'); i+=2; }
            _ => { i+=1; }
        }
    }
}

fn parse_literal_string(bytes: &[u8], start: usize) -> (String, usize) {
    let mut out=String::new(); let mut i=start+1; let mut depth=1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i+1<bytes.len() => { match bytes[i+1] { b'n'=>out.push('\n'), b'r'=>out.push('\r'), b't'=>out.push('\t'), c=>out.push(c as char), } i+=2; }
            b'(' => { depth+=1; out.push('('); i+=1; }
            b')' => { depth-=1; if depth==0 { return (out,i+1); } out.push(')'); i+=1; }
            c => { out.push(c as char); i+=1; }
        }
    }
    (out,i)
}

/// Real F-1 PDF text-layer renderer (W4): renders media class "pdf" by
/// extracting its text layer and rasterizing it through the same T.4 engine
/// as text; also delegates "text" to TextFaxRenderer so it can serve as the
/// sole configured renderer. Image/office stay typed UnsupportedMediaClass;
/// scanned PDFs and FlateDecode streams are typed RenderFailed remainders.
pub struct PdfTextFaxRenderer;
impl FaxRenderAdapter for PdfTextFaxRenderer {
    fn name(&self) -> &str { "pdf-text-fax-renderer-t4" }
    fn render_document(&self, request: &FaxRenderRequest) -> SeamResult<RenderedFaxArtifact> {
        if request.media_class == "text" { return TextFaxRenderer.render_document(request); }
        if request.media_class != "pdf" {
            return Err(FaxSeamError::UnsupportedMediaClass { operation: "render_document", media_class: request.media_class.to_string() });
        }
        let text = extract_pdf_text(request.bytes)?;
        let pages = rasterize_text(&text);
        let tiff_bytes = build_fax_tiff(&pages);
        Ok(RenderedFaxArtifact { pages: pages.len() as u32, tiff_bytes, format: RENDER_FORMAT_TIFF_G3, render_state: RENDER_STATE_RENDERED_PDF_TIFF })
    }
}

// ---------------------------------------------------------------------------
// Text fax renderer engine (L-156) — hand-rolled, std-only.
//
// Render constants (the L-156 choices, documented here and in the
// crate header):
//   * Page geometry: 1728 px wide (the ITU-T T.4 standard line
//     length) × 2156 px high — US Letter (8.5" × 11") at the fax
//     fine resolutions: 204 dpi horizontal, 196 dpi vertical
//     (1728 px ≈ 8.47" at 204 dpi, the T.4 line; 11" × 196 = 2156).
//   * Font: hand-authored 5×7 monospace bitmap glyphs (printable
//     ASCII 32..=126), defined as data in [`FONT_5X7`] below and
//     scaled ×3 for legibility: glyph pixels 15×21 in an 18×30 px
//     cell (1 glyph column / 3 glyph rows of spacing, scaled).
//   * Layout: margins 54 px left/right, 60 px top/bottom →
//     90 columns × 67 rows of text per page. Word wrap at the
//     column width (long words hard-split), '\n' newline, '\t'
//     expands to the next multiple-of-8 column, '\f' page break,
//     other control/non-ASCII characters render as '?'.
//   * TIFF: little-endian ("II", 42), one IFD per page chained by
//     next-IFD offsets, one strip per page. Tags per page:
//     ImageWidth=1728, ImageLength=2156, BitsPerSample=1,
//     Compression=3 (CCITT T.4 Group 3), PhotometricInterpretation
//     =0 (WhiteIsZero, the fax convention), StripOffsets,
//     SamplesPerPixel=1, RowsPerStrip=2156, StripByteCounts,
//     XResolution=204/1, YResolution=196/1, Group3Options=0
//     (1-D encoding, no fill bits), ResolutionUnit=2 (inch).
//   * MH encoding: ITU-T T.4 Modified Huffman — each line is coded
//     as alternating white/black runs (starting with a white run,
//     possibly zero) from the terminating + makeup tables below,
//     followed by the 12-bit EOL (000000000001). Bits are written
//     MSB-first; the strip is zero-padded to a byte boundary after
//     the final EOL. T.6/MMR 2-D encoding is NOT built (named
//     remainder).
// ---------------------------------------------------------------------------

/// Fax page width in pixels: the T.4 standard line length.
pub const FAX_PAGE_WIDTH_PX: usize = 1728;
/// Fax page height in pixels: US Letter, 11" at 196 dpi fine
/// vertical resolution.
pub const FAX_PAGE_HEIGHT_PX: usize = 2156;
/// Horizontal resolution recorded in the TIFF (dpi).
pub const FAX_X_RESOLUTION_DPI: u32 = 204;
/// Vertical resolution recorded in the TIFF (dpi, fine mode).
pub const FAX_Y_RESOLUTION_DPI: u32 = 196;
/// Bitmap glyph width in font pixels (see [`FONT_5X7`]).
pub const FONT_GLYPH_W: usize = 5;
/// Bitmap glyph height in font pixels.
pub const FONT_GLYPH_H: usize = 7;
/// Integer scale applied to the bitmap font for legibility.
pub const FONT_SCALE: usize = 3;
/// Text cell width on the page: (5 glyph + 1 spacing) × scale.
pub const FONT_CELL_W_PX: usize = (FONT_GLYPH_W + 1) * FONT_SCALE;
/// Text cell height on the page: (7 glyph + 3 spacing) × scale.
pub const FONT_CELL_H_PX: usize = (FONT_GLYPH_H + 3) * FONT_SCALE;
/// Left/right page margin in pixels.
pub const FAX_MARGIN_X_PX: usize = 54;
/// Top/bottom page margin in pixels.
pub const FAX_MARGIN_Y_PX: usize = 60;
/// Text columns per page: (1728 − 2×54) / 18 = 90.
pub const FAX_TEXT_COLUMNS: usize =
    (FAX_PAGE_WIDTH_PX - 2 * FAX_MARGIN_X_PX) / FONT_CELL_W_PX;
/// Text rows per page: (2156 − 2×60) / 30 = 67.
pub const FAX_TEXT_ROWS: usize = (FAX_PAGE_HEIGHT_PX - 2 * FAX_MARGIN_Y_PX) / FONT_CELL_H_PX;

/// The hand-authored 5×7 monospace bitmap font, as data: one entry
/// per printable ASCII character (32..=126, index = char − 32),
/// seven rows of five pixels, `#` = ink, `.` = blank. Authored for
/// this build as a simple block-glyph table.
pub const FONT_5X7: [[&str; FONT_GLYPH_H]; 95] = [
    // 32 space
    [".....", ".....", ".....", ".....", ".....", ".....", "....."],
    // 33 !
    ["..#..", "..#..", "..#..", "..#..", "..#..", ".....", "..#.."],
    // 34 "
    [".#.#.", ".#.#.", ".#.#.", ".....", ".....", ".....", "....."],
    // 35 #
    [".#.#.", ".#.#.", "#####", ".#.#.", "#####", ".#.#.", ".#.#."],
    // 36 $
    ["..#..", ".####", "#.#.#", ".###.", "..#.#", "####.", "..#.."],
    // 37 %
    ["##...", "##..#", "...#.", "..#..", ".#...", "#..##", "...##"],
    // 38 &
    [".##..", "#..#.", "#.#..", ".#...", "#.#.#", "#..#.", ".##.#"],
    // 39 '
    ["..#..", "..#..", ".#...", ".....", ".....", ".....", "....."],
    // 40 (
    ["...#.", "..#..", ".#...", ".#...", ".#...", "..#..", "...#."],
    // 41 )
    [".#...", "..#..", "...#.", "...#.", "...#.", "..#..", ".#..."],
    // 42 *
    [".....", "#.#.#", ".###.", "#####", ".###.", "#.#.#", "....."],
    // 43 +
    [".....", "..#..", "..#..", "#####", "..#..", "..#..", "....."],
    // 44 ,
    [".....", ".....", ".....", ".....", ".##..", ".##..", ".#..."],
    // 45 -
    [".....", ".....", ".....", "#####", ".....", ".....", "....."],
    // 46 .
    [".....", ".....", ".....", ".....", ".....", ".##..", ".##.."],
    // 47 /
    ["....#", "...#.", "...#.", "..#..", ".#...", ".#...", "#...."],
    // 48 0
    [".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."],
    // 49 1
    ["..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."],
    // 50 2
    [".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"],
    // 51 3
    ["#####", "...#.", "..#..", "...#.", "....#", "#...#", ".###."],
    // 52 4
    ["...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."],
    // 53 5
    ["#####", "#....", "####.", "....#", "....#", "#...#", ".###."],
    // 54 6
    ["..#..", ".#...", "#....", "####.", "#...#", "#...#", ".###."],
    // 55 7
    ["#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."],
    // 56 8
    [".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."],
    // 57 9
    [".###.", "#...#", "#...#", ".####", "....#", "...#.", ".#..."],
    // 58 :
    [".....", ".##..", ".##..", ".....", ".##..", ".##..", "....."],
    // 59 ;
    [".....", ".##..", ".##..", ".....", ".##..", ".##..", ".#..."],
    // 60 <
    ["...#.", "..#..", ".#...", "#....", ".#...", "..#..", "...#."],
    // 61 =
    [".....", ".....", "#####", ".....", "#####", ".....", "....."],
    // 62 >
    [".#...", "..#..", "...#.", "....#", "...#.", "..#..", ".#..."],
    // 63 ?
    [".###.", "#...#", "....#", "...#.", "..#..", ".....", "..#.."],
    // 64 @
    [".###.", "#...#", "#.###", "#.#.#", "#.###", "#....", ".####"],
    // 65 A
    [".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    // 66 B
    ["####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."],
    // 67 C
    [".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."],
    // 68 D
    ["####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."],
    // 69 E
    ["#####", "#....", "#....", "####.", "#....", "#....", "#####"],
    // 70 F
    ["#####", "#....", "#....", "####.", "#....", "#....", "#...."],
    // 71 G
    [".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".####"],
    // 72 H
    ["#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
    // 73 I
    [".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."],
    // 74 J
    ["..###", "...#.", "...#.", "...#.", "...#.", "#..#.", ".##.."],
    // 75 K
    ["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"],
    // 76 L
    ["#....", "#....", "#....", "#....", "#....", "#....", "#####"],
    // 77 M
    ["#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"],
    // 78 N
    ["#...#", "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#"],
    // 79 O
    [".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
    // 80 P
    ["####.", "#...#", "#...#", "####.", "#....", "#....", "#...."],
    // 81 Q
    [".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"],
    // 82 R
    ["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"],
    // 83 S
    [".####", "#....", "#....", ".###.", "....#", "....#", "####."],
    // 84 T
    ["#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."],
    // 85 U
    ["#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
    // 86 V
    ["#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."],
    // 87 W
    ["#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#"],
    // 88 X
    ["#...#", ".#.#.", "..#..", "..#..", "..#..", ".#.#.", "#...#"],
    // 89 Y
    ["#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."],
    // 90 Z
    ["#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"],
    // 91 [
    [".###.", ".#...", ".#...", ".#...", ".#...", ".#...", ".###."],
    // 92 backslash
    ["#....", ".#...", ".#...", "..#..", "...#.", "...#.", "....#"],
    // 93 ]
    [".###.", "...#.", "...#.", "...#.", "...#.", "...#.", ".###."],
    // 94 ^
    ["..#..", ".#.#.", ".....", ".....", ".....", ".....", "....."],
    // 95 _
    [".....", ".....", ".....", ".....", ".....", ".....", "#####"],
    // 96 `
    [".#...", ".#...", "..#..", ".....", ".....", ".....", "....."],
    // 97 a
    [".....", ".....", ".####", "....#", ".####", "#...#", ".####"],
    // 98 b
    ["#....", "#....", "####.", "#...#", "#...#", "#...#", "####."],
    // 99 c
    [".....", ".....", ".###.", "#....", "#....", "#...#", ".###."],
    // 100 d
    ["....#", "....#", ".####", "#...#", "#...#", "#...#", ".####"],
    // 101 e
    [".....", ".....", ".###.", "#...#", "#####", "#....", ".###."],
    // 102 f
    ["..##.", ".#..#", ".#...", "####.", ".#...", ".#...", ".#..."],
    // 103 g
    [".....", ".....", ".####", "#...#", ".####", "....#", ".###."],
    // 104 h
    ["#....", "#....", "####.", "#...#", "#...#", "#...#", "#...#"],
    // 105 i
    ["..#..", ".....", ".##..", "..#..", "..#..", "..#..", ".###."],
    // 106 j
    ["...#.", ".....", "..##.", "...#.", "...#.", "#..#.", ".##.."],
    // 107 k
    ["#....", "#....", "#..#.", "#.#..", "##...", "#.#..", "#..#."],
    // 108 l
    [".##..", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."],
    // 109 m
    [".....", ".....", "##.#.", "#.#.#", "#.#.#", "#.#.#", "#.#.#"],
    // 110 n
    [".....", ".....", "####.", "#...#", "#...#", "#...#", "#...#"],
    // 111 o
    [".....", ".....", ".###.", "#...#", "#...#", "#...#", ".###."],
    // 112 p
    [".....", ".....", "####.", "#...#", "####.", "#....", "#...."],
    // 113 q
    [".....", ".....", ".####", "#...#", ".####", "....#", "....#"],
    // 114 r
    [".....", ".....", "#.##.", "##..#", "#....", "#....", "#...."],
    // 115 s
    [".....", ".....", ".####", "#....", ".###.", "....#", "####."],
    // 116 t
    [".#...", ".#...", "####.", ".#...", ".#...", ".#..#", "..##."],
    // 117 u
    [".....", ".....", "#...#", "#...#", "#...#", "#..##", ".##.#"],
    // 118 v
    [".....", ".....", "#...#", "#...#", "#...#", ".#.#.", "..#.."],
    // 119 w
    [".....", ".....", "#...#", "#.#.#", "#.#.#", "#.#.#", ".#.#."],
    // 120 x
    [".....", ".....", "#...#", ".#.#.", "..#..", ".#.#.", "#...#"],
    // 121 y
    [".....", ".....", "#...#", "#...#", ".####", "....#", ".###."],
    // 122 z
    [".....", ".....", "#####", "...#.", "..#..", ".#...", "#####"],
    // 123 {
    ["...#.", "..#..", "..#..", ".#...", "..#..", "..#..", "...#."],
    // 124 |
    ["..#..", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."],
    // 125 }
    [".#...", "..#..", "..#..", "...#.", "..#..", "..#..", ".#..."],
    // 126 ~
    [".....", ".....", ".#..#", "#.#.#", ".....", ".....", "....."],
];

/// One bilevel fax page raster: `width` × `height` pixels packed
/// MSB-first, one bit per pixel, 1 = black (ink). This is the exact
/// raster the MH encoder consumes and the test decoder reproduces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaxPageRaster {
    pub width: usize,
    pub height: usize,
    /// Packed rows: `height * ceil(width / 8)` bytes.
    pub packed: Vec<u8>,
}

impl FaxPageRaster {
    pub fn blank(width: usize, height: usize) -> FaxPageRaster {
        FaxPageRaster { width, height, packed: vec![0u8; height * width.div_ceil(8)] }
    }

    pub fn set_pixel(&mut self, x: usize, y: usize) {
        if x < self.width && y < self.height {
            let stride = self.width.div_ceil(8);
            self.packed[y * stride + x / 8] |= 0x80 >> (x % 8);
        }
    }

    pub fn pixel(&self, x: usize, y: usize) -> bool {
        if x >= self.width || y >= self.height {
            return false;
        }
        let stride = self.width.div_ceil(8);
        self.packed[y * stride + x / 8] & (0x80 >> (x % 8)) != 0
    }
}

/// The glyph for one character: printable ASCII renders its own
/// glyph; anything else renders '?'.
fn glyph_for(ch: char) -> &'static [&'static str; FONT_GLYPH_H] {
    let idx = if (' '..='~').contains(&ch) { ch as usize - 32 } else { '?' as usize - 32 };
    &FONT_5X7[idx]
}

/// Expand tabs in one logical line to spaces (tab stops every 8
/// columns, counted in characters).
fn expand_tabs(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut col = 0usize;
    for ch in line.chars() {
        if ch == '\t' {
            let n = 8 - (col % 8);
            for _ in 0..n {
                out.push(' ');
            }
            col += n;
        } else {
            out.push(ch);
            col += 1;
        }
    }
    out
}

/// Word-wrap one logical line at `width` columns, preserving spaces
/// (indentation survives): break at the last space inside the
/// window when one exists past the line start, else hard-split.
/// Always yields at least one (possibly empty) line.
fn wrap_logical_line(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= width {
        return vec![line.to_string()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    while chars.len() - start > width {
        let end = start + width;
        // Last space in (start, end] — breaking there drops the space.
        let mut brk: Option<usize> = None;
        for p in (start + 1)..=end {
            if p < chars.len() && chars[p] == ' ' {
                brk = Some(p);
            }
        }
        match brk {
            Some(p) => {
                out.push(chars[start..p].iter().collect());
                start = p + 1;
            }
            None => {
                out.push(chars[start..end].iter().collect());
                start = end;
            }
        }
    }
    out.push(chars[start..].iter().collect());
    out
}

/// Lay text out into pages of wrapped lines: form feeds split the
/// text into page-chunks first (a chunk boundary always starts a
/// fresh page), each chunk's lines are wrapped and paginated at
/// [`FAX_TEXT_ROWS`] lines per page. An empty chunk is one blank
/// page, so empty text renders exactly one blank page.
pub fn layout_text_pages(text: &str) -> Vec<Vec<String>> {
    let mut pages: Vec<Vec<String>> = Vec::new();
    for chunk in text.split('\u{000C}') {
        let mut lines: Vec<String> = Vec::new();
        for logical in chunk.split('\n') {
            let logical = logical.strip_suffix('\r').unwrap_or(logical);
            lines.extend(wrap_logical_line(&expand_tabs(logical), FAX_TEXT_COLUMNS));
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        let mut idx = 0;
        loop {
            let end = (idx + FAX_TEXT_ROWS).min(lines.len());
            pages.push(lines[idx..end].to_vec());
            idx = end;
            if idx >= lines.len() {
                break;
            }
        }
    }
    if pages.is_empty() {
        pages.push(Vec::new());
    }
    pages
}

/// Rasterize plain text into bilevel fax pages (see the engine
/// section header for geometry/font/layout constants).
pub fn rasterize_text(text: &str) -> Vec<FaxPageRaster> {
    layout_text_pages(text)
        .iter()
        .map(|lines| {
            let mut page = FaxPageRaster::blank(FAX_PAGE_WIDTH_PX, FAX_PAGE_HEIGHT_PX);
            for (row, line) in lines.iter().enumerate() {
                for (col, ch) in line.chars().enumerate() {
                    let glyph = glyph_for(ch);
                    for (gy, grow) in glyph.iter().enumerate() {
                        for (gx, cell) in grow.chars().enumerate() {
                            if cell == '#' {
                                for sy in 0..FONT_SCALE {
                                    for sx in 0..FONT_SCALE {
                                        page.set_pixel(
                                            FAX_MARGIN_X_PX
                                                + col * FONT_CELL_W_PX
                                                + gx * FONT_SCALE
                                                + sx,
                                            FAX_MARGIN_Y_PX
                                                + row * FONT_CELL_H_PX
                                                + gy * FONT_SCALE
                                                + sy,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            page
        })
        .collect()
}

// ---------------------------------------------------------------------------
// ITU-T T.4 Modified Huffman code tables, transcribed as data.
// Packed form: bits 31..len hold the code (MSB-first), the low byte
// holds the code length — `(code << (32 - len)) | len`. Terminating
// tables are indexed by run length 0..=63; makeup tables by
// run_length / 64 (index 0 unused; entries 1..=27 cover 64..=1728).
// Spot-checked against the T.4 code assignments (white 0 =
// 00110101/8, black 0 = 0000110111/10, white makeup 64 = 11011/5,
// white makeup 1728 = 010011011/9) and proven prefix-free +
// round-trippable by this module's tests, whose hand-rolled MH
// decoder is built from these same tables.
// ---------------------------------------------------------------------------

const MH_TERM_WHITE: [u32; 64] = [
    0x35000008, 0x1c000006, 0x70000004, 0x80000004,
    0xb0000004, 0xc0000004, 0xe0000004, 0xf0000004,
    0x98000005, 0xa0000005, 0x38000005, 0x40000005,
    0x20000006, 0x0c000006, 0xd0000006, 0xd4000006,
    0xa8000006, 0xac000006, 0x4e000007, 0x18000007,
    0x10000007, 0x2e000007, 0x06000007, 0x08000007,
    0x50000007, 0x56000007, 0x26000007, 0x48000007,
    0x30000007, 0x02000008, 0x03000008, 0x1a000008,
    0x1b000008, 0x12000008, 0x13000008, 0x14000008,
    0x15000008, 0x16000008, 0x17000008, 0x28000008,
    0x29000008, 0x2a000008, 0x2b000008, 0x2c000008,
    0x2d000008, 0x04000008, 0x05000008, 0x0a000008,
    0x0b000008, 0x52000008, 0x53000008, 0x54000008,
    0x55000008, 0x24000008, 0x25000008, 0x58000008,
    0x59000008, 0x5a000008, 0x5b000008, 0x4a000008,
    0x4b000008, 0x32000008, 0x33000008, 0x34000008,
];

const MH_TERM_BLACK: [u32; 64] = [
    0x0dc0000a, 0x40000003, 0xc0000002, 0x80000002,
    0x60000003, 0x30000004, 0x20000004, 0x18000005,
    0x14000006, 0x10000006, 0x08000007, 0x0a000007,
    0x0e000007, 0x04000008, 0x07000008, 0x0c000009,
    0x05c0000a, 0x0600000a, 0x0200000a, 0x0ce0000b,
    0x0d00000b, 0x0d80000b, 0x06e0000b, 0x0500000b,
    0x02e0000b, 0x0300000b, 0x0ca0000c, 0x0cb0000c,
    0x0cc0000c, 0x0cd0000c, 0x0680000c, 0x0690000c,
    0x06a0000c, 0x06b0000c, 0x0d20000c, 0x0d30000c,
    0x0d40000c, 0x0d50000c, 0x0d60000c, 0x0d70000c,
    0x06c0000c, 0x06d0000c, 0x0da0000c, 0x0db0000c,
    0x0540000c, 0x0550000c, 0x0560000c, 0x0570000c,
    0x0640000c, 0x0650000c, 0x0520000c, 0x0530000c,
    0x0240000c, 0x0370000c, 0x0380000c, 0x0270000c,
    0x0280000c, 0x0580000c, 0x0590000c, 0x02b0000c,
    0x02c0000c, 0x05a0000c, 0x0660000c, 0x0670000c,
];

const MH_MAKEUP_WHITE: [u32; 28] = [
    0x00000000,
    0xd8000005, 0x90000005, 0x5c000006, 0x6e000007,
    0x36000008, 0x37000008, 0x64000008, 0x65000008,
    0x68000008, 0x67000008, 0x66000009, 0x66800009,
    0x69000009, 0x69800009, 0x6a000009, 0x6a800009,
    0x6b000009, 0x6b800009, 0x6c000009, 0x6c800009,
    0x6d000009, 0x6d800009, 0x4c000009, 0x4c800009,
    0x4d000009, 0x60000006, 0x4d800009,
];

const MH_MAKEUP_BLACK: [u32; 28] = [
    0x00000000,
    0x03c0000a, 0x0c80000c, 0x0c90000c, 0x05b0000c,
    0x0330000c, 0x0340000c, 0x0350000c, 0x0360000d,
    0x0368000d, 0x0250000d, 0x0258000d, 0x0260000d,
    0x0268000d, 0x0390000d, 0x0398000d, 0x03a0000d,
    0x03a8000d, 0x03b0000d, 0x03b8000d, 0x0290000d,
    0x0298000d, 0x02a0000d, 0x02a8000d, 0x02d0000d,
    0x02d8000d, 0x0320000d, 0x0328000d,
];

/// Unpack one packed MH table entry into (code, bit length).
fn mh_unpack(packed: u32) -> (u32, u32) {
    let len = packed & 0xff;
    (packed >> (32 - len), len)
}

/// MSB-first bit writer for MH code streams.
struct MhBitWriter {
    bytes: Vec<u8>,
    acc: u32,
    nbits: u32,
}

impl MhBitWriter {
    fn new() -> MhBitWriter {
        MhBitWriter { bytes: Vec::new(), acc: 0, nbits: 0 }
    }

    fn push(&mut self, code: u32, len: u32) {
        debug_assert!(len >= 1 && len <= 13);
        self.acc = (self.acc << len) | (code & ((1u32 << len) - 1));
        self.nbits += len;
        while self.nbits >= 8 {
            let shift = self.nbits - 8;
            self.bytes.push((self.acc >> shift) as u8);
            self.nbits = shift;
            self.acc &= (1u32 << shift) - 1;
        }
    }

    fn push_packed(&mut self, packed: u32) {
        let (code, len) = mh_unpack(packed);
        self.push(code, len);
    }

    /// Flush, zero-padding the final partial byte.
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.bytes.push((self.acc << (8 - self.nbits)) as u8);
        }
        self.bytes
    }
}

/// Encode one run: a makeup code for the largest whole multiple of
/// 64 (when the run is 64 or longer), then the terminating code for
/// the remainder. Runs never exceed the 1728 px line length.
fn mh_encode_run(w: &mut MhBitWriter, white: bool, mut run: u32) {
    debug_assert!(run <= FAX_PAGE_WIDTH_PX as u32);
    if run >= 64 {
        let idx = (run / 64) as usize;
        w.push_packed(if white { MH_MAKEUP_WHITE[idx] } else { MH_MAKEUP_BLACK[idx] });
        run -= (idx as u32) * 64;
    }
    w.push_packed(if white { MH_TERM_WHITE[run as usize] } else { MH_TERM_BLACK[run as usize] });
}

/// MH-encode one page raster into a TIFF strip: each line is its
/// alternating white/black runs (starting with a white run, which
/// may be zero) followed by the 12-bit EOL code 000000000001.
pub fn mh_encode_page(page: &FaxPageRaster) -> Vec<u8> {
    let mut w = MhBitWriter::new();
    for y in 0..page.height {
        let mut x = 0usize;
        let mut white = true;
        while x < page.width {
            let mut run = 0u32;
            while x < page.width && page.pixel(x, y) != white {
                x += 1;
                run += 1;
            }
            mh_encode_run(&mut w, white, run);
            white = !white;
        }
        w.push(1, 12); // EOL: 000000000001
    }
    w.finish()
}

// ---------------------------------------------------------------------------
// Hand-rolled TIFF writer (little-endian, one strip per page, IFD
// chain). Tag values are the L-156 constants documented in the
// engine header above.
// ---------------------------------------------------------------------------

const TIFF_TYPE_SHORT: u16 = 3;
const TIFF_TYPE_LONG: u16 = 4;
const TIFF_TYPE_RATIONAL: u16 = 5;
/// Bytes in one page IFD: count(2) + 13 entries × 12 + next(4).
const TIFF_IFD_LEN: usize = 2 + 13 * 12 + 4;

fn tiff_short_entry(tag: u16, value: u16) -> (u16, u16, u32, [u8; 4]) {
    let mut v = [0u8; 4];
    v[..2].copy_from_slice(&value.to_le_bytes());
    (tag, TIFF_TYPE_SHORT, 1, v)
}

fn tiff_long_entry(tag: u16, value: u32) -> (u16, u16, u32, [u8; 4]) {
    (tag, TIFF_TYPE_LONG, 1, value.to_le_bytes())
}

fn tiff_rational_entry(tag: u16, offset: u32) -> (u16, u16, u32, [u8; 4]) {
    (tag, TIFF_TYPE_RATIONAL, 1, offset.to_le_bytes())
}

/// Build the multi-page TIFF for `pages`: header, then per page its
/// IFD, its two resolution rationals, and its MH strip, in file
/// order; IFDs chain through their next-IFD offsets (0 = last).
pub fn build_fax_tiff(pages: &[FaxPageRaster]) -> Vec<u8> {
    let strips: Vec<Vec<u8>> = pages.iter().map(mh_encode_page).collect();
    // Lay out offsets first: header(8), then per page IFD + 16 bytes
    // of rationals + strip.
    let mut ifd_offsets: Vec<usize> = Vec::with_capacity(pages.len());
    let mut cursor = 8usize;
    for strip in &strips {
        ifd_offsets.push(cursor);
        cursor += TIFF_IFD_LEN + 16 + strip.len();
    }
    let mut out: Vec<u8> = Vec::with_capacity(cursor);
    out.extend_from_slice(b"II");
    out.extend_from_slice(&42u16.to_le_bytes());
    out.extend_from_slice(&(ifd_offsets.first().copied().unwrap_or(0) as u32).to_le_bytes());
    for (i, page) in pages.iter().enumerate() {
        let ifd_at = ifd_offsets[i];
        debug_assert_eq!(out.len(), ifd_at);
        let xres_at = ifd_at + TIFF_IFD_LEN;
        let yres_at = xres_at + 8;
        let strip_at = yres_at + 8;
        let next_ifd = ifd_offsets.get(i + 1).copied().unwrap_or(0) as u32;
        let entries: [(u16, u16, u32, [u8; 4]); 13] = [
            tiff_long_entry(256, page.width as u32),   // ImageWidth
            tiff_long_entry(257, page.height as u32),  // ImageLength
            tiff_short_entry(258, 1),                  // BitsPerSample
            tiff_short_entry(259, 3),                  // Compression = CCITT T.4 G3
            tiff_short_entry(262, 0),                  // Photometric = WhiteIsZero
            tiff_long_entry(273, strip_at as u32),     // StripOffsets
            tiff_short_entry(277, 1),                  // SamplesPerPixel
            tiff_long_entry(278, page.height as u32),  // RowsPerStrip
            tiff_long_entry(279, strips[i].len() as u32), // StripByteCounts
            tiff_rational_entry(282, xres_at as u32),  // XResolution
            tiff_rational_entry(283, yres_at as u32),  // YResolution
            tiff_long_entry(292, 0),                   // Group3Options: 1-D, no fill
            tiff_short_entry(296, 2),                  // ResolutionUnit = inch
        ];
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (tag, ty, count, value) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&value);
        }
        out.extend_from_slice(&next_ifd.to_le_bytes());
        out.extend_from_slice(&FAX_X_RESOLUTION_DPI.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&FAX_Y_RESOLUTION_DPI.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        debug_assert_eq!(out.len(), strip_at);
        out.extend_from_slice(&strips[i]);
    }
    out
}

/// The default OCR adapter: no OCR engine is wired in this build, so
/// archive ingest without supplied text stops at the seam as
/// `BlockedOnOcrConfig` (metadata-only archive entry).
pub struct UnconfiguredOcrAdapter;

impl FaxOcrAdapter for UnconfiguredOcrAdapter {
    fn name(&self) -> &str {
        "unconfigured-ocr"
    }
    fn extract_text(
        &self,
        _job: &FaxJobRecord,
        _document_ref: Option<&str>,
    ) -> SeamResult<String> {
        Err(FaxSeamError::NotConfigured { operation: "extract_text" })
    }
}

// ---------------------------------------------------------------------------
// Persisted records (serde mirrors of the carrier-core model — carrier-core
// deliberately carries no serde, so services mirror its public fields)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumberRecord {
    pub did: String,
    pub tenant_id: String,
    pub assignee_user_id: Option<String>,
    pub carrier: String,
    pub kind: String,
    pub rate_center: Option<String>,
    pub e911_status: String,
    pub e911_address: Option<String>,
    pub cnam: Option<String>,
    pub attestation_profile: String,
    pub fax_capable: bool,
    pub resp_org_id: Option<String>,
}

impl NumberRecord {
    pub fn to_number(&self) -> Option<Number> {
        let carrier = parse_carrier(&self.carrier)?;
        let kind = parse_kind(&self.kind)?;
        let mut n = Number::new(self.did.clone(), self.tenant_id.clone(), carrier, kind);
        n.assignee_user_id = self.assignee_user_id.clone();
        n.rate_center = self.rate_center.clone();
        n.e911 = E911Registration {
            status: parse_e911(&self.e911_status),
            dispatchable_address: self.e911_address.clone(),
        };
        n.cnam = self.cnam.clone();
        n.attestation_profile = parse_attestation(&self.attestation_profile);
        n.fax_capable = self.fax_capable;
        n.resp_org_id = self.resp_org_id.clone();
        Some(n)
    }

    pub fn from_number(n: &Number) -> NumberRecord {
        NumberRecord {
            did: n.did.clone(),
            tenant_id: n.tenant_id.clone(),
            assignee_user_id: n.assignee_user_id.clone(),
            carrier: carrier_str(n.carrier).to_string(),
            kind: kind_str(n.kind).to_string(),
            rate_center: n.rate_center.clone(),
            e911_status: e911_str(n.e911.status).to_string(),
            e911_address: n.e911.dispatchable_address.clone(),
            cnam: n.cnam.clone(),
            attestation_profile: attestation_str(n.attestation_profile).to_string(),
            fax_capable: n.fax_capable,
            resp_org_id: n.resp_org_id.clone(),
        }
    }
}

pub fn carrier_str(c: Carrier) -> &'static str {
    match c {
        Carrier::Telnyx => "Telnyx",
        Carrier::SignalWire => "SignalWire",
        Carrier::VoipMs => "VoipMs",
    }
}

pub fn parse_carrier(s: &str) -> Option<Carrier> {
    match s {
        "Telnyx" | "telnyx" => Some(Carrier::Telnyx),
        "SignalWire" | "signalwire" => Some(Carrier::SignalWire),
        "VoipMs" | "voipms" | "VoIP.ms" => Some(Carrier::VoipMs),
        _ => None,
    }
}

pub fn kind_str(k: NumberKind) -> &'static str {
    match k {
        NumberKind::Voice => "Voice",
        NumberKind::Fax => "Fax",
    }
}

pub fn parse_kind(s: &str) -> Option<NumberKind> {
    match s {
        "Voice" | "voice" => Some(NumberKind::Voice),
        "Fax" | "fax" => Some(NumberKind::Fax),
        _ => None,
    }
}

fn e911_str(s: E911Status) -> &'static str {
    match s {
        E911Status::NotRequired => "NotRequired",
        E911Status::Missing => "Missing",
        E911Status::Pending => "Pending",
        E911Status::Registered => "Registered",
    }
}

fn parse_e911(s: &str) -> E911Status {
    match s {
        "NotRequired" => E911Status::NotRequired,
        "Pending" => E911Status::Pending,
        "Registered" => E911Status::Registered,
        _ => E911Status::Missing,
    }
}

fn attestation_str(p: AttestationProfile) -> &'static str {
    match p {
        AttestationProfile::FullA => "FullA",
        AttestationProfile::InheritedUpstream => "InheritedUpstream",
    }
}

fn parse_attestation(s: &str) -> AttestationProfile {
    match s {
        "InheritedUpstream" => AttestationProfile::InheritedUpstream,
        _ => AttestationProfile::FullA,
    }
}

fn transport_str(t: FaxTransport) -> &'static str {
    match t {
        FaxTransport::HttpsApi => "HttpsApi",
        FaxTransport::T38 => "T38",
        FaxTransport::VoipMsVirtualFax => "VoipMsVirtualFax",
    }
}

fn parse_transport(s: &str) -> FaxTransport {
    match s {
        "T38" => FaxTransport::T38,
        "VoipMsVirtualFax" => FaxTransport::VoipMsVirtualFax,
        _ => FaxTransport::HttpsApi,
    }
}

fn state_str(s: FaxState) -> &'static str {
    match s {
        FaxState::Queued => "Queued",
        FaxState::Sending => "Sending",
        FaxState::Delivered => "Delivered",
        FaxState::Failed => "Failed",
    }
}

fn parse_state(s: &str) -> FaxState {
    match s {
        "Sending" => FaxState::Sending,
        "Delivered" => FaxState::Delivered,
        "Failed" => FaxState::Failed,
        _ => FaxState::Queued,
    }
}

// ---------------------------------------------------------------------------
// Cover page (F-4/F-5 slice)
// ---------------------------------------------------------------------------

/// A fax cover page (spec F-4): rendered to a plain-text first page on the
/// job record. The confidentiality notice is part of the template —
/// minimum-necessary default, on (F-6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverPage {
    pub to: String,
    pub from: String,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

impl CoverPage {
    /// Render the cover page as the plain-text first page of the
    /// transmission (stored verbatim on the job record).
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("================================================================\n");
        out.push_str("  INTERSTITIUM LABS - FAX COVER PAGE\n");
        out.push_str("================================================================\n");
        out.push_str(&format!("  To:      {}\n", self.to));
        out.push_str(&format!("  From:    {}\n", self.from));
        if let Some(company) = &self.company {
            out.push_str(&format!("  Company: {company}\n"));
        }
        if let Some(subject) = &self.subject {
            out.push_str(&format!("  Subject: {subject}\n"));
        }
        out.push_str("----------------------------------------------------------------\n");
        if let Some(message) = &self.message {
            out.push_str(&format!("  {message}\n"));
            out.push_str("----------------------------------------------------------------\n");
        }
        out.push_str(
            "  CONFIDENTIALITY NOTICE: This fax and any accompanying pages\n",
        );
        out.push_str(
            "  are confidential and intended solely for the named recipient.\n",
        );
        out.push_str(
            "  The PSTN fax leg is not end-to-end encrypted (spec Q-39).\n",
        );
        out.push_str("================================================================\n");
        out
    }
}

// ---------------------------------------------------------------------------
// Job record + store
// ---------------------------------------------------------------------------

/// One email attachment carried into a fax (F-3: attachments become the
/// fax body). `pages` is the page count the mail hook/renderer reports
/// for the attachment — email attachments themselves are not
/// rendered by this service (the L-156 F-1 renderer renders
/// direct-send documents and cover-page text, not F-3 attachments).
/// `document_text`, when the
/// hook already holds the attachment's text, is stored verbatim so the
/// F-5 archive can index it as supplied text (never relabeled as OCR).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxAttachment {
    pub filename: String,
    pub content_type: String,
    pub pages: u32,
    #[serde(default)]
    pub document_text: Option<String>,
}

/// Render state of a document no configured renderer rendered:
/// rendering lives at the renderer seam ([`FaxRenderAdapter`]), and
/// with the default unconfigured adapter — or for a media class no
/// configured renderer supports — the document stays in exactly
/// this state, stated, never faked. Documents a configured
/// [`TextFaxRenderer`] rendered carry
/// [`RENDER_STATE_RENDERED_TEXT_TIFF`] instead (L-156).
pub const RENDER_STATE_NOT_WIRED: &str = "not_wired_renderer_seam_only";

/// Page-count source label for L-105 documents whose count was not
/// derived by a renderer: the count is the caller's, labeled
/// supplied (the F-5 `supplied_text` precedent — supplied data is
/// never relabeled as derived). A rendered text document's count is
/// labeled [`PAGE_COUNT_SOURCE_RENDERED`] instead.
pub const PAGE_COUNT_SOURCE_SUPPLIED: &str = "supplied";

/// Pure job-level render-state derivation (L-156): `None` when the
/// job carries no documents (the pre-L-105 shape); the rendered
/// state only when EVERY document rendered; the partially-rendered
/// state when some did and some stayed not-wired; otherwise the
/// not-wired state. The job never claims more than what rendered.
pub fn job_render_state(documents: &[FaxDocument]) -> Option<&'static str> {
    if documents.is_empty() { return None; }
    let rendered_docs: Vec<&FaxDocument> = documents.iter().filter(|d| is_rendered_state(&d.render_state)).collect();
    let rendered = rendered_docs.len();
    if rendered == documents.len() {
        if rendered_docs.iter().all(|d| d.render_state == RENDER_STATE_RENDERED_TEXT_TIFF) { Some(RENDER_STATE_RENDERED_TEXT_TIFF) }
        else if rendered_docs.iter().all(|d| d.render_state == RENDER_STATE_RENDERED_PDF_TIFF) { Some(RENDER_STATE_RENDERED_PDF_TIFF) }
        else { Some(RENDER_STATE_RENDERED_TIFF) }
    } else if rendered > 0 {
        if rendered_docs.iter().all(|d| d.render_state == RENDER_STATE_RENDERED_TEXT_TIFF) { Some(RENDER_STATE_PARTIALLY_RENDERED_TEXT_TIFF) } else { Some(RENDER_STATE_PARTIALLY_RENDERED_TIFF) }
    } else { Some(RENDER_STATE_NOT_WIRED) }
}

/// One document taken in on the DIRECT send path (F-1, L-105) and
/// merged into the job's single transmission. This is the send-path
/// sibling of [`FaxAttachment`] (the F-3 email-ingress record): both
/// share the same type gating ([`attachment_type_supported`] /
/// [`document_media_class`]) and the same declared-pages accounting,
/// but a direct-send document additionally carries the integrity
/// record the upload path can compute — byte length + SHA-256 of the
/// supplied bytes — which an email attachment (whose bytes this
/// service never sees on the F-3 path) cannot. The supplied bytes
/// themselves are NOT stored: this service's store holds hashes +
/// metadata + page accounting only; there is no blob facility here
/// and none is invented (the object-store seam is the F-5 export's
/// `BlockedOnDocumentStore`, unchanged). The one artifact a record
/// may hold is the L-156 rendered TIFF, in memory only and labeled
/// as such (see `rendered_tiff` below) — never persisted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxDocument {
    /// Caller-supplied document name, kept in caller order on the job.
    pub name: String,
    pub content_type: String,
    /// "pdf" | "image" | "office" | "text" — from [`document_media_class`].
    pub media_class: String,
    pub byte_len: u64,
    /// Lowercase hex SHA-256 of the supplied (base64-decoded) bytes.
    pub sha256: String,
    pub pages: u32,
    /// `"supplied"` (see [`PAGE_COUNT_SOURCE_SUPPLIED`]), or
    /// `"rendered"` when a configured renderer derived the count
    /// (L-156, see [`PAGE_COUNT_SOURCE_RENDERED`]).
    pub page_count_source: String,
    /// [`RENDER_STATE_NOT_WIRED`] unless a configured renderer
    /// rendered this document (L-156: text documents rendered by
    /// [`TextFaxRenderer`] carry [`RENDER_STATE_RENDERED_TEXT_TIFF`]).
    pub render_state: String,
    /// The rendered TIFF artifact (L-156), held IN MEMORY on this
    /// record only — labeled [`RENDER_ARTIFACT_STORAGE`]. There is
    /// no blob/object store in this service and none is invented:
    /// `#[serde(skip)]` keeps the bytes OUT of the persisted JSON
    /// store, so after a restart the record keeps its render
    /// metadata but holds (and claims) no artifact.
    #[serde(skip)]
    pub rendered_tiff: Option<Vec<u8>>,
}

impl FaxDocument {
    /// The document view: the persisted fields plus the L-156
    /// render surfacing — format label, artifact size, storage
    /// label and the TIFF itself (base64) when an artifact is held
    /// in memory on this record.
    fn json(&self) -> Value {
        json!({
            "name": self.name,
            "content_type": self.content_type,
            "media_class": self.media_class,
            "byte_len": self.byte_len,
            "sha256": self.sha256,
            "pages": self.pages,
            "page_count_source": self.page_count_source,
            "render_state": self.render_state,
            "render_format": if is_rendered_state(&self.render_state) {
                json!(RENDER_FORMAT_TIFF_G3)
            } else {
                Value::Null
            },
            "rendered_byte_len": self.rendered_tiff.as_ref().map(|t| t.len()),
            "render_artifact_storage": if self.rendered_tiff.is_some() {
                json!(RENDER_ARTIFACT_STORAGE)
            } else {
                Value::Null
            },
            "rendered_tiff_base64": self.rendered_tiff.as_ref().map(|t| base64_encode(t)),
        })
    }
}

/// The request-side shape of one L-105 document: the caller supplies
/// the bytes base64-encoded (the suite's blob-in-JSON pattern), the
/// name, the media type and the page count. Decoded bytes are used
/// transiently to compute `byte_len` + `sha256` and are then dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxDocumentInput {
    pub name: String,
    pub content_type: String,
    pub pages: u32,
    pub content_base64: String,
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), std-only — this crate has no direct hashing
// dependency for arbitrary bytes (`il-platform::session_hash` hashes
// token strings to base64, the wrong shape for content integrity), and
// no dependency is added for this slice. Proven against the FIPS /
// NIST test vectors in this module's unit tests.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

/// Standard-alphabet base64 decode (with `=` padding; surrounding and
/// embedded whitespace ignored), std-only — the decode half of the
/// suite's blob-in-JSON pattern, without adding the `base64` crate to
/// this service. Returns `Err(())` on any invalid character or shape.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    fn value_of(b: u8) -> Result<u32, ()> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a') as u32 + 26),
            b'0'..=b'9' => Ok((b - b'0') as u32 + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    }
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for (idx, quad) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == cleaned.len();
        let pad = quad.iter().filter(|&&b| b == b'=').count();
        if pad > 0 && (!is_last || pad > 2 || quad[..4 - pad].contains(&b'=')) {
            return Err(());
        }
        let mut acc: u32 = 0;
        for (i, &b) in quad.iter().enumerate() {
            let v = if b == b'=' { 0 } else { value_of(b)? };
            if b == b'=' && i < 4 - pad {
                return Err(());
            }
            acc = (acc << 6) | v;
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

/// Standard-alphabet base64 encode (with `=` padding), std-only —
/// the encode half of the suite's blob-in-JSON pattern, used by the
/// L-156 document view to surface an in-memory rendered TIFF.
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let acc = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(acc >> 18) as usize & 63] as char);
        out.push(ALPHABET[(acc >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(acc >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[acc as usize & 63] as char } else { '=' });
    }
    out
}

fn default_source() -> String {
    "api".to_string()
}

// ---------------------------------------------------------------------------
// L-48 records: retry policy (F-8), routing (F-7), groups (F-1), audit (F-6)
// ---------------------------------------------------------------------------

/// F-8 retry policy, carried as data on the job. Backoff is computed,
/// never slept on: delay for attempt `n` (1-based, the attempt that
/// just failed) is `min(cap_secs, base_secs * multiplier^(n-1))`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_secs: i64,
    pub multiplier: u32,
    pub cap_secs: i64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy { max_attempts: 3, base_secs: 60, multiplier: 2, cap_secs: 900 }
    }
}

impl RetryPolicy {
    fn normalized(&self) -> RetryPolicy {
        RetryPolicy {
            max_attempts: self.max_attempts.max(1),
            base_secs: self.base_secs.max(1),
            multiplier: self.multiplier.max(1),
            cap_secs: self.cap_secs.max(1),
        }
    }
}

/// Pure bounded backoff: the delay before the next attempt after
/// `attempt` (1-based) failed, or `None` when the policy is exhausted
/// (attempt 0, or attempt >= max_attempts). No sleeping, no clock.
pub fn retry_delay_secs(policy: &RetryPolicy, attempt: u32) -> Option<i64> {
    let p = policy.normalized();
    if attempt == 0 || attempt >= p.max_attempts {
        return None;
    }
    let mut delay: i64 = p.base_secs;
    for _ in 1..attempt {
        delay = delay.saturating_mul(p.multiplier as i64);
        if delay >= p.cap_secs {
            return Some(p.cap_secs);
        }
    }
    Some(delay.min(p.cap_secs))
}

/// Pure: when the next attempt becomes due after a failure at
/// `failed_at`, or `None` when no further attempt is allowed.
pub fn retry_next_attempt_at(policy: &RetryPolicy, attempt: u32, failed_at: i64) -> Option<i64> {
    retry_delay_secs(policy, attempt).map(|d| failed_at.saturating_add(d))
}

/// Failure classes that justify an automatic retry (F-8: busy /
/// no-answer with backoff). Everything else is terminal immediately.
pub fn is_retryable_failure_class(class: &str) -> bool {
    matches!(
        class.trim().to_ascii_lowercase().replace('-', "_").as_str(),
        "busy" | "busy_signal" | "line_busy" | "no_answer" | "noanswer" | "ring_no_answer"
    )
}

/// Destination-number validity for batch members (F-1): digits with
/// the usual separators, 7..=15 digits, optional leading `+`.
pub fn valid_destination_number(number: &str) -> bool {
    let n = number.trim();
    if n.is_empty()
        || !n.chars().all(|c| c.is_ascii_digit() || "+-.() ".contains(c))
    {
        return false;
    }
    let digits = n.chars().filter(|c| c.is_ascii_digit()).count();
    (7..=15).contains(&digits)
}

/// F-7 per-number route, resolved on inbound and recorded as data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteResolution {
    /// "user" | "team" | "folder"
    pub kind: String,
    pub target: String,
}

/// F-1 contact group: a name plus member fax numbers. Batch send
/// creates one independently-tracked job per member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactGroupRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub members: Vec<String>,
    pub created_at: i64,
}

impl ContactGroupRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "name": self.name,
            "members": self.members, "created_at": self.created_at,
        })
    }
}

/// F-7 routing rule for one registered fax number.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRuleRecord {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    pub route_kind: String,
    pub route_target: String,
    pub created_at: i64,
}

impl RoutingRuleRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "did": self.did,
            "route_kind": self.route_kind, "route_target": self.route_target,
            "created_at": self.created_at,
        })
    }
}

/// F-7 sender blocklist entry, per tenant and optionally per
/// receiving number (`did: None` blocks the sender on every number).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistEntryRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub did: Option<String>,
    pub sender: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at: i64,
}

impl BlocklistEntryRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "tenant_id": self.tenant_id, "did": self.did,
            "sender": self.sender, "reason": self.reason,
            "created_at": self.created_at,
        })
    }
}

/// F-6 per-fax access audit entry. Append-only: the API exposes no
/// update or delete route for entries (asserted in tests).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntryRecord {
    pub id: String,
    pub fax_id: String,
    pub tenant_id: String,
    pub actor: String,
    pub action: String,
    pub at: i64,
    #[serde(default)]
    pub detail: Option<String>,
}

impl AuditEntryRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "fax_id": self.fax_id, "tenant_id": self.tenant_id,
            "actor": self.actor, "action": self.action, "at": self.at,
            "detail": self.detail,
        })
    }
}

fn push_audit(
    s: &mut Store,
    fax_id: &str,
    tenant_id: &str,
    actor: &str,
    action: &str,
    detail: Option<String>,
) {
    s.audit.push(AuditEntryRecord {
        id: Uuid::new_v4().to_string(),
        fax_id: fax_id.to_string(),
        tenant_id: tenant_id.to_string(),
        actor: actor.to_string(),
        action: action.to_string(),
        at: now_unix(),
        detail,
    });
}

pub const STATUS_SCHEDULED: &str = "Scheduled";
pub const STATUS_RETRY_SCHEDULED: &str = "RetryScheduled";
pub const STATUS_CONFIRMING: &str = "Confirming";
pub const STATUS_BLOCKED_SENDER: &str = "Blocked";

/// Pure due evaluation for scheduled jobs (F-1): a job is due when it
/// is still `Scheduled` and its `scheduled_at` has been reached.
pub fn job_is_due(scheduled_at: Option<i64>, status: &str, now: i64) -> bool {
    status == STATUS_SCHEDULED && matches!(scheduled_at, Some(at) if at <= now)
}

/// Service-level job status: the carrier-core fax states plus the two
/// states the service layer owns — `BlockedOnCarrierConfig` (the seam
/// stopped the send; core state is `Failed` so retry stays legal) and
/// `Received` (inbound jobs, which never traverse the outbound machine).
pub const STATUS_BLOCKED: &str = "BlockedOnCarrierConfig";
pub const STATUS_RECEIVED: &str = "Received";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxJobRecord {
    pub id: String,
    pub tenant_id: String,
    /// "outbound" | "inbound"
    pub direction: String,
    pub from: String,
    pub to: String,
    pub pages: u32,
    /// Carrier-core state ("Queued"|"Sending"|"Delivered"|"Failed").
    pub core_state: String,
    /// Service status (core state, or BlockedOnCarrierConfig / Received).
    pub status: String,
    pub transport: String,
    pub carrier: Option<String>,
    pub attempts: u32,
    #[serde(default)]
    pub cover: Option<CoverPage>,
    #[serde(default)]
    pub cover_page_text: Option<String>,
    /// L-156: the cover page text's render state, when the job has a
    /// cover — [`RENDER_STATE_RENDERED_TEXT_TIFF`] when the
    /// configured renderer rendered it through the same adapter path
    /// as text documents, else [`RENDER_STATE_NOT_WIRED`].
    #[serde(default)]
    pub cover_render_state: Option<String>,
    /// L-156: the cover render's true page count, when rendered.
    #[serde(default)]
    pub cover_rendered_pages: Option<u32>,
    /// L-156: the rendered cover TIFF, held IN MEMORY on this record
    /// only (labeled [`RENDER_ARTIFACT_STORAGE`]); `#[serde(skip)]`
    /// keeps it out of the persisted JSON store — no blob store
    /// exists and none is faked.
    #[serde(skip)]
    pub cover_rendered_tiff: Option<Vec<u8>>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
    /// How this job entered the service: "api" | "email" (F-3).
    #[serde(default = "default_source")]
    pub source: String,
    /// Sender email for email-to-fax jobs (F-3).
    #[serde(default)]
    pub email_from: Option<String>,
    /// Contact label for archive search (F-5, search by contact).
    #[serde(default)]
    pub contact: Option<String>,
    /// Attachments that became the fax body (F-3 email-to-fax).
    #[serde(default)]
    pub attachments: Vec<FaxAttachment>,
    /// Documents taken in on the direct send path (F-1, L-105), in
    /// caller order: their merge IS this job — one transmission whose
    /// `pages` is the sum of the document pages. Hashes + metadata
    /// only; no document bytes are stored anywhere in this service.
    #[serde(default)]
    pub documents: Vec<FaxDocument>,
    /// F-1: scheduled send time; while in the future the job sits at
    /// service status `Scheduled` and no send is attempted.
    #[serde(default)]
    pub scheduled_at: Option<i64>,
    /// F-1: shared id of the batch this job was created by, if any.
    #[serde(default)]
    pub batch_id: Option<String>,
    /// F-1: contact group this job was created from, if any.
    #[serde(default)]
    pub contact_group_id: Option<String>,
    /// F-8: retry policy carried as data on the job.
    #[serde(default)]
    pub retry_policy: Option<RetryPolicy>,
    /// F-8: when the next automatic retry becomes due, if scheduled.
    #[serde(default)]
    pub next_attempt_at: Option<i64>,
    /// F-8: last gateway-reported failure class (e.g. busy, no_answer).
    #[serde(default)]
    pub failure_class: Option<String>,
    /// F-8: pages the gateway reports actually transmitted.
    #[serde(default)]
    pub pages_sent: Option<u32>,
    /// F-8: pages the gateway reports the transmission totals.
    #[serde(default)]
    pub pages_total: Option<u32>,
    /// F-8: for a resume continuation, the original job's id.
    #[serde(default)]
    pub resumes_job_id: Option<String>,
    /// F-8: for a resume continuation, the pages left to send.
    #[serde(default)]
    pub remaining_pages: Option<u32>,
    /// F-7: route resolved on inbound for this fax's number.
    #[serde(default)]
    pub route: Option<RouteResolution>,
    /// F-7: why this inbound fax was blocked, when it was.
    #[serde(default)]
    pub blocked_reason: Option<String>,
}

impl FaxJobRecord {
    fn to_core(&self) -> FaxJob {
        let mut job = FaxJob::new(
            self.id.clone(),
            self.tenant_id.clone(),
            self.from.clone(),
            self.to.clone(),
            self.pages,
        );
        job.state = parse_state(&self.core_state);
        job.transport = parse_transport(&self.transport);
        job.carrier = self.carrier.as_deref().and_then(parse_carrier);
        job.attempts = self.attempts;
        job
    }

    fn apply_core(&mut self, job: &FaxJob) {
        self.core_state = state_str(job.state).to_string();
        self.transport = transport_str(job.transport).to_string();
        self.carrier = job.carrier.map(|c| carrier_str(c).to_string());
        self.attempts = job.attempts;
        if self.status != STATUS_RECEIVED {
            self.status = self.core_state.clone();
        }
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "direction": self.direction,
            "from": self.from,
            "to": self.to,
            "pages": self.pages,
            "state": self.status,
            "core_state": self.core_state,
            "transport": self.transport,
            "carrier": self.carrier,
            "attempts": self.attempts,
            "cover_page_text": self.cover_page_text,
            "cover_render_state": self.cover_render_state,
            "cover_rendered_pages": self.cover_rendered_pages,
            "cover_rendered_tiff_base64": self.cover_rendered_tiff.as_ref().map(|t| base64_encode(t)),
            "cover_render_artifact_storage": if self.cover_rendered_tiff.is_some() {
                json!(RENDER_ARTIFACT_STORAGE)
            } else {
                Value::Null
            },
            "last_error": self.last_error,
            "created_at": self.created_at,
            "source": if self.source.is_empty() { "api" } else { self.source.as_str() },
            "email_from": self.email_from,
            "contact": self.contact,
            "attachments": self.attachments,
            "documents": self.documents.iter().map(|d| d.json()).collect::<Vec<_>>(),
            "document_count": self.documents.len(),
            "render_state": match job_render_state(&self.documents) {
                Some(s) => json!(s),
                None => Value::Null,
            },
            "scheduled_at": self.scheduled_at,
            "batch_id": self.batch_id,
            "contact_group_id": self.contact_group_id,
            "retry_policy": self.retry_policy,
            "next_attempt_at": self.next_attempt_at,
            "failure_class": self.failure_class,
            "pages_sent": self.pages_sent,
            "pages_total": self.pages_total,
            "resumes_job_id": self.resumes_job_id,
            "remaining_pages": self.remaining_pages,
            "route": self.route,
            "blocked_reason": self.blocked_reason,
        })
    }
}

/// F-3 fax-to-email delivery record. `status` is `Emailed` ONLY when a
/// mail adapter returned `Ok`; the unconfigured seam parks it at
/// `BlockedOnMailConfig`. The subject and body always identify the
/// sender's number (the F-3 receive requirement).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxEmailDelivery {
    pub id: String,
    pub fax_id: String,
    pub tenant_id: String,
    pub to_email: String,
    /// The sending fax number, identified in subject and body.
    pub from_number: String,
    /// Our receiving DID the fax arrived on.
    pub to_number: String,
    pub subject: String,
    pub body: String,
    pub attachment_filename: String,
    pub attachment_content_type: String,
    pub pages: u32,
    /// "Emailed" | "BlockedOnMailConfig" | "Failed"
    pub status: String,
    #[serde(default)]
    pub mail_adapter: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
}

impl FaxEmailDelivery {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "fax_id": self.fax_id,
            "tenant_id": self.tenant_id,
            "to_email": self.to_email,
            "from_number": self.from_number,
            "to_number": self.to_number,
            "subject": self.subject,
            "body": self.body,
            "attachment_filename": self.attachment_filename,
            "attachment_content_type": self.attachment_content_type,
            "pages": self.pages,
            "status": self.status,
            "mail_adapter": self.mail_adapter,
            "last_error": self.last_error,
            "created_at": self.created_at,
        })
    }
}

pub const STATUS_BLOCKED_MAIL: &str = "BlockedOnMailConfig";
pub const STATUS_EMAILED: &str = "Emailed";

pub const STATUS_BLOCKED_DRIVE: &str = "BlockedOnDriveConfig";
pub const STATUS_BLOCKED_NOTIFICATION: &str = "BlockedOnNotificationConfig";
/// A landing confirmed by its seam adapter (test doubles only in
/// this build).
pub const STATUS_LANDED: &str = "Landed";
/// An alert confirmed by its notification adapter (test doubles
/// only in this build).
pub const STATUS_NOTIFIED: &str = "Notified";

pub const LANDING_KIND_MAIL_INBOX: &str = "mail_inbox";
pub const LANDING_KIND_DRIVE_ARCHIVE: &str = "drive_archive";
pub const ALERT_KIND_RECEIVE: &str = "receive";
pub const ALERT_KIND_DELIVERY_FINAL: &str = "delivery_final";

/// Pure: the landing destination owner for one inbound fax — the
/// F-7 routing target when a rule resolved, else the receiving
/// DID's assignee, else the receiving DID itself (the number's own
/// inbox/archive). The Mail landing's `destination` is this owner;
/// the Drive landing's is [`drive_archive_location`] of it.
pub fn landing_destination(
    route: Option<&RouteResolution>,
    assignee: Option<&str>,
    receiving_did: &str,
) -> String {
    if let Some(r) = route {
        if !r.target.trim().is_empty() {
            return r.target.clone();
        }
    }
    match assignee {
        Some(a) if !a.trim().is_empty() => a.to_string(),
        _ => receiving_did.to_string(),
    }
}

/// Pure: the Drive archive location for a landing destination owner.
pub fn drive_archive_location(destination_owner: &str) -> String {
    format!("fax-archive/{destination_owner}")
}

/// Pure: the delivery-alert recipient for one outbound fax — the
/// sending DID's assignee (the sending user), else the email sender
/// for email-to-fax jobs, else the sending DID itself.
pub fn sender_alert_recipient(
    assignee: Option<&str>,
    email_from: Option<&str>,
    from_did: &str,
) -> String {
    if let Some(a) = assignee {
        if !a.trim().is_empty() {
            return a.to_string();
        }
    }
    match email_from {
        Some(e) if !e.trim().is_empty() => e.to_string(),
        _ => from_did.to_string(),
    }
}

/// F-2 landing record (L-106): one per inbound fax per landing
/// kind. This is its OWN record type — distinct from the F-3
/// [`FaxEmailDelivery`] (an external email copy to a named
/// `notify_email`) and from the F-5 [`ArchiveRecord`] (this
/// service's own searchable archive): a landing is the suite-side
/// delivery of the received PDF into Mail inbox / Drive archive.
/// `status` is `Landed` ONLY when the kind's seam adapter returned
/// `Ok`; the unconfigured seams park mail landings at
/// `BlockedOnMailConfig` (the shared mail seam's state) and Drive
/// landings at `BlockedOnDriveConfig`. A blocked seam never blocks
/// the receive itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxLandingRecord {
    pub id: String,
    pub fax_id: String,
    pub tenant_id: String,
    /// "mail_inbox" | "drive_archive"
    pub kind: String,
    /// Mail: the inbox owner. Drive: the archive location. Both
    /// derived from the F-7 routing target (see
    /// [`landing_destination`] / [`drive_archive_location`]).
    pub destination: String,
    /// The sending fax number (caller ID), as the F-3 record
    /// identifies the sender.
    pub sender_number: String,
    /// Our receiving DID the fax arrived on.
    pub to_number: String,
    pub pages: u32,
    /// "Landed" | "BlockedOnMailConfig" | "BlockedOnDriveConfig" | "Failed"
    pub status: String,
    #[serde(default)]
    pub seam_adapter: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
}

impl FaxLandingRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "fax_id": self.fax_id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "destination": self.destination,
            "inbox_owner": if self.kind == LANDING_KIND_MAIL_INBOX { json!(self.destination) } else { Value::Null },
            "archive_location": if self.kind == LANDING_KIND_DRIVE_ARCHIVE { json!(self.destination) } else { Value::Null },
            "sender_number": self.sender_number,
            "from_number": self.sender_number,
            "to_number": self.to_number,
            "pages": self.pages,
            "status": self.status,
            "seam_adapter": self.seam_adapter,
            "last_error": self.last_error,
            "created_at": self.created_at,
        })
    }
}

/// F-8 alert record (L-106): emitted synchronously at exactly two
/// event points — `receive` (inbound, after routing/blocklist
/// resolution, to the routing target only) and `delivery_final`
/// (outbound reaching `Delivered` or terminal `Failed`). `status`
/// is `Notified` ONLY when a notification adapter returned `Ok`;
/// the default seam parks it at `BlockedOnNotificationConfig` —
/// the record is the real-time emission at this layer; no channel
/// delivery is claimed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaxAlertRecord {
    pub id: String,
    pub fax_id: String,
    pub tenant_id: String,
    /// "receive" | "delivery_final"
    pub kind: String,
    /// Receive: the routing target (or landing destination
    /// fallback). Delivery: the sending user (see
    /// [`sender_alert_recipient`]).
    pub recipient: String,
    /// The fax's sender number, for receive alerts.
    #[serde(default)]
    pub sender_number: Option<String>,
    pub pages: u32,
    /// Delivery-final facts: the final service status
    /// ("Delivered" | "Failed"); `None` for receive alerts.
    #[serde(default)]
    pub final_state: Option<String>,
    #[serde(default)]
    pub failure_class: Option<String>,
    #[serde(default)]
    pub pages_sent: Option<u32>,
    #[serde(default)]
    pub pages_total: Option<u32>,
    /// "Notified" | "BlockedOnNotificationConfig" | "Failed"
    pub status: String,
    #[serde(default)]
    pub seam_adapter: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: i64,
}

impl FaxAlertRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "fax_id": self.fax_id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "recipient": self.recipient,
            "sender_number": self.sender_number,
            "pages": self.pages,
            "final_state": self.final_state,
            "failure_class": self.failure_class,
            "pages_sent": self.pages_sent,
            "pages_total": self.pages_total,
            "status": self.status,
            "seam_adapter": self.seam_adapter,
            "last_error": self.last_error,
            "created_at": self.created_at,
        })
    }
}

/// Build the two F-2 landings for one non-blocked inbound job,
/// unattempted (status placeholder — callers attempt each against
/// its seam before persisting, so stored records and responses
/// agree, the F-3 delivery pattern).
fn build_landings(job: &FaxJobRecord, destination_owner: &str) -> Vec<FaxLandingRecord> {
    let base = FaxLandingRecord {
        id: String::new(),
        fax_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        kind: String::new(),
        destination: String::new(),
        sender_number: job.from.clone(),
        to_number: job.to.clone(),
        pages: job.pages,
        status: "Queued".to_string(),
        seam_adapter: None,
        last_error: None,
        created_at: now_unix(),
    };
    let mut mail = base.clone();
    mail.id = Uuid::new_v4().to_string();
    mail.kind = LANDING_KIND_MAIL_INBOX.to_string();
    mail.destination = destination_owner.to_string();
    let mut drive = base;
    drive.id = Uuid::new_v4().to_string();
    drive.kind = LANDING_KIND_DRIVE_ARCHIVE.to_string();
    drive.destination = drive_archive_location(destination_owner);
    vec![mail, drive]
}

/// One Mail-inbox landing attempt against the (shared) mail seam.
/// `Landed` only on an adapter `Ok`; unconfigured parks the record
/// at `BlockedOnMailConfig` — the fax was NOT landed in an inbox.
fn attempt_mail_landing(
    landing: &mut FaxLandingRecord,
    adapter: &(dyn FaxMailAdapter + Send + Sync),
) {
    match adapter.land_in_mail_inbox(landing) {
        Ok(()) => {
            landing.status = STATUS_LANDED.to_string();
            landing.seam_adapter = Some(adapter.name().to_string());
            landing.last_error = None;
        }
        Err(FaxSeamError::NotConfigured { .. }) => {
            landing.status = STATUS_BLOCKED_MAIL.to_string();
            landing.last_error = Some(
                "mail seam not configured for inbox landing; fax not landed in a Mail inbox"
                    .to_string(),
            );
        }
        Err(e) => {
            landing.status = "Failed".to_string();
            landing.last_error = Some(e.to_string());
        }
    }
}

/// One Drive-archive landing attempt against the drive seam.
/// `Landed` only on an adapter `Ok`; unconfigured parks the record
/// at `BlockedOnDriveConfig`.
fn attempt_drive_landing(
    landing: &mut FaxLandingRecord,
    adapter: &(dyn FaxDriveAdapter + Send + Sync),
) {
    match adapter.archive_in_drive(landing) {
        Ok(()) => {
            landing.status = STATUS_LANDED.to_string();
            landing.seam_adapter = Some(adapter.name().to_string());
            landing.last_error = None;
        }
        Err(FaxSeamError::NotConfigured { .. }) => {
            landing.status = STATUS_BLOCKED_DRIVE.to_string();
            landing.last_error = Some(
                "drive seam not configured; fax not archived in Drive".to_string(),
            );
        }
        Err(e) => {
            landing.status = "Failed".to_string();
            landing.last_error = Some(e.to_string());
        }
    }
}

/// Build the F-8 receive alert for one non-blocked inbound job,
/// unattempted (callers attempt it against the notification seam
/// before persisting).
fn build_receive_alert(job: &FaxJobRecord, recipient: String) -> FaxAlertRecord {
    FaxAlertRecord {
        id: Uuid::new_v4().to_string(),
        fax_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        kind: ALERT_KIND_RECEIVE.to_string(),
        recipient,
        sender_number: Some(job.from.clone()),
        pages: job.pages,
        final_state: None,
        failure_class: None,
        pages_sent: None,
        pages_total: None,
        status: "Queued".to_string(),
        seam_adapter: None,
        last_error: None,
        created_at: now_unix(),
    }
}

/// Build the F-8 delivery-final alert for one outbound job that has
/// reached a final state, carrying the final-state facts (for a
/// per-page partial: `pages_sent < pages_total` and the
/// `partial_transmission` failure class ride along verbatim).
fn build_delivery_alert(job: &FaxJobRecord, recipient: String) -> FaxAlertRecord {
    let pages_total = job.pages_total.unwrap_or(job.pages);
    let pages_sent = job.pages_sent.unwrap_or(pages_total);
    FaxAlertRecord {
        id: Uuid::new_v4().to_string(),
        fax_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        kind: ALERT_KIND_DELIVERY_FINAL.to_string(),
        recipient,
        sender_number: None,
        pages: job.pages,
        final_state: Some(job.status.clone()),
        failure_class: job.failure_class.clone(),
        pages_sent: Some(pages_sent),
        pages_total: Some(pages_total),
        status: "Queued".to_string(),
        seam_adapter: None,
        last_error: None,
        created_at: now_unix(),
    }
}

/// One alert attempt against the notification seam. `Notified`
/// only on an adapter `Ok`; unconfigured parks the alert at
/// `BlockedOnNotificationConfig` — no channel carried it.
fn attempt_alert(alert: &mut FaxAlertRecord, adapter: &(dyn FaxNotificationAdapter + Send + Sync)) {
    match adapter.notify_alert(alert) {
        Ok(()) => {
            alert.status = STATUS_NOTIFIED.to_string();
            alert.seam_adapter = Some(adapter.name().to_string());
            alert.last_error = None;
        }
        Err(FaxSeamError::NotConfigured { .. }) => {
            alert.status = STATUS_BLOCKED_NOTIFICATION.to_string();
            alert.last_error = Some(
                "notification seam not configured; alert recorded, not delivered to any channel"
                    .to_string(),
            );
        }
        Err(e) => {
            alert.status = "Failed".to_string();
            alert.last_error = Some(e.to_string());
        }
    }
}

/// The delivery-final alert for a just-attempted outbound job, if
/// it reached a final state through the carrier seam — which, on
/// that path, is `Delivered` ONLY: `Failed`/`BlockedOnCarrierConfig`
/// from the seam are retryable (the core machine's retry edge), so
/// they are NOT final and emit nothing. Returns the attempted
/// alert for the caller to persist (dedup is the caller's store
/// check where a store is in hand).
fn delivery_alert_after_send(
    config: &FaxConfig,
    rec: &FaxJobRecord,
    recipient: String,
) -> Option<FaxAlertRecord> {
    if rec.status != "Delivered" {
        return None;
    }
    let mut alert = build_delivery_alert(rec, recipient);
    attempt_alert(&mut alert, config.notification_adapter.as_ref());
    Some(alert)
}

/// Store-side delivery-alert emission with the one-per-fax guard:
/// builds, attempts and pushes a `delivery_final` alert for `job`
/// unless one already exists for that fax. Used inside store
/// mutations (gateway events, retry, scheduled release), where the
/// job's final state was reached in the mutation itself.
fn push_delivery_alert_if_new(s: &mut Store, config: &FaxConfig, job: &FaxJobRecord) {
    if s.alerts
        .iter()
        .any(|a| a.fax_id == job.id && a.kind == ALERT_KIND_DELIVERY_FINAL)
    {
        return;
    }
    let recipient = {
        let reg = s.registry();
        let assignee = reg
            .resolve(&job.from)
            .and_then(|n| n.assignee_user_id.clone());
        sender_alert_recipient(assignee.as_deref(), job.email_from.as_deref(), &job.from)
    };
    let mut alert = build_delivery_alert(job, recipient);
    attempt_alert(&mut alert, config.notification_adapter.as_ref());
    s.alerts.push(alert);
}

/// F-5 archive entry: one per fax job. Content search runs over
/// `tokens`, the normalized token set of `extracted_text`. An entry with
/// `ocr_status = BlockedOnOcrConfig` holds NO text — it is searchable by
/// number/contact/date metadata only, and says so.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveRecord {
    pub fax_id: String,
    pub tenant_id: String,
    pub direction: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub contact: Option<String>,
    /// The fax job's creation time (date search runs over this).
    pub fax_created_at: i64,
    pub archived_at: i64,
    pub pages: u32,
    /// "ocr" | "supplied_text" | "none"
    pub text_source: String,
    /// "Indexed" | "BlockedOnOcrConfig" | "OcrFailed"
    pub ocr_status: String,
    #[serde(default)]
    pub ocr_engine: Option<String>,
    #[serde(default)]
    pub extracted_text: Option<String>,
    #[serde(default)]
    pub tokens: Vec<String>,
    /// Stored-object reference (Garage key in a deployment), recorded
    /// only — this service fetches no objects.
    #[serde(default)]
    pub document_ref: Option<String>,
    /// E-14 retention policy data (service-side remainder).
    #[serde(default)]
    pub retention_policy: Option<String>,
    #[serde(default)]
    pub retain_until: Option<i64>,
    /// F-7: for a blocked sender's fax, why it was blocked — the
    /// blocked record stays visible in the archive with its reason.
    #[serde(default)]
    pub blocked_reason: Option<String>,
}

impl ArchiveRecord {
    fn json(&self) -> Value {
        json!({
            "fax_id": self.fax_id,
            "tenant_id": self.tenant_id,
            "direction": self.direction,
            "from": self.from,
            "to": self.to,
            "contact": self.contact,
            "fax_created_at": self.fax_created_at,
            "archived_at": self.archived_at,
            "pages": self.pages,
            "text_source": self.text_source,
            "ocr_status": self.ocr_status,
            "ocr_engine": self.ocr_engine,
            "extracted_text": self.extracted_text,
            "document_ref": self.document_ref,
            "retention_policy": self.retention_policy,
            "retain_until": self.retain_until,
            "blocked_reason": self.blocked_reason,
        })
    }
}

pub const STATUS_BLOCKED_OCR: &str = "BlockedOnOcrConfig";

#[derive(Serialize, Deserialize, Default)]
struct Store {
    #[serde(default)]
    numbers: Vec<NumberRecord>,
    #[serde(default)]
    jobs: Vec<FaxJobRecord>,
    #[serde(default)]
    email_deliveries: Vec<FaxEmailDelivery>,
    #[serde(default)]
    archive: Vec<ArchiveRecord>,
    #[serde(default)]
    groups: Vec<ContactGroupRecord>,
    #[serde(default)]
    routing_rules: Vec<RoutingRuleRecord>,
    #[serde(default)]
    blocklist: Vec<BlocklistEntryRecord>,
    #[serde(default)]
    audit: Vec<AuditEntryRecord>,
    /// L-106 F-2 landing records (Mail inbox + Drive archive).
    #[serde(default)]
    landings: Vec<FaxLandingRecord>,
    /// L-106 F-8 alert records (receive + delivery_final).
    #[serde(default)]
    alerts: Vec<FaxAlertRecord>,
}

impl Store {
    fn registry(&self) -> NumberRegistry {
        let mut reg = NumberRegistry::new();
        for rec in &self.numbers {
            if let Some(n) = rec.to_number() {
                // Records were validated on insert; a duplicate here means
                // store corruption — skip rather than panic.
                let _ = reg.assign(n);
            }
        }
        reg
    }
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> PlatformError {
    // PlatformError carries status+message; the code rides in the message
    // prefix is avoided — handlers build typed responses directly instead.
    let _ = (status, code);
    PlatformError::new(status, message.into())
}

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn carrier_error_response(err: &CarrierError) -> Response {
    match err {
        CarrierError::DuplicateDid { .. } => {
            typed_response(409, "duplicate_did", &err.to_string())
        }
        CarrierError::NumberNotFound { .. } => {
            typed_response(404, "number_not_found", &err.to_string())
        }
        CarrierError::TenantMismatch { .. } => {
            typed_response(403, "tenant_mismatch", &err.to_string())
        }
        CarrierError::AttestationRefused { .. } => {
            typed_response(403, "attestation_refused", &err.to_string())
        }
        CarrierError::NoHealthyTrunk => {
            typed_response(503, "no_healthy_trunk", &err.to_string())
        }
        CarrierError::IllegalFaxTransition { .. } => {
            typed_response(409, "illegal_transition", &err.to_string())
        }
        CarrierError::IllegalMessageTransition { .. } => {
            typed_response(409, "illegal_transition", &err.to_string())
        }
        CarrierError::SeamNotConfigured { .. } => {
            typed_response(503, "seam_not_configured", &err.to_string())
        }
        CarrierError::LiveCallNotWired { .. } => {
            typed_response(503, "live_call_not_wired", &err.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// F-3 address parsing + F-5 tokenizing + query parsing
// ---------------------------------------------------------------------------

/// Parse a fax email address (F-3): `<number>@fax` on his domain, i.e.
/// the local part is the destination number and the domain is `fax` or
/// `fax.<domain>`. The number is normalized by stripping separators
/// (`-`, `.`, spaces, parentheses); a leading `+` is preserved. Returns
/// the dial string, or a reason the address is not a fax address.
pub fn parse_fax_email_address(addr: &str) -> Result<String, String> {
    let addr = addr.trim();
    let (local, domain) = addr
        .split_once('@')
        .ok_or_else(|| "address has no @".to_string())?;
    if local.is_empty() || domain.is_empty() || addr.matches('@').count() != 1 {
        return Err("address must be <number>@fax.<domain>".to_string());
    }
    let domain_ok = domain == "fax"
        || domain
            .strip_prefix("fax.")
            .map(|rest| !rest.is_empty() && !rest.contains(char::is_whitespace))
            .unwrap_or(false);
    if !domain_ok {
        return Err("domain is not the fax domain (fax.<domain>)".to_string());
    }
    let plus = local.starts_with('+');
    let digits: String = local
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    let stripped: String = local
        .chars()
        .filter(|c| !(c.is_ascii_digit() || "+-.() ".contains(*c)))
        .collect();
    if !stripped.is_empty() {
        return Err("number contains characters other than digits and separators".to_string());
    }
    if !(7..=15).contains(&digits.len()) {
        return Err("number must be 7 to 15 digits".to_string());
    }
    Ok(if plus { format!("+{digits}") } else { digits })
}

/// Normalize text into the archive's full-text token set (F-5):
/// lowercase alphanumeric tokens, deduplicated and sorted.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn url_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(request: &Request, key: &str) -> Option<String> {
    request.query.split('&').filter_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if url_decode(k) == key {
            Some(url_decode(v))
        } else {
            None
        }
    }).next()
}

/// The media class of a fax document/attachment type (F-1 upload
/// classes: PDF, image, office — plus plain text, which the F-3 body
/// path already carries). This is the ONE supported-type set for the
/// whole service: F-3 attachment gating and L-105 direct-send intake
/// both decide through it, so the two paths can never drift apart.
/// Anything else is refused typed — the renderer seam never sees a
/// type it did not agree to carry.
pub fn document_media_class(content_type: &str) -> Option<&'static str> {
    match content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "application/pdf" => Some("pdf"),
        "image/png" | "image/jpeg" | "image/tiff" => Some("image"),
        "text/plain" => Some("text"),
        "application/msword"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.ms-excel"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.ms-powerpoint"
        | "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            Some("office")
        }
        _ => None,
    }
}

/// Attachment types the fax body accepts (F-3 gating, now decided by
/// the shared [`document_media_class`] set — see its doc).
fn attachment_type_supported(content_type: &str) -> bool {
    document_media_class(content_type).is_some()
}

/// L-105 intake: validate one caller-supplied document and build its
/// persisted record. The decoded bytes are used only to compute
/// `byte_len` + `sha256` and are dropped with this call — the record
/// (hash + metadata + page accounting) is all the store ever holds.
fn intake_document(input: &FaxDocumentInput) -> Result<FaxDocument, Response> {
    if input.name.trim().is_empty() {
        return Err(typed_response(400, "bad_request", "each document needs a name"));
    }
    if input.pages == 0 {
        return Err(typed_response(
            400,
            "bad_request",
            "each document must declare at least 1 page",
        ));
    }
    let media_class = match document_media_class(&input.content_type) {
        Some(c) => c,
        None => {
            return Err(typed_response(
                422,
                "unsupported_document",
                &format!(
                    "document {} has unsupported content type {}",
                    input.name, input.content_type
                ),
            ))
        }
    };
    let bytes = base64_decode(&input.content_base64).map_err(|_| {
        typed_response(
            400,
            "invalid_document_encoding",
            &format!("document {} content_base64 is not valid base64", input.name),
        )
    })?;
    if bytes.is_empty() {
        return Err(typed_response(
            400,
            "bad_request",
            &format!("document {} carries no bytes", input.name),
        ));
    }
    Ok(FaxDocument {
        name: input.name.clone(),
        content_type: input
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        media_class: media_class.to_string(),
        byte_len: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        pages: input.pages,
        page_count_source: PAGE_COUNT_SOURCE_SUPPLIED.to_string(),
        render_state: RENDER_STATE_NOT_WIRED.to_string(),
        rendered_tiff: None,
    })
}

/// L-156 render application for one intake document: hand it to the
/// configured renderer and, ONLY on an adapter `Ok`, move the
/// document to its truthful rendered state — true page count
/// labeled `rendered`, the TIFF held in memory on the record.
/// `NotConfigured` (the default) and `UnsupportedMediaClass`
/// (PDF/image/office with any renderer) leave the document in its
/// exact pre-L-156 state. A real render failure is returned to the
/// caller as a typed refusal — a failed render is never dressed up
/// as either a render or a clean not-wired.
fn apply_render_to_document(
    adapter: &(dyn FaxRenderAdapter + Send + Sync),
    input: &FaxDocumentInput,
    doc: &mut FaxDocument,
) -> Result<(), Response> {
    // The intake step already validated this base64; decode again
    // here so the renderer sees the document's bytes as the record
    // carries them (intake itself keeps only hash + metadata).
    let bytes = base64_decode(&input.content_base64).map_err(|_| {
        typed_response(
            400,
            "invalid_document_encoding",
            &format!("document {} content_base64 is not valid base64", input.name),
        )
    })?;
    let text: Option<String> = if doc.media_class == "text" {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        None
    };
    let request = FaxRenderRequest {
        name: &doc.name,
        media_class: &doc.media_class,
        text: text.as_deref(),
        bytes: &bytes,
    };
    match adapter.render_document(&request) {
        Ok(artifact) => {
            doc.pages = artifact.pages;
            doc.page_count_source = PAGE_COUNT_SOURCE_RENDERED.to_string();
            doc.render_state = artifact.render_state.to_string();
            doc.rendered_tiff = Some(artifact.tiff_bytes);
            Ok(())
        }
        Err(FaxSeamError::NotConfigured { .. })
        | Err(FaxSeamError::UnsupportedMediaClass { .. }) => Ok(()),
        Err(e) => Err(typed_response(
            422,
            "render_failed",
            &format!("document {} could not be rendered: {e}", doc.name),
        )),
    }
}

// ---------------------------------------------------------------------------
// Send path — the adapter seam
// ---------------------------------------------------------------------------

/// One send attempt against the seam. Mutates `rec` to its post-attempt
/// state. `Delivered` is reachable only on an adapter `Ok` (a carrier
/// delivery confirmation); `SeamNotConfigured` parks the job at
/// `BlockedOnCarrierConfig` with core state `Failed`.
fn attempt_send(
    rec: &mut FaxJobRecord,
    adapter: &(dyn CarrierAdapter + Send + Sync),
    carrier: Carrier,
) {
    let mut job = rec.to_core();
    if let Err(e) = job.start_sending(carrier, FaxTransport::HttpsApi) {
        rec.last_error = Some(e.to_string());
        rec.status = "Failed".to_string();
        return;
    }
    match adapter.send_fax(&job) {
        Ok(()) => {
            // Carrier delivery confirmation (machine receipt, F-4/Q-39).
            let _ = job.mark_delivered();
            rec.apply_core(&job);
            rec.status = "Delivered".to_string();
            rec.last_error = None;
        }
        Err(CarrierError::SeamNotConfigured { .. }) => {
            let _ = job.mark_failed();
            rec.apply_core(&job);
            rec.status = STATUS_BLOCKED.to_string();
            rec.last_error = Some(
                "carrier adapter credential seam not configured; job blocked, not sent"
                    .to_string(),
            );
        }
        Err(e) => {
            let _ = job.mark_failed();
            rec.apply_core(&job);
            rec.status = "Failed".to_string();
            rec.last_error = Some(e.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Fax</title></head>
<body>
<h1>Interstitium Fax</h1>
<p>Digital fax: send, receive, cover pages and delivery confirmations.
An Interstitium Labs product. The PSTN fax leg is carried by a partner
gateway; a delivery confirmation proves a receiving machine accepted
the pages, never that a person read them.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct AssignNumberRequest {
    did: String,
    tenant: String,
    carrier: String,
    kind: String,
    #[serde(default)]
    assignee: Option<String>,
    #[serde(default)]
    fax_capable: Option<bool>,
    #[serde(default)]
    cnam: Option<String>,
    #[serde(default)]
    rate_center: Option<String>,
}

fn assign_number(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AssignNumberRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let carrier = match parse_carrier(&req.carrier) {
        Some(c) => c,
        None => return typed_response(400, "bad_carrier", "unknown carrier"),
    };
    let kind = match parse_kind(&req.kind) {
        Some(k) => k,
        None => return typed_response(400, "bad_kind", "kind must be Voice or Fax"),
    };
    let mut number = Number::new(req.did.clone(), req.tenant.clone(), carrier, kind);
    number.assignee_user_id = req.assignee.clone();
    if let Some(fc) = req.fax_capable {
        number.fax_capable = fc;
    }
    number.cnam = req.cnam.clone();
    number.rate_center = req.rate_center.clone();
    let record = NumberRecord::from_number(&number);
    let result = store.mutate(|s| {
        let mut reg = s.registry();
        reg.assign(number).map_err(|e| typed(409, "duplicate_did", e.to_string()))?;
        s.numbers.push(record.clone());
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, number_json(&record)),
        Err(_) => {
            // Recompute the precise typed error from the registry rules.
            let reg = store.read(|s| s.registry());
            if reg.resolve(&req.did).is_some() {
                carrier_error_response(&CarrierError::DuplicateDid { did: req.did.clone() })
            } else {
                typed_response(500, "internal", "assign failed")
            }
        }
    }
}

fn number_json(rec: &NumberRecord) -> Value {
    json!({
        "did": rec.did,
        "tenant_id": rec.tenant_id,
        "assignee_user_id": rec.assignee_user_id,
        "carrier": rec.carrier,
        "kind": rec.kind,
        "fax_capable": rec.fax_capable,
        "cnam": rec.cnam,
        "rate_center": rec.rate_center,
        "e911_status": rec.e911_status,
        "attestation_profile": rec.attestation_profile,
    })
}

/// Registry + attestation validation for a sending DID (typed refusals,
/// no fake sends) — shared by the API send path and F-3 email-to-fax.
fn validate_from_did(store: &Shared, tenant: &str, from_did: &str) -> Result<Carrier, Response> {
    let validation = store.read(|s| {
        let reg = s.registry();
        match reg.resolve(from_did) {
            None => {
                // Unknown DID: the refusal IS the attestation guard's.
                match attest(from_did, Carrier::Telnyx, &reg) {
                    Err(e) => Err(e),
                    Ok(_) => Err(CarrierError::NumberNotFound { did: from_did.to_string() }),
                }
            }
            Some(n) if n.tenant_id != tenant => {
                Err(CarrierError::TenantMismatch { did: from_did.to_string() })
            }
            Some(n) if !n.fax_capable => Err(CarrierError::NumberNotFound {
                did: format!("{} (not fax-capable)", from_did),
            }),
            Some(n) => attest(from_did, n.carrier, &reg).map(|_| n.carrier),
        }
    });
    match validation {
        Ok(c) => Ok(c),
        Err(CarrierError::NumberNotFound { did }) if did.contains("not fax-capable") => {
            Err(typed_response(
                422,
                "not_fax_capable",
                "the sending DID is in inventory but is not fax-capable",
            ))
        }
        Err(e) => Err(carrier_error_response(&e)),
    }
}

/// Build one outbound job record and run one send attempt against the
/// carrier seam. Shared by `POST /faxes` and F-3 email-to-fax so both
/// paths carry identical honesty: Delivered only on an adapter Ok.
#[allow(clippy::too_many_arguments)]
fn create_outbound_job(
    config: &FaxConfig,
    home_carrier: Carrier,
    tenant: String,
    from_did: String,
    to: String,
    pages: u32,
    cover: Option<CoverPage>,
    cover_page_text: Option<String>,
    source: &str,
    email_from: Option<String>,
    contact: Option<String>,
    attachments: Vec<FaxAttachment>,
) -> FaxJobRecord {
    create_outbound_job_ex(
        config, home_carrier, tenant, from_did, to, pages, cover, cover_page_text,
        source, email_from, contact, attachments, None, None, None, None, Vec::new(),
    )
}

/// [`create_outbound_job`] plus the L-48 F-1/F-8 fields. A future
/// `scheduled_at` parks the job at `Scheduled` with NO send attempted;
/// a due-or-absent schedule sends immediately through the seam.
#[allow(clippy::too_many_arguments)]
fn create_outbound_job_ex(
    config: &FaxConfig,
    home_carrier: Carrier,
    tenant: String,
    from_did: String,
    to: String,
    pages: u32,
    cover: Option<CoverPage>,
    cover_page_text: Option<String>,
    source: &str,
    email_from: Option<String>,
    contact: Option<String>,
    attachments: Vec<FaxAttachment>,
    scheduled_at: Option<i64>,
    retry_policy: Option<RetryPolicy>,
    batch_id: Option<String>,
    contact_group_id: Option<String>,
    documents: Vec<FaxDocument>,
) -> FaxJobRecord {
    let is_scheduled = matches!(scheduled_at, Some(at) if at > now_unix());
    let mut rec = FaxJobRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        direction: "outbound".to_string(),
        from: from_did,
        to,
        pages,
        core_state: "Queued".to_string(),
        status: if is_scheduled { STATUS_SCHEDULED.to_string() } else { "Queued".to_string() },
        transport: "HttpsApi".to_string(),
        carrier: None,
        attempts: 0,
        cover,
        cover_page_text,
        cover_render_state: None,
        cover_rendered_pages: None,
        cover_rendered_tiff: None,
        last_error: None,
        created_at: now_unix(),
        source: source.to_string(),
        email_from,
        contact,
        attachments,
        documents,
        scheduled_at,
        batch_id,
        contact_group_id,
        retry_policy: Some(retry_policy.unwrap_or_default().normalized()),
        next_attempt_at: None,
        failure_class: None,
        pages_sent: None,
        pages_total: None,
        resumes_job_id: None,
        remaining_pages: None,
        route: None,
        blocked_reason: None,
    };
    // L-156: cover-page text renders through the SAME renderer path
    // as a text document. On an adapter Ok the job carries the
    // truthful rendered state, the cover's true page count and the
    // in-memory TIFF; any seam stop (unconfigured, unsupported,
    // failed) leaves the cover honestly not-wired — the send itself
    // is never blocked by a cover render.
    if let Some(text) = rec.cover_page_text.clone() {
        let request = FaxRenderRequest {
            name: "cover-page",
            media_class: "text",
            text: Some(&text),
            bytes: text.as_bytes(),
        };
        match config.render_adapter.render_document(&request) {
            Ok(artifact) => {
                rec.cover_render_state = Some(artifact.render_state.to_string());
                rec.cover_rendered_pages = Some(artifact.pages);
                rec.cover_rendered_tiff = Some(artifact.tiff_bytes);
            }
            Err(_) => {
                rec.cover_render_state = Some(RENDER_STATE_NOT_WIRED.to_string());
            }
        }
    }
    if !is_scheduled {
        attempt_send(&mut rec, config.adapter.as_ref(), home_carrier);
    }
    rec
}

/// A batch member whose number is invalid: a job that failed typed,
/// created without any send attempt (F-1: that job fails, not the
/// batch, and never silently).
fn invalid_batch_job(
    tenant: String,
    from_did: String,
    to: String,
    pages: u32,
    batch_id: String,
    group_id: String,
) -> FaxJobRecord {
    FaxJobRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant,
        direction: "outbound".to_string(),
        from: from_did,
        to: to.clone(),
        pages,
        core_state: "Failed".to_string(),
        status: "Failed".to_string(),
        transport: "HttpsApi".to_string(),
        carrier: None,
        attempts: 0,
        cover: None,
        cover_page_text: None,
        cover_render_state: None,
        cover_rendered_pages: None,
        cover_rendered_tiff: None,
        last_error: Some(format!(
            "invalid_destination_number: {to} is not a valid fax destination number"
        )),
        created_at: now_unix(),
        source: "batch".to_string(),
        email_from: None,
        contact: None,
        attachments: Vec::new(),
        documents: Vec::new(),
        scheduled_at: None,
        batch_id: Some(batch_id),
        contact_group_id: Some(group_id),
        retry_policy: Some(RetryPolicy::default()),
        next_attempt_at: None,
        failure_class: Some("invalid_destination_number".to_string()),
        pages_sent: None,
        pages_total: None,
        resumes_job_id: None,
        remaining_pages: None,
        route: None,
        blocked_reason: None,
    }
}

#[derive(Deserialize)]
struct SubmitFaxRequest {
    from_did: String,
    to: String,
    /// Page count of the no-document send. Optional only when
    /// `documents` is non-empty (the merged total is then the sum of
    /// the document pages; an explicit value must agree with it).
    #[serde(default)]
    pages: Option<u32>,
    /// F-1 (L-105): documents to take in and merge into this one
    /// transmission. Absent/empty = the existing no-document send.
    #[serde(default)]
    documents: Vec<FaxDocumentInput>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    cover_note: Option<String>,
    #[serde(default)]
    cover: Option<CoverPage>,
    #[serde(default)]
    contact: Option<String>,
    /// F-1: unix time to send at; a future time parks the job Scheduled.
    #[serde(default)]
    scheduled_at: Option<i64>,
    /// F-8: retry policy as data; defaults when absent.
    #[serde(default)]
    retry_policy: Option<RetryPolicy>,
}

fn submit_fax(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: SubmitFaxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.to.trim().is_empty() {
        return typed_response(400, "bad_request", "a destination number is required");
    }
    // L-105 document intake, BEFORE any job exists: a typed refusal
    // here (unsupported type, bad encoding, empty name/bytes, zero
    // pages) creates NO job. Documents merge into ONE transmission:
    // the job's page count is the sum of the document pages.
    let mut documents: Vec<FaxDocument> = Vec::new();
    for input in &req.documents {
        match intake_document(input) {
            Ok(mut doc) => {
                // L-156: render through the configured seam. With
                // the default unconfigured adapter (or a media class
                // the renderer does not support) the document keeps
                // its exact pre-L-156 state; a rendered text document
                // carries its TRUE page count into the merge total
                // below. A real render failure refuses typed, no job.
                if let Err(resp) =
                    apply_render_to_document(config.render_adapter.as_ref(), input, &mut doc)
                {
                    return resp;
                }
                documents.push(doc);
            }
            Err(resp) => return resp,
        }
    }
    let pages: u32 = if documents.is_empty() {
        // Documented empty-list choice: an absent or empty `documents`
        // list falls back to the existing no-document send, which
        // still requires an explicit page count.
        match req.pages {
            Some(p) if p >= 1 => p,
            _ => return typed_response(400, "bad_request", "pages must be at least 1"),
        }
    } else {
        let total: u32 = documents.iter().fold(0u32, |acc, d| acc.saturating_add(d.pages));
        if let Some(p) = req.pages {
            if p != total {
                return typed_response(
                    400,
                    "pages_documents_mismatch",
                    &format!(
                        "pages ({p}) disagrees with the sum of the document pages ({total}); omit pages or make them agree"
                    ),
                );
            }
        }
        total
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());

    let home_carrier = match validate_from_did(store, &tenant, &req.from_did) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // Cover page: explicit cover wins; cover_note fills its message.
    let mut cover = req.cover.clone();
    if cover.is_none() && req.cover_note.is_some() {
        cover = Some(CoverPage {
            to: req.to.clone(),
            from: req.from_did.clone(),
            company: None,
            subject: None,
            message: req.cover_note.clone(),
        });
    } else if let Some(c) = cover.as_mut() {
        if c.message.is_none() {
            c.message = req.cover_note.clone();
        }
    }
    let cover_page_text = cover.as_ref().map(|c| c.render());

    let rec = create_outbound_job_ex(
        config,
        home_carrier,
        tenant.clone(),
        req.from_did.clone(),
        req.to.clone(),
        pages,
        cover,
        cover_page_text,
        "api",
        None,
        req.contact.clone(),
        Vec::new(),
        req.scheduled_at,
        req.retry_policy.clone(),
        None,
        None,
        documents,
    );
    // L-106 F-8: a Delivered send is a final delivery state — emit
    // its delivery_final alert synchronously, attempted against the
    // notification seam before persisting (the F-3 pattern).
    let alert_recipient = store.read(|s| {
        let reg = s.registry();
        let assignee = reg.resolve(&rec.from).and_then(|n| n.assignee_user_id.clone());
        sender_alert_recipient(assignee.as_deref(), rec.email_from.as_deref(), &rec.from)
    });
    let alert = delivery_alert_after_send(config, &rec, alert_recipient);
    let mut body = rec.json();
    if let Some(a) = &alert {
        body["delivery_alert"] = a.json();
    }
    let stored = rec.clone();
    let tenant_for_audit = tenant.clone();
    let result = store.mutate(|s| {
        s.jobs.push(stored);
        if let Some(a) = alert {
            s.alerts.push(a);
        }
        push_audit(s, &rec.id, &tenant_for_audit, &actor, "send", Some(format!("status={}", rec.status)));
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_fax(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    // A read is an auditable access (F-6): append, then return the job.
    let outcome = store.mutate(|s| {
        match s.jobs.iter().find(|j| j.id == id).cloned() {
            Some(job) => {
                push_audit(s, &job.id, &job.tenant_id.clone(), &actor, "read", None);
                Ok(Some(job.json()))
            }
            None => Ok(None),
        }
    });
    match outcome {
        Ok(Some(body)) => Response::json(200, body),
        _ => typed_response(404, "job_not_found", "fax job not found"),
    }
}

fn list_faxes(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    store.read(|s| {
        let jobs: Vec<Value> = s.jobs.iter().map(|j| j.json()).collect();
        Response::json(200, json!(jobs))
    })
}

fn retry_fax(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    // Legality is governed by the carrier-core state machine: only a
    // Failed job (incl. BlockedOnCarrierConfig, whose core state is
    // Failed) may retry via Failed -> Queued.
    let outcome = store.mutate(|s| {
        let idx = match s.jobs.iter().position(|j| j.id == id) {
            Some(i) => i,
            None => return Ok(Err(typed_response(404, "job_not_found", "fax job not found"))),
        };
        if s.jobs[idx].direction != "outbound" {
            return Ok(Err(typed_response(
                409,
                "illegal_transition",
                "inbound fax records cannot be retried",
            )));
        }
        let mut job = s.jobs[idx].to_core();
        if let Err(e) = job.retry() {
            return Ok(Err(carrier_error_response(&e)));
        }
        // Back to Queued; re-attempt the send on the DID's home carrier.
        let home = s
            .registry()
            .resolve(&s.jobs[idx].from)
            .map(|n| n.carrier)
            .unwrap_or(Carrier::Telnyx);
        s.jobs[idx].apply_core(&job);
        s.jobs[idx].status = "Queued".to_string();
        s.jobs[idx].next_attempt_at = None;
        let mut rec = s.jobs[idx].clone();
        attempt_send(&mut rec, config.adapter.as_ref(), home);
        let tenant_id = rec.tenant_id.clone();
        s.jobs[idx] = rec.clone();
        // L-106 F-8: a retry that delivers reaches a final state —
        // exactly one delivery_final alert per fax (guard inside).
        if rec.status == "Delivered" {
            push_delivery_alert_if_new(s, config, &rec);
        }
        let mut body = rec.json();
        if let Some(a) = s.alerts.iter().find(|a| a.fax_id == rec.id && a.kind == ALERT_KIND_DELIVERY_FINAL) {
            body["delivery_alert"] = a.json();
        }
        push_audit(s, id, &tenant_id, &actor, "retry", None);
        Ok(Ok(body))
    });
    match outcome {
        Ok(Ok(body)) => Response::json(200, body),
        Ok(Err(resp)) => resp,
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct InboundFaxRequest {
    /// Receiving DID (ours).
    to: String,
    /// Caller ID of the sending machine.
    from: String,
    pages: u32,
    #[serde(default)]
    tenant: Option<String>,
    /// F-3: deliver this received fax to this email address as an
    /// attachment, with the sender's number identified.
    #[serde(default)]
    notify_email: Option<String>,
    #[serde(default)]
    contact: Option<String>,
}

fn inbound_fax(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: InboundFaxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.pages == 0 {
        return typed_response(400, "bad_request", "pages must be at least 1");
    }
    if let Some(email) = &req.notify_email {
        if !email.contains('@') || email.trim().is_empty() {
            return typed_response(400, "bad_email", "notify_email is not an email address");
        }
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let validation = store.read(|s| {
        let reg = s.registry();
        match reg.resolve(&req.to) {
            None => Err(CarrierError::NumberNotFound { did: req.to.clone() }),
            Some(n) if n.tenant_id != tenant => {
                Err(CarrierError::TenantMismatch { did: req.to.clone() })
            }
            Some(n) if !n.fax_capable => Err(CarrierError::NumberNotFound {
                did: format!("{} (not fax-capable)", req.to),
            }),
            Some(_) => Ok(()),
        }
    });
    match validation {
        Ok(()) => {}
        Err(CarrierError::NumberNotFound { did }) if did.contains("not fax-capable") => {
            return typed_response(
                422,
                "not_fax_capable",
                "the receiving DID is in inventory but is not fax-capable",
            );
        }
        Err(e) => return carrier_error_response(&e),
    }
    // F-7: blocklist first — a blocked sender is recorded Blocked and
    // never routed or email-delivered. Then per-number routing.
    let (blocked, route, assignee) = store.read(|s| {
        let blocked = s
            .blocklist
            .iter()
            .find(|b| {
                b.tenant_id == tenant
                    && b.sender == req.from
                    && (b.did.is_none() || b.did.as_deref() == Some(req.to.as_str()))
            })
            .cloned();
        let route = s
            .routing_rules
            .iter()
            .find(|r| r.tenant_id == tenant && r.did == req.to)
            .map(|r| RouteResolution { kind: r.route_kind.clone(), target: r.route_target.clone() });
        let assignee = s
            .registry()
            .resolve(&req.to)
            .and_then(|n| n.assignee_user_id.clone());
        (blocked, route, assignee)
    });
    let is_blocked = blocked.is_some();
    let blocked_reason = blocked.as_ref().map(|b| {
        b.reason.clone().unwrap_or_else(|| "sender_blocked".to_string())
    });
    let mut rec = FaxJobRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: tenant.clone(),
        direction: "inbound".to_string(),
        from: req.from.clone(),
        to: req.to.clone(),
        pages: req.pages,
        core_state: "Queued".to_string(),
        status: if is_blocked {
            STATUS_BLOCKED_SENDER.to_string()
        } else {
            STATUS_RECEIVED.to_string()
        },
        transport: "HttpsApi".to_string(),
        carrier: None,
        attempts: 0,
        cover: None,
        cover_page_text: None,
        cover_render_state: None,
        cover_rendered_pages: None,
        cover_rendered_tiff: None,
        last_error: None,
        created_at: now_unix(),
        source: "api".to_string(),
        email_from: None,
        contact: req.contact.clone(),
        attachments: Vec::new(),
        documents: Vec::new(),
        scheduled_at: None,
        batch_id: None,
        contact_group_id: None,
        retry_policy: None,
        next_attempt_at: None,
        failure_class: None,
        pages_sent: None,
        pages_total: None,
        resumes_job_id: None,
        remaining_pages: None,
        route: if is_blocked { None } else { route },
        blocked_reason: blocked_reason.clone(),
    };
    if is_blocked {
        rec.last_error = Some(format!("sender_blocked: {}", blocked_reason.clone().unwrap_or_default()));
    }
    // F-3 fax-to-email: build the delivery record now; it is attempted
    // against the mail seam inside the same mutation, so the stored
    // record and the response can never disagree about its status.
    // A blocked fax gets NO delivery — it is never delivered to a route.
    let mut delivery = if is_blocked {
        None
    } else {
        req.notify_email.as_ref().map(|email| build_fax_email_delivery(&rec, email))
    };
    if let Some(d) = delivery.as_mut() {
        attempt_email_delivery(d, config.mail_adapter.as_ref());
    }
    let delivery_json = delivery.as_ref().map(|d| d.json());
    // L-106 F-2 landing + F-8 receive alert: a non-blocked inbound
    // creates both landing records and one receive alert, attempted
    // against their seams now (same pattern as the F-3 delivery
    // above, so stored records and the response agree). Blocked
    // seams never block the receive. A BLOCKED fax gets NONE of
    // these — never landed, never alerted to a routed user.
    let destination_owner =
        landing_destination(rec.route.as_ref(), assignee.as_deref(), &rec.to);
    let mut landings: Vec<FaxLandingRecord> = if is_blocked {
        Vec::new()
    } else {
        build_landings(&rec, &destination_owner)
    };
    for landing in landings.iter_mut() {
        if landing.kind == LANDING_KIND_MAIL_INBOX {
            attempt_mail_landing(landing, config.mail_adapter.as_ref());
        } else {
            attempt_drive_landing(landing, config.drive_adapter.as_ref());
        }
    }
    let mut receive_alert = if is_blocked {
        None
    } else {
        let mut a = build_receive_alert(&rec, destination_owner.clone());
        attempt_alert(&mut a, config.notification_adapter.as_ref());
        Some(a)
    };
    let mut body = rec.json();
    if let Some(dj) = &delivery_json {
        body["email_delivery"] = dj.clone();
    }
    if !landings.is_empty() {
        body["landings"] = json!(landings.iter().map(|l| l.json()).collect::<Vec<Value>>());
    }
    if let Some(a) = &receive_alert {
        body["receive_alert"] = a.json();
    }
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.jobs.push(stored);
        if let Some(d) = delivery {
            s.email_deliveries.push(d);
        }
        s.landings.extend(landings);
        if let Some(a) = receive_alert.take() {
            s.alerts.push(a);
        }
        if is_blocked {
            // Visible in the archive with its reason (F-7), and audited
            // as a block action (F-6).
            s.archive.push(ArchiveRecord {
                fax_id: rec.id.clone(),
                tenant_id: rec.tenant_id.clone(),
                direction: rec.direction.clone(),
                from: rec.from.clone(),
                to: rec.to.clone(),
                contact: rec.contact.clone(),
                fax_created_at: rec.created_at,
                archived_at: now_unix(),
                pages: rec.pages,
                text_source: "none".to_string(),
                ocr_status: STATUS_BLOCKED_SENDER.to_string(),
                ocr_engine: None,
                extracted_text: None,
                tokens: Vec::new(),
                document_ref: None,
                retention_policy: None,
                retain_until: None,
                blocked_reason: blocked_reason.clone(),
            });
            push_audit(
                s,
                &rec.id,
                &tenant,
                &actor,
                "block",
                Some(blocked_reason.clone().unwrap_or_else(|| "sender_blocked".to_string())),
            );
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Build the F-3 fax-to-email delivery for one inbound job. Subject and
/// body identify the sender's number (F-3); the attachment descriptor is
/// the received fax as a PDF (the object itself lives in the document
/// store — this service records the descriptor, it holds no PDF bytes).
fn build_fax_email_delivery(job: &FaxJobRecord, to_email: &str) -> FaxEmailDelivery {
    FaxEmailDelivery {
        id: Uuid::new_v4().to_string(),
        fax_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        to_email: to_email.to_string(),
        from_number: job.from.clone(),
        to_number: job.to.clone(),
        subject: format!("Fax received from {}", job.from),
        body: format!(
            "A fax was received from {} on {} ({} page(s), fax id {}). The fax is attached as a PDF. Delivery of this email does not prove any person read the fax.",
            job.from, job.to, job.pages, job.id
        ),
        attachment_filename: format!("fax-{}.pdf", job.id),
        attachment_content_type: "application/pdf".to_string(),
        pages: job.pages,
        status: "Queued".to_string(),
        mail_adapter: None,
        last_error: None,
        created_at: now_unix(),
    }
}

/// One delivery attempt against the mail seam. `Emailed` is reachable
/// only on an adapter `Ok`; the unconfigured seam parks the delivery at
/// `BlockedOnMailConfig` — the email was NOT sent.
fn attempt_email_delivery(
    delivery: &mut FaxEmailDelivery,
    adapter: &(dyn FaxMailAdapter + Send + Sync),
) {
    match adapter.send_fax_email(delivery) {
        Ok(()) => {
            delivery.status = STATUS_EMAILED.to_string();
            delivery.mail_adapter = Some(adapter.name().to_string());
            delivery.last_error = None;
        }
        Err(FaxSeamError::NotConfigured { .. }) => {
            delivery.status = STATUS_BLOCKED_MAIL.to_string();
            delivery.last_error = Some(
                "mail (Stalwart/SMTP) seam not configured; email not sent".to_string(),
            );
        }
        Err(e) => {
            delivery.status = "Failed".to_string();
            delivery.last_error = Some(e.to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// F-3 handlers — email-to-fax ingress + fax-to-email (re)send / list
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EmailToFaxRequest {
    /// The mail's sender (the hook has already authenticated the mail
    /// session upstream; this endpoint's Bearer auth is the hook's).
    from_email: String,
    /// The address the mail was sent to: `<number>@fax.<domain>`.
    to_address: String,
    /// Our fax DID the mail sends from (registry-validated as usual).
    from_did: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    cover_note: Option<String>,
    #[serde(default)]
    contact: Option<String>,
    #[serde(default)]
    attachments: Vec<FaxAttachment>,
}

fn email_to_fax(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EmailToFaxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if !req.from_email.contains('@') || req.from_email.trim().is_empty() {
        return typed_response(400, "bad_email", "from_email is not an email address");
    }
    let dest = match parse_fax_email_address(&req.to_address) {
        Ok(d) => d,
        Err(reason) => {
            return typed_response(
                400,
                "bad_fax_address",
                &format!("to_address is not a fax address: {reason}"),
            )
        }
    };
    // Attachments become the fax body: their declared page counts sum
    // to the transmission's pages. A body-only mail is one text page.
    let mut pages: u32 = 0;
    for att in &req.attachments {
        if att.pages == 0 {
            return typed_response(
                400,
                "bad_request",
                "each attachment must declare at least 1 page",
            );
        }
        if !attachment_type_supported(&att.content_type) {
            return typed_response(
                422,
                "unsupported_attachment",
                &format!(
                    "attachment {} has unsupported content type {}",
                    att.filename, att.content_type
                ),
            );
        }
        pages = pages.saturating_add(att.pages);
    }
    if pages == 0 {
        match &req.body {
            Some(b) if !b.trim().is_empty() => pages = 1,
            _ => {
                return typed_response(
                    400,
                    "no_fax_body",
                    "the email carries no attachments and no body: there is nothing to fax",
                )
            }
        }
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let home_carrier = match validate_from_did(store, &tenant, &req.from_did) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // The subject line becomes the cover subject when a cover is made;
    // an explicit cover_note fills the cover message.
    let cover = req.cover_note.as_ref().map(|note| CoverPage {
        to: dest.clone(),
        from: req.from_did.clone(),
        company: None,
        subject: req.subject.clone(),
        message: Some(note.clone()),
    });
    let cover_page_text = cover.as_ref().map(|c| c.render());
    let rec = create_outbound_job(
        config,
        home_carrier,
        tenant,
        req.from_did.clone(),
        dest,
        pages,
        cover,
        cover_page_text,
        "email",
        Some(req.from_email.clone()),
        req.contact.clone(),
        req.attachments.clone(),
    );
    // L-106 F-8: same final-state alert as the API send path.
    let alert_recipient = store.read(|s| {
        let reg = s.registry();
        let assignee = reg.resolve(&rec.from).and_then(|n| n.assignee_user_id.clone());
        sender_alert_recipient(assignee.as_deref(), rec.email_from.as_deref(), &rec.from)
    });
    let alert = delivery_alert_after_send(config, &rec, alert_recipient);
    let mut body = rec.json();
    if let Some(a) = &alert {
        body["delivery_alert"] = a.json();
    }
    let stored = rec.clone();
    let result = store.mutate(|s| {
        s.jobs.push(stored);
        if let Some(a) = alert {
            s.alerts.push(a);
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct FaxToEmailRequest {
    to_email: String,
}

fn fax_to_email(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: FaxToEmailRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if !req.to_email.contains('@') || req.to_email.trim().is_empty() {
        return typed_response(400, "bad_email", "to_email is not an email address");
    }
    let outcome = store.mutate(|s| {
        let job = match s.jobs.iter().find(|j| j.id == id) {
            Some(j) => j.clone(),
            None => {
                return Ok(Err(typed_response(404, "job_not_found", "fax job not found")))
            }
        };
        if job.direction != "inbound" {
            return Ok(Err(typed_response(
                409,
                "wrong_direction",
                "fax-to-email delivers received faxes; this job is outbound",
            )));
        }
        let mut delivery = build_fax_email_delivery(&job, &req.to_email);
        attempt_email_delivery(&mut delivery, config.mail_adapter.as_ref());
        let body = delivery.json();
        s.email_deliveries.push(delivery);
        Ok(Ok(body))
    });
    match outcome {
        Ok(Ok(body)) => Response::json(201, body),
        Ok(Err(resp)) => resp,
        Err(e) => Response::from_error(&e),
    }
}

fn list_email_deliveries(
    store: &Shared,
    config: &FaxConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    store.read(|s| {
        if !s.jobs.iter().any(|j| j.id == id) {
            return typed_response(404, "job_not_found", "fax job not found");
        }
        let deliveries: Vec<Value> = s
            .email_deliveries
            .iter()
            .filter(|d| d.fax_id == id)
            .map(|d| d.json())
            .collect();
        Response::json(200, json!(deliveries))
    })
}

/// L-106 F-2: list one fax's landing records (Mail inbox + Drive
/// archive). A blocked fax's list is empty — it was never landed.
fn list_landings(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    store.read(|s| {
        if !s.jobs.iter().any(|j| j.id == id) {
            return typed_response(404, "job_not_found", "fax job not found");
        }
        let landings: Vec<Value> = s
            .landings
            .iter()
            .filter(|l| l.fax_id == id)
            .map(|l| l.json())
            .collect();
        Response::json(200, json!(landings))
    })
}

/// L-106 F-8: list one fax's alert records (receive +
/// delivery_final).
fn list_alerts(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    store.read(|s| {
        if !s.jobs.iter().any(|j| j.id == id) {
            return typed_response(404, "job_not_found", "fax job not found");
        }
        let alerts: Vec<Value> = s
            .alerts
            .iter()
            .filter(|a| a.fax_id == id)
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(alerts))
    })
}

// ---------------------------------------------------------------------------
// F-5 handlers — archive ingest, search, retention, export
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ArchiveFaxRequest {
    #[serde(default)]
    contact: Option<String>,
    /// Text the caller already holds for this fax's document (hook /
    /// adapter extraction). Indexed as supplied text, never as OCR.
    #[serde(default)]
    document_text: Option<String>,
    /// Stored-object reference (Garage key in a deployment), recorded
    /// only; handed to the OCR seam, never fetched by this service.
    #[serde(default)]
    document_ref: Option<String>,
    #[serde(default)]
    retention_policy: Option<String>,
    #[serde(default)]
    retain_until: Option<i64>,
}

fn archive_fax(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ArchiveFaxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let job = store.read(|s| s.jobs.iter().find(|j| j.id == id).cloned());
    let job = match job {
        Some(j) => j,
        None => return typed_response(404, "job_not_found", "fax job not found"),
    };
    let already = store.read(|s| s.archive.iter().any(|a| a.fax_id == id));
    if already {
        return typed_response(
            409,
            "already_archived",
            "this fax already has an archive entry",
        );
    }
    // Text resolution, honestly sourced: supplied text wins and is
    // labeled supplied; otherwise the OCR seam decides — unconfigured
    // means a metadata-only entry, not an invented extraction.
    let supplied: Option<String> = req
        .document_text
        .clone()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            let texts: Vec<&str> = job
                .attachments
                .iter()
                .filter_map(|a| a.document_text.as_deref())
                .filter(|t| !t.trim().is_empty())
                .collect();
            if texts.is_empty() {
                None
            } else {
                Some(texts.join("\n"))
            }
        });
    let (text_source, ocr_status, ocr_engine, extracted_text) = match supplied {
        Some(text) => ("supplied_text".to_string(), "Indexed".to_string(), None, Some(text)),
        None => match config
            .ocr_adapter
            .extract_text(&job, req.document_ref.as_deref())
        {
            Ok(text) if !text.trim().is_empty() => (
                "ocr".to_string(),
                "Indexed".to_string(),
                Some(config.ocr_adapter.name().to_string()),
                Some(text),
            ),
            Ok(_) => (
                "none".to_string(),
                "OcrFailed".to_string(),
                Some(config.ocr_adapter.name().to_string()),
                None,
            ),
            Err(FaxSeamError::NotConfigured { .. }) => (
                "none".to_string(),
                STATUS_BLOCKED_OCR.to_string(),
                None,
                None,
            ),
            Err(_) => (
                "none".to_string(),
                "OcrFailed".to_string(),
                Some(config.ocr_adapter.name().to_string()),
                None,
            ),
        },
    };
    let tokens = extracted_text.as_deref().map(tokenize).unwrap_or_default();
    let entry = ArchiveRecord {
        fax_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        direction: job.direction.clone(),
        from: job.from.clone(),
        to: job.to.clone(),
        contact: req.contact.clone().or_else(|| job.contact.clone()),
        fax_created_at: job.created_at,
        archived_at: now_unix(),
        pages: job.pages,
        text_source,
        ocr_status,
        ocr_engine,
        extracted_text,
        tokens,
        document_ref: req.document_ref.clone(),
        retention_policy: req.retention_policy.clone(),
        retain_until: req.retain_until,
        blocked_reason: job.blocked_reason.clone(),
    };
    let body = entry.json();
    let result = store.mutate(|s| {
        s.archive.push(entry);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn search_archive(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let q = query_param(request, "q");
    let number = query_param(request, "number");
    let contact = query_param(request, "contact");
    let direction = query_param(request, "direction");
    let mut date_from: Option<i64> = None;
    let mut date_to: Option<i64> = None;
    for (key, slot) in [("date_from", &mut date_from), ("date_to", &mut date_to)] {
        if let Some(raw) = query_param(request, key) {
            match raw.parse::<i64>() {
                Ok(v) => *slot = Some(v),
                Err(_) => {
                    return typed_response(
                        400,
                        "bad_date",
                        &format!("{key} must be a unix timestamp"),
                    )
                }
            }
        }
    }
    let q_tokens: Vec<String> = q.as_deref().map(tokenize).unwrap_or_default();
    let number_digits: Option<String> = number
        .as_ref()
        .map(|n| n.chars().filter(|c| c.is_ascii_digit()).collect());
    store.read(|s| {
        let hits: Vec<Value> = s
            .archive
            .iter()
            .filter(|a| {
                if !q_tokens.is_empty() {
                    // Content search: every query token must be indexed.
                    // Metadata-only (BlockedOnOcrConfig) entries hold no
                    // tokens and therefore can never match — by design.
                    if !q_tokens.iter().all(|t| a.tokens.iter().any(|x| x == t)) {
                        return false;
                    }
                }
                if let Some(digits) = &number_digits {
                    if !digits.is_empty() {
                        let from_d: String =
                            a.from.chars().filter(|c| c.is_ascii_digit()).collect();
                        let to_d: String =
                            a.to.chars().filter(|c| c.is_ascii_digit()).collect();
                        if !from_d.contains(digits.as_str())
                            && !to_d.contains(digits.as_str())
                        {
                            return false;
                        }
                    }
                }
                if let Some(c) = &contact {
                    match &a.contact {
                        Some(ac) if ac.to_lowercase().contains(&c.to_lowercase()) => {}
                        _ => return false,
                    }
                }
                if let Some(df) = date_from {
                    if a.fax_created_at < df {
                        return false;
                    }
                }
                if let Some(dt) = date_to {
                    if a.fax_created_at > dt {
                        return false;
                    }
                }
                if let Some(d) = &direction {
                    if &a.direction != d {
                        return false;
                    }
                }
                true
            })
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(hits))
    })
}

#[derive(Deserialize)]
struct RetentionRequest {
    #[serde(default)]
    retention_policy: Option<String>,
    #[serde(default)]
    retain_until: Option<i64>,
}

fn set_retention(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RetentionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let outcome = store.mutate(|s| {
        match s.archive.iter_mut().find(|a| a.fax_id == id) {
            Some(entry) => {
                entry.retention_policy = req.retention_policy.clone();
                entry.retain_until = req.retain_until;
                Ok(entry.json())
            }
            None => Err(typed(404, "not_archived", "fax has no archive entry")),
        }
    });
    match outcome {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize, Default)]
struct PurgeRequest {
    #[serde(default)]
    now: Option<i64>,
}

fn purge_expired(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PurgeRequest = if request.body.is_empty() {
        PurgeRequest::default()
    } else {
        match request.json_body() {
            Ok(r) => r,
            Err(e) => return Response::from_error(&e),
        }
    };
    let now = req.now.unwrap_or_else(now_unix);
    let outcome = store.mutate(|s| {
        let before = s.archive.len();
        let mut purged_ids: Vec<String> = Vec::new();
        s.archive.retain(|a| match a.retain_until {
            Some(until) if until < now => {
                purged_ids.push(a.fax_id.clone());
                false
            }
            _ => true,
        });
        Ok(json!({
            "purged": before - s.archive.len(),
            "purged_fax_ids": purged_ids,
            "now": now,
        }))
    });
    match outcome {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn export_archive(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    // An export is an auditable access (F-6), recorded when the fax exists.
    let _ = store.mutate(|s| {
        if let Some(job) = s.jobs.iter().find(|j| j.id == id).cloned() {
            push_audit(s, &job.id, &job.tenant_id.clone(), &actor, "export", None);
        }
        Ok(())
    });
    let format = query_param(request, "format").unwrap_or_else(|| "original".to_string());
    let entry = store.read(|s| s.archive.iter().find(|a| a.fax_id == id).cloned());
    let entry = match entry {
        Some(e) => e,
        None => {
            return typed_response(
                404,
                "not_archived",
                "fax has no archive entry to export",
            )
        }
    };
    match format.as_str() {
        "original" => match &entry.extracted_text {
            Some(text) => Response::json(
                200,
                json!({
                    "fax_id": entry.fax_id,
                    "format": "original",
                    "content_kind": "text",
                    "text_source": entry.text_source,
                    "extracted_text": text,
                    "document_ref": entry.document_ref,
                }),
            ),
            None => typed_response(
                503,
                "blocked_on_document_store",
                "the original document object is not held by this service; fetching it requires the Garage object-store seam, which is not wired",
            ),
        },
        "pdf" => typed_response(
            503,
            "blocked_on_document_store",
            "PDF export requires the stored fax object (Garage object-store seam) and a document renderer; neither is wired in this service, and no PDF bytes are held here",
        ),
        other => typed_response(
            400,
            "bad_format",
            &format!("unknown export format {other} (use original or pdf)"),
        ),
    }
}

// ---------------------------------------------------------------------------
// L-48 handlers — F-1 groups/batch/scheduled release, F-8 gateway events
// + resume, F-7 routing + blocklist, F-6 audit read
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
    members: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn create_group(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateGroupRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a group name is required");
    }
    if req.members.is_empty() {
        return typed_response(400, "bad_request", "a group needs at least one member number");
    }
    let rec = ContactGroupRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string()),
        name: req.name.clone(),
        members: req.members.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        s.groups.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_groups(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = query_param(request, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string());
    store.read(|s| {
        let groups: Vec<Value> = s
            .groups
            .iter()
            .filter(|g| g.tenant_id == tenant)
            .map(|g| g.json())
            .collect();
        Response::json(200, json!(groups))
    })
}

fn delete_group(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let outcome = store.mutate(|s| {
        let before = s.groups.len();
        s.groups.retain(|g| g.id != id);
        Ok(before - s.groups.len())
    });
    match outcome {
        Ok(1) => Response::json(200, json!({ "deleted": id })),
        Ok(_) => typed_response(404, "group_not_found", "contact group not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct BatchSendRequest {
    from_did: String,
    group_id: String,
    pages: u32,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    cover_note: Option<String>,
    #[serde(default)]
    scheduled_at: Option<i64>,
    #[serde(default)]
    retry_policy: Option<RetryPolicy>,
}

fn batch_send(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: BatchSendRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.pages == 0 {
        return typed_response(400, "bad_request", "pages must be at least 1");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let group = store.read(|s| {
        s.groups
            .iter()
            .find(|g| g.id == req.group_id && g.tenant_id == tenant)
            .cloned()
    });
    let group = match group {
        Some(g) => g,
        None => return typed_response(404, "group_not_found", "contact group not found"),
    };
    let home_carrier = match validate_from_did(store, &tenant, &req.from_did) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // Build every job first, then persist them in ONE mutation: the
    // batch is created atomically, one job per recipient.
    let batch_id = Uuid::new_v4().to_string();
    let mut jobs: Vec<FaxJobRecord> = Vec::new();
    for member in &group.members {
        if valid_destination_number(member) {
            let cover = req.cover_note.as_ref().map(|note| CoverPage {
                to: member.clone(),
                from: req.from_did.clone(),
                company: None,
                subject: None,
                message: Some(note.clone()),
            });
            let cover_page_text = cover.as_ref().map(|c| c.render());
            jobs.push(create_outbound_job_ex(
                config,
                home_carrier,
                tenant.clone(),
                req.from_did.clone(),
                member.clone(),
                req.pages,
                cover,
                cover_page_text,
                "batch",
                None,
                Some(group.name.clone()),
                Vec::new(),
                req.scheduled_at,
                req.retry_policy.clone(),
                Some(batch_id.clone()),
                Some(group.id.clone()),
                Vec::new(),
            ));
        } else {
            jobs.push(invalid_batch_job(
                tenant.clone(),
                req.from_did.clone(),
                member.clone(),
                req.pages,
                batch_id.clone(),
                group.id.clone(),
            ));
        }
    }
    let failed = jobs.iter().filter(|j| j.status == "Failed").count();
    // L-106 F-8: each Delivered batch job is a final delivery state
    // (an invalid-number job never entered the send path and emits
    // no delivery alert).
    let batch_alert_recipient = store.read(|s| {
        let reg = s.registry();
        let assignee = reg.resolve(&req.from_did).and_then(|n| n.assignee_user_id.clone());
        sender_alert_recipient(assignee.as_deref(), None, &req.from_did)
    });
    let alerts: Vec<FaxAlertRecord> = jobs
        .iter()
        .filter_map(|j| delivery_alert_after_send(config, j, batch_alert_recipient.clone()))
        .collect();
    let job_jsons: Vec<Value> = jobs.iter().map(|j| j.json()).collect();
    let stored = jobs.clone();
    let result = store.mutate(|s| {
        for job in &stored {
            push_audit(s, &job.id, &tenant, &actor, "send", Some(format!("batch_id={batch_id}")));
        }
        s.jobs.extend(stored);
        s.alerts.extend(alerts);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            201,
            json!({
                "batch_id": batch_id,
                "group_id": group.id,
                "created": job_jsons.len(),
                "failed": failed,
                "jobs": job_jsons,
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize, Default)]
struct ReleaseRequest {
    #[serde(default)]
    now: Option<i64>,
}

fn release_scheduled(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: ReleaseRequest = if request.body.is_empty() {
        ReleaseRequest::default()
    } else {
        match request.json_body() {
            Ok(r) => r,
            Err(e) => return Response::from_error(&e),
        }
    };
    let now = req.now.unwrap_or_else(now_unix);
    let outcome = store.mutate(|s| {
        let due_ids: Vec<String> = s
            .jobs
            .iter()
            .filter(|j| job_is_due(j.scheduled_at, &j.status, now))
            .map(|j| j.id.clone())
            .collect();
        let mut released: Vec<Value> = Vec::new();
        for id in &due_ids {
            let idx = s.jobs.iter().position(|j| &j.id == id).unwrap();
            let home = s
                .registry()
                .resolve(&s.jobs[idx].from)
                .map(|n| n.carrier)
                .unwrap_or(Carrier::Telnyx);
            let mut rec = s.jobs[idx].clone();
            rec.status = "Queued".to_string();
            attempt_send(&mut rec, config.adapter.as_ref(), home);
            let tenant_id = rec.tenant_id.clone();
            let is_delivered = rec.status == "Delivered";
            s.jobs[idx] = rec.clone();
            // L-106 F-8: a scheduled release that delivers is final.
            if is_delivered {
                push_delivery_alert_if_new(s, config, &rec);
            }
            released.push(rec.json());
            push_audit(s, id, &tenant_id, &actor, "send", Some("scheduled_release".to_string()));
        }
        Ok(json!({ "now": now, "released": released.len(), "jobs": released }))
    });
    match outcome {
        Ok(body) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct GatewayEventRequest {
    /// "sending" | "confirming" | "delivered" | "failed" | "progress"
    status: String,
    #[serde(default)]
    pages_sent: Option<u32>,
    #[serde(default)]
    pages_total: Option<u32>,
    #[serde(default)]
    failure_class: Option<String>,
    /// Event time; defaults to now. Tests pass it for pure backoff.
    #[serde(default)]
    at: Option<i64>,
}

fn gateway_event(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: GatewayEventRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = req.at.unwrap_or_else(now_unix);
    let outcome = store.mutate(|s| {
        let idx = match s.jobs.iter().position(|j| j.id == id) {
            Some(i) => i,
            None => return Ok(Err(typed_response(404, "job_not_found", "fax job not found"))),
        };
        if s.jobs[idx].direction != "outbound" {
            return Ok(Err(typed_response(
                409, "wrong_direction", "gateway events apply to outbound faxes",
            )));
        }
        if s.jobs[idx].status == "Delivered" {
            return Ok(Err(typed_response(
                409, "illegal_transition", "a delivered fax accepts no further gateway events",
            )));
        }
        let total = req.pages_total.or(s.jobs[idx].pages_total).unwrap_or(s.jobs[idx].pages);
        let sent = req.pages_sent.or(s.jobs[idx].pages_sent);
        if let Some(sent_v) = sent {
            s.jobs[idx].pages_sent = Some(sent_v);
        }
        s.jobs[idx].pages_total = Some(total);
        let policy = s.jobs[idx].retry_policy.clone().unwrap_or_default();
        // L-106 F-8: set only by transitions that reach a FINAL
        // delivery state (Delivered, or terminal Failed incl.
        // partials and retry-exhausted); sending / confirming /
        // retry-scheduled transitions leave it false and alert-free.
        let mut is_final = false;
        match req.status.as_str() {
            "sending" | "progress" => {
                s.jobs[idx].core_state = "Sending".to_string();
                s.jobs[idx].status = "Sending".to_string();
            }
            "confirming" => {
                s.jobs[idx].core_state = "Sending".to_string();
                s.jobs[idx].status = STATUS_CONFIRMING.to_string();
            }
            "delivered" => {
                is_final = true;
                let sent_v = sent.unwrap_or(total);
                s.jobs[idx].pages_sent = Some(sent_v);
                if sent_v < total {
                    // F-8 rule, exactly: a partial transmission at a
                    // terminal report is a FAILURE with a resume path,
                    // never a success.
                    s.jobs[idx].core_state = "Failed".to_string();
                    s.jobs[idx].status = "Failed".to_string();
                    s.jobs[idx].failure_class = Some("partial_transmission".to_string());
                    s.jobs[idx].remaining_pages = Some(total - sent_v);
                    s.jobs[idx].last_error = Some(format!(
                        "partial_transmission: {sent_v} of {total} pages transmitted; resume path available"
                    ));
                    s.jobs[idx].next_attempt_at = None;
                } else {
                    s.jobs[idx].core_state = "Delivered".to_string();
                    s.jobs[idx].status = "Delivered".to_string();
                    s.jobs[idx].last_error = None;
                    s.jobs[idx].next_attempt_at = None;
                }
            }
            "failed" => {
                let class = req
                    .failure_class
                    .clone()
                    .unwrap_or_else(|| "gateway_failure".to_string());
                s.jobs[idx].failure_class = Some(class.clone());
                s.jobs[idx].core_state = "Failed".to_string();
                let sent_v = sent.unwrap_or(0);
                if class.trim().to_ascii_lowercase().replace('-', "_") == "partial_transmission"
                    || (sent_v > 0 && sent_v < total && req.pages_sent.is_some())
                {
                    is_final = true;
                    s.jobs[idx].failure_class = Some("partial_transmission".to_string());
                    s.jobs[idx].remaining_pages = Some(total - sent_v);
                    s.jobs[idx].status = "Failed".to_string();
                    s.jobs[idx].last_error = Some(format!(
                        "partial_transmission: {sent_v} of {total} pages transmitted; resume path available"
                    ));
                    s.jobs[idx].next_attempt_at = None;
                } else if is_retryable_failure_class(&class) {
                    match retry_next_attempt_at(&policy, s.jobs[idx].attempts.max(1), at) {
                        Some(next) if s.jobs[idx].attempts.max(1) < policy.max_attempts => {
                            s.jobs[idx].status = STATUS_RETRY_SCHEDULED.to_string();
                            s.jobs[idx].next_attempt_at = Some(next);
                            s.jobs[idx].last_error = Some(format!(
                                "retryable failure ({class}); next attempt at {next}"
                            ));
                        }
                        _ => {
                            is_final = true;
                            s.jobs[idx].status = "Failed".to_string();
                            s.jobs[idx].next_attempt_at = None;
                            s.jobs[idx].last_error = Some(format!(
                                "retryable failure ({class}) but retry policy exhausted"
                            ));
                        }
                    }
                } else {
                    // Non-retryable: terminal immediately, no schedule.
                    is_final = true;
                    s.jobs[idx].status = "Failed".to_string();
                    s.jobs[idx].next_attempt_at = None;
                    s.jobs[idx].last_error = Some(format!("non-retryable failure ({class})"));
                }
            }
            other => {
                return Ok(Err(typed_response(
                    400,
                    "bad_event_status",
                    &format!("unknown gateway event status {other}"),
                )))
            }
        }
        // L-106 F-8: exactly one delivery_final alert, at the final
        // transition only (the guard also covers a fax that already
        // alerted through the send path).
        if is_final {
            let job_clone = s.jobs[idx].clone();
            push_delivery_alert_if_new(s, config, &job_clone);
        }
        let mut body = s.jobs[idx].json();
        if is_final {
            let job_id = s.jobs[idx].id.clone();
            if let Some(a) = s
                .alerts
                .iter()
                .find(|a| a.fax_id == job_id && a.kind == ALERT_KIND_DELIVERY_FINAL)
            {
                body["delivery_alert"] = a.json();
            }
        }
        Ok(Ok(body))
    });
    match outcome {
        Ok(Ok(body)) => Response::json(200, body),
        Ok(Err(resp)) => resp,
        Err(e) => Response::from_error(&e),
    }
}

fn resume_fax(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    // Only a partial-transmission failure is resumable (F-8).
    let original = store.read(|s| s.jobs.iter().find(|j| j.id == id).cloned());
    let original = match original {
        Some(j) => j,
        None => return typed_response(404, "job_not_found", "fax job not found"),
    };
    let remaining = match (
        original.failure_class.as_deref(),
        original.pages_sent,
        original.pages_total,
    ) {
        (Some("partial_transmission"), Some(sent), Some(total)) if sent < total => total - sent,
        _ => {
            return typed_response(
                409,
                "not_resumable",
                "only a partial transmission (pages_sent < pages_total at terminal state) has a resume path",
            )
        }
    };
    if original.status != "Failed" {
        return typed_response(
            409,
            "not_resumable",
            "only a failed partial transmission has a resume path",
        );
    }
    let home_carrier = match validate_from_did(store, &original.tenant_id, &original.from) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mut continuation = create_outbound_job_ex(
        config,
        home_carrier,
        original.tenant_id.clone(),
        original.from.clone(),
        original.to.clone(),
        remaining,
        None,
        None,
        "resume",
        None,
        original.contact.clone(),
        Vec::new(),
        None,
        original.retry_policy.clone(),
        original.batch_id.clone(),
        original.contact_group_id.clone(),
        Vec::new(),
    );
    continuation.resumes_job_id = Some(original.id.clone());
    continuation.remaining_pages = Some(remaining);
    continuation.pages_sent = Some(0);
    continuation.pages_total = Some(remaining);
    // L-106 F-8: the continuation is a new fax record; if its send
    // delivered, it reaches its own final state and alerts as such.
    // (build_delivery_alert would read pages_sent=0 for a delivered
    // continuation, so restore the delivered page facts first.)
    let continuation_alert = if continuation.status == "Delivered" {
        continuation.pages_sent = Some(remaining);
        let recipient = store.read(|s| {
            let reg = s.registry();
            let assignee = reg.resolve(&continuation.from).and_then(|n| n.assignee_user_id.clone());
            sender_alert_recipient(assignee.as_deref(), continuation.email_from.as_deref(), &continuation.from)
        });
        delivery_alert_after_send(config, &continuation, recipient)
    } else {
        None
    };
    let mut body = continuation.json();
    if let Some(a) = &continuation_alert {
        body["delivery_alert"] = a.json();
    }
    let stored = continuation.clone();
    let result = store.mutate(|s| {
        s.jobs.push(stored);
        if let Some(a) = continuation_alert {
            s.alerts.push(a);
        }
        push_audit(
            s, &original.id, &original.tenant_id, &actor, "resume",
            Some(format!("continuation_job_id={}", continuation.id)),
        );
        push_audit(
            s, &continuation.id, &original.tenant_id, &actor, "resume",
            Some(format!("resumes_job_id={}", original.id)),
        );
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct SetRoutingRequest {
    route_kind: String,
    route_target: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn set_routing(store: &Shared, config: &FaxConfig, request: &Request, did: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: SetRoutingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if !matches!(req.route_kind.as_str(), "user" | "team" | "folder") {
        return typed_response(400, "bad_route_kind", "route_kind must be user, team or folder");
    }
    if req.route_target.trim().is_empty() {
        return typed_response(400, "bad_request", "a route_target is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let exists = store.read(|s| {
        s.registry()
            .resolve(did)
            .map(|n| n.tenant_id == tenant)
            .unwrap_or(false)
    });
    if !exists {
        return typed_response(404, "number_not_found", "fax number not found for this tenant");
    }
    let outcome = store.mutate(|s| {
        s.routing_rules.retain(|r| !(r.tenant_id == tenant && r.did == did));
        let rec = RoutingRuleRecord {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant.clone(),
            did: did.to_string(),
            route_kind: req.route_kind.clone(),
            route_target: req.route_target.clone(),
            created_at: now_unix(),
        };
        let body = rec.json();
        s.routing_rules.push(rec);
        Ok(body)
    });
    match outcome {
        Ok(body) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_routing(store: &Shared, config: &FaxConfig, request: &Request, did: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = query_param(request, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string());
    store.read(|s| {
        match s.routing_rules.iter().find(|r| r.tenant_id == tenant && r.did == did) {
            Some(r) => Response::json(200, r.json()),
            None => typed_response(404, "routing_not_found", "no routing rule for this number"),
        }
    })
}

fn delete_routing(store: &Shared, config: &FaxConfig, request: &Request, did: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = query_param(request, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let outcome = store.mutate(|s| {
        let before = s.routing_rules.len();
        s.routing_rules.retain(|r| !(r.tenant_id == tenant && r.did == did));
        Ok(before - s.routing_rules.len())
    });
    match outcome {
        Ok(1) => Response::json(200, json!({ "deleted_did": did })),
        Ok(_) => typed_response(404, "routing_not_found", "no routing rule for this number"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AddBlocklistRequest {
    sender: String,
    #[serde(default)]
    did: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

fn add_blocklist(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AddBlocklistRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.sender.trim().is_empty() {
        return typed_response(400, "bad_request", "a sender number is required");
    }
    let rec = BlocklistEntryRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id: req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string()),
        did: req.did.clone(),
        sender: req.sender.clone(),
        reason: req.reason.clone(),
        created_at: now_unix(),
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        s.blocklist.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_blocklist(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = query_param(request, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string());
    store.read(|s| {
        let entries: Vec<Value> = s
            .blocklist
            .iter()
            .filter(|b| b.tenant_id == tenant)
            .map(|b| b.json())
            .collect();
        Response::json(200, json!(entries))
    })
}

fn delete_blocklist(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let outcome = store.mutate(|s| {
        let before = s.blocklist.len();
        s.blocklist.retain(|b| b.id != id);
        Ok(before - s.blocklist.len())
    });
    match outcome {
        Ok(1) => Response::json(200, json!({ "deleted": id })),
        Ok(_) => typed_response(404, "blocklist_not_found", "blocklist entry not found"),
        Err(e) => Response::from_error(&e),
    }
}

fn get_audit(store: &Shared, config: &FaxConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    store.read(|s| {
        let job = match s.jobs.iter().find(|j| j.id == id) {
            Some(j) => j,
            None => return typed_response(404, "job_not_found", "fax job not found"),
        };
        // Tenant-scoped: an explicit foreign tenant is refused typed.
        if let Some(t) = query_param(request, "tenant") {
            if t != job.tenant_id {
                return typed_response(
                    403, "tenant_mismatch", "fax belongs to another tenant",
                );
            }
        }
        let entries: Vec<Value> = s
            .audit
            .iter()
            .filter(|a| a.fax_id == id && a.tenant_id == job.tenant_id)
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(entries))
    })
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &FaxConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-fax-service", "Interstitium Fax", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "numbers"]) => assign_number(store, config, request),
        ("POST", ["api", "v1", "faxes"]) => submit_fax(store, config, request),
        ("POST", ["api", "v1", "faxes", "inbound"]) => inbound_fax(store, config, request),
        // F-3: email-to-fax ingress (Stalwart-hook-shaped).
        ("POST", ["api", "v1", "faxes", "email-to-fax"]) => {
            email_to_fax(store, config, request)
        }
        // F-5: archive search + retention purge (literal segments win
        // over the {id} patterns below by match order).
        ("GET", ["api", "v1", "faxes", "archive", "search"]) => {
            search_archive(store, config, request)
        }
        ("POST", ["api", "v1", "faxes", "archive", "purge-expired"]) => {
            purge_expired(store, config, request)
        }
        // L-48 F-1: contact groups (literal segments win over {id}).
        ("POST", ["api", "v1", "fax-groups"]) => create_group(store, config, request),
        ("GET", ["api", "v1", "fax-groups"]) => list_groups(store, config, request),
        ("DELETE", ["api", "v1", "fax-groups", id]) => {
            delete_group(store, config, request, id)
        }
        // L-48 F-7: sender blocklist.
        ("POST", ["api", "v1", "blocklist"]) => add_blocklist(store, config, request),
        ("GET", ["api", "v1", "blocklist"]) => list_blocklist(store, config, request),
        ("DELETE", ["api", "v1", "blocklist", id]) => {
            delete_blocklist(store, config, request, id)
        }
        // L-48 F-7: per-number routing rules.
        ("POST", ["api", "v1", "numbers", did, "routing"]) => {
            set_routing(store, config, request, did)
        }
        ("GET", ["api", "v1", "numbers", did, "routing"]) => {
            get_routing(store, config, request, did)
        }
        ("DELETE", ["api", "v1", "numbers", did, "routing"]) => {
            delete_routing(store, config, request, did)
        }
        ("GET", ["api", "v1", "faxes"]) => list_faxes(store, config, request),
        // L-48 F-1: batch send + scheduled release (literals win).
        ("POST", ["api", "v1", "faxes", "batch"]) => batch_send(store, config, request),
        ("POST", ["api", "v1", "faxes", "scheduled", "release"]) => {
            release_scheduled(store, config, request)
        }
        ("GET", ["api", "v1", "faxes", id]) => get_fax(store, config, request, id),
        ("POST", ["api", "v1", "faxes", id, "retry"]) => retry_fax(store, config, request, id),
        // L-48 F-8: gateway events + resume path for partials.
        ("POST", ["api", "v1", "faxes", id, "events"]) => {
            gateway_event(store, config, request, id)
        }
        ("POST", ["api", "v1", "faxes", id, "resume"]) => resume_fax(store, config, request, id),
        // L-48 F-6: append-only audit read (no update/delete routes).
        ("GET", ["api", "v1", "faxes", id, "audit"]) => get_audit(store, config, request, id),
        // F-3: fax-to-email (re)send + delivery listing.
        ("POST", ["api", "v1", "faxes", id, "email"]) => {
            fax_to_email(store, config, request, id)
        }
        ("GET", ["api", "v1", "faxes", id, "email-deliveries"]) => {
            list_email_deliveries(store, config, request, id)
        }
        // L-106 F-2 / F-8: landing + alert record listing.
        ("GET", ["api", "v1", "faxes", id, "landings"]) => {
            list_landings(store, config, request, id)
        }
        ("GET", ["api", "v1", "faxes", id, "alerts"]) => {
            list_alerts(store, config, request, id)
        }
        // F-5: archive ingest, retention update, export.
        ("POST", ["api", "v1", "faxes", id, "archive"]) => {
            archive_fax(store, config, request, id)
        }
        ("POST", ["api", "v1", "faxes", id, "archive", "retention"]) => {
            set_retention(store, config, request, id)
        }
        ("GET", ["api", "v1", "faxes", id, "archive", "export"]) => {
            export_archive(store, config, request, id)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: FaxConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Fax", "il-fax-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_page_renders_fields_and_notice() {
        let cover = CoverPage {
            to: "+16175550199".to_string(),
            from: "+14075550100".to_string(),
            company: Some("Interstitium Labs".to_string()),
            subject: Some("Records".to_string()),
            message: Some("3 pages follow.".to_string()),
        };
        let text = cover.render();
        assert!(text.contains("INTERSTITIUM LABS"));
        assert!(text.contains("+16175550199"));
        assert!(text.contains("Subject: Records"));
        assert!(text.contains("3 pages follow."));
        assert!(text.contains("CONFIDENTIALITY NOTICE"));
        assert!(text.contains("Q-39"));
    }

    #[test]
    fn f3_parse_fax_email_address_accepts_number_at_fax_domain() {
        assert_eq!(
            parse_fax_email_address("+16175550199@fax.interstitiumlabs.dev").unwrap(),
            "+16175550199"
        );
        assert_eq!(
            parse_fax_email_address("617-555-0199@fax.example.com").unwrap(),
            "6175550199"
        );
        assert_eq!(parse_fax_email_address("+1 (617) 555-0199@fax").unwrap(), "+16175550199");
    }

    #[test]
    fn f3_parse_fax_email_address_rejects_non_fax_addresses() {
        for bad in [
            "someone@example.com",
            "+16175550199@example.com",
            "abc@fax.example.com",
            "+123@fax.example.com",
            "no-at-sign",
            "+16175550199@fax.",
            "+16175550199@@fax.example.com",
        ] {
            assert!(parse_fax_email_address(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn f5_tokenize_normalizes_and_dedupes() {
        assert_eq!(
            tokenize("Invoice TOTAL: $42.00, total paid!"),
            vec![
                "00".to_string(),
                "42".to_string(),
                "invoice".to_string(),
                "paid".to_string(),
                "total".to_string()
            ]
        );
        assert!(tokenize("  ---  ").is_empty());
    }

    #[test]
    fn l48_retry_backoff_is_pure_bounded_and_exhausts() {
        let p = RetryPolicy::default();
        assert_eq!(retry_delay_secs(&p, 0), None);
        assert_eq!(retry_delay_secs(&p, 1), Some(60));
        assert_eq!(retry_delay_secs(&p, 2), Some(120));
        assert_eq!(retry_delay_secs(&p, 3), None); // max_attempts = 3
        assert_eq!(retry_next_attempt_at(&p, 1, 1_000), Some(1_060));
        assert_eq!(retry_next_attempt_at(&p, 2, 1_000), Some(1_120));
        let capped = RetryPolicy { max_attempts: 9, base_secs: 500, multiplier: 4, cap_secs: 900 };
        assert_eq!(retry_delay_secs(&capped, 2), Some(900));
        assert_eq!(retry_delay_secs(&capped, 8), Some(900));
        assert_eq!(retry_delay_secs(&capped, 9), None);
    }

    #[test]
    fn l48_retryable_classes_and_number_validation() {
        for c in ["busy", "Busy-Signal", "no_answer", "no-answer", "line_busy"] {
            assert!(is_retryable_failure_class(c), "{c}");
        }
        for c in ["invalid_number", "disconnected", "partial_transmission", "gateway_failure"] {
            assert!(!is_retryable_failure_class(c), "{c}");
        }
        assert!(valid_destination_number("+16175550199"));
        assert!(valid_destination_number("617-555-0199"));
        assert!(!valid_destination_number("12"));
        assert!(!valid_destination_number("call-me-maybe"));
        assert!(!valid_destination_number(""));
    }

    #[test]
    fn l48_job_is_due_only_when_scheduled_and_reached() {
        assert!(job_is_due(Some(100), STATUS_SCHEDULED, 100));
        assert!(job_is_due(Some(100), STATUS_SCHEDULED, 101));
        assert!(!job_is_due(Some(100), STATUS_SCHEDULED, 99));
        assert!(!job_is_due(Some(100), "Queued", 200));
        assert!(!job_is_due(None, STATUS_SCHEDULED, 200));
    }

    #[test]
    fn l105_sha256_matches_fips_and_hand_computed_vectors() {
        // FIPS 180-4 / NIST vectors.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Hand-computed (hashlib) over the integration tests' bytes.
        assert_eq!(
            sha256_hex(b"hello fax"),
            "d2c0901d6da12e48bb0764fb45221e7e3201e87c8b815e3b67ff05d83f2a8fc9"
        );
        assert_eq!(
            sha256_hex(b"%PDF-1.4 fake pdf bytes for lane105 test"),
            "c29dfffbe5d6b41903c296f5678b50d86179889e93a470a2b37a222743244114"
        );
    }

    #[test]
    fn l105_base64_decode_round_trips_and_rejects_garbage() {
        assert_eq!(base64_decode("aGVsbG8gZmF4").unwrap(), b"hello fax".to_vec());
        assert_eq!(
            base64_decode("JVBERi0xLjQgZmFrZSBwZGYgYnl0ZXMgZm9yIGxhbmUxMDUgdGVzdA==").unwrap(),
            b"%PDF-1.4 fake pdf bytes for lane105 test".to_vec()
        );
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        assert!(base64_decode("not!base64").is_err());
        assert!(base64_decode("abc").is_err(), "length must be a multiple of 4");
        assert!(base64_decode("ab=c").is_err(), "padding only at the end");
    }

    #[test]
    fn l105_media_class_is_the_shared_f3_gating_set() {
        assert_eq!(document_media_class("application/pdf"), Some("pdf"));
        assert_eq!(document_media_class("image/png"), Some("image"));
        assert_eq!(document_media_class("image/jpeg; charset=binary"), Some("image"));
        assert_eq!(
            document_media_class(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            Some("office")
        );
        assert_eq!(document_media_class("text/plain"), Some("text"));
        for bad in ["application/zip", "video/mp4", "application/octet-stream", ""] {
            assert_eq!(document_media_class(bad), None, "{bad}");
            assert!(!attachment_type_supported(bad), "{bad}");
        }
        // The F-3 predicate and the classifier agree on every class.
        for ok in ["application/pdf", "image/tiff", "application/vnd.ms-excel"] {
            assert!(attachment_type_supported(ok), "{ok}");
        }
    }

    #[test]
    fn l105_intake_labels_pages_supplied_and_hashes_bytes() {
        let input = FaxDocumentInput {
            name: "intake.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            pages: 2,
            content_base64: "aGVsbG8gZmF4".to_string(),
        };
        let doc = match intake_document(&input) {
            Ok(d) => d,
            Err(_) => panic!("a valid pdf document must be taken in"),
        };
        assert_eq!(doc.sha256, "d2c0901d6da12e48bb0764fb45221e7e3201e87c8b815e3b67ff05d83f2a8fc9");
        assert_eq!(doc.byte_len, 9);
        assert_eq!(doc.pages, 2);
        assert_eq!(doc.page_count_source, "supplied");
        assert_eq!(doc.render_state, "not_wired_renderer_seam_only");
        assert_eq!(doc.media_class, "pdf");
    }

    #[test]
    fn l106_landing_destination_prefers_route_then_assignee_then_did() {
        let route = RouteResolution { kind: "team".to_string(), target: "intake-team".to_string() };
        assert_eq!(landing_destination(Some(&route), Some("enmanuel"), "+14075550200"), "intake-team");
        assert_eq!(landing_destination(None, Some("enmanuel"), "+14075550200"), "enmanuel");
        assert_eq!(landing_destination(None, None, "+14075550200"), "+14075550200");
        assert_eq!(landing_destination(None, Some("  "), "+14075550200"), "+14075550200");
        assert_eq!(drive_archive_location("intake-team"), "fax-archive/intake-team");
        assert_eq!(sender_alert_recipient(Some("enmanuel"), Some("a@example.com"), "+1407"), "enmanuel");
        assert_eq!(sender_alert_recipient(None, Some("a@example.com"), "+1407"), "a@example.com");
        assert_eq!(sender_alert_recipient(None, None, "+1407"), "+1407");
    }

    #[test]
    fn l106_unconfigured_seams_block_landing_and_alert_records() {
        // Build a minimal inbound record and run the real builders +
        // attempt helpers against the real unconfigured adapters.
        let job = FaxJobRecord {
            id: "fax-l106".to_string(),
            tenant_id: TENANT_TEST.to_string(),
            direction: "inbound".to_string(),
            from: "+442071234567".to_string(),
            to: "+14075550200".to_string(),
            pages: 3,
            core_state: "Queued".to_string(),
            status: STATUS_RECEIVED.to_string(),
            transport: "HttpsApi".to_string(),
            carrier: None,
            attempts: 0,
            cover: None,
            cover_page_text: None,
            cover_render_state: None,
            cover_rendered_pages: None,
            cover_rendered_tiff: None,
            last_error: None,
            created_at: 1,
            source: "api".to_string(),
            email_from: None,
            contact: None,
            attachments: Vec::new(),
            documents: Vec::new(),
            scheduled_at: None,
            batch_id: None,
            contact_group_id: None,
            retry_policy: None,
            next_attempt_at: None,
            failure_class: None,
            pages_sent: None,
            pages_total: None,
            resumes_job_id: None,
            remaining_pages: None,
            route: None,
            blocked_reason: None,
        };
        let mut landings = build_landings(&job, "intake-team");
        assert_eq!(landings.len(), 2);
        assert_eq!(landings[0].kind, "mail_inbox");
        assert_eq!(landings[0].destination, "intake-team");
        assert_eq!(landings[1].kind, "drive_archive");
        assert_eq!(landings[1].destination, "fax-archive/intake-team");
        for l in &landings {
            assert_eq!(l.sender_number, "+442071234567");
            assert_eq!(l.pages, 3);
            assert_eq!(l.fax_id, "fax-l106");
        }
        attempt_mail_landing(&mut landings[0], &UnconfiguredMailAdapter);
        assert_eq!(landings[0].status, "BlockedOnMailConfig");
        attempt_drive_landing(&mut landings[1], &UnconfiguredDriveAdapter);
        assert_eq!(landings[1].status, "BlockedOnDriveConfig");
        let mut alert = build_receive_alert(&job, "intake-team".to_string());
        attempt_alert(&mut alert, &UnconfiguredNotificationAdapter);
        assert_eq!(alert.kind, "receive");
        assert_eq!(alert.recipient, "intake-team");
        assert_eq!(alert.status, "BlockedOnNotificationConfig");
        // A delivery alert for a partial carries the per-page facts.
        let mut out = job.clone();
        out.direction = "outbound".to_string();
        out.status = "Failed".to_string();
        out.failure_class = Some("partial_transmission".to_string());
        out.pages = 10;
        out.pages_sent = Some(9);
        out.pages_total = Some(10);
        let d = build_delivery_alert(&out, "enmanuel".to_string());
        assert_eq!(d.kind, "delivery_final");
        assert_eq!(d.final_state.as_deref(), Some("Failed"));
        assert_eq!(d.pages_sent, Some(9));
        assert_eq!(d.pages_total, Some(10));
        assert!(d.pages_sent < d.pages_total);
    }

    const TENANT_TEST: &str = "interstitium-labs";

    #[test]
    fn number_record_round_trips_through_carrier_core() {
        let mut n = Number::new("+14075550100", "interstitium-labs", Carrier::Telnyx, NumberKind::Voice);
        n.fax_capable = true; // one-number behavior (CM-17)
        let rec = NumberRecord::from_number(&n);
        let back = rec.to_number().unwrap();
        assert_eq!(back.did, n.did);
        assert_eq!(back.carrier, Carrier::Telnyx);
        assert!(back.fax_capable);
        assert_eq!(back.attestation_profile, AttestationProfile::FullA);
    }

    // -----------------------------------------------------------------
    // L-156 tests: renderer seam, font/raster, MH round-trip with a
    // hand-rolled decoder, TIFF parse-back.
    // -----------------------------------------------------------------

    /// Hand-rolled MH bit reader for the round-trip proof.
    struct MhBitReader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> MhBitReader<'a> {
        fn read_bits(&mut self, n: usize) -> u32 {
            let mut v: u32 = 0;
            for _ in 0..n {
                let byte = self.bytes[self.pos / 8];
                let bit = (byte >> (7 - (self.pos % 8))) & 1;
                v = (v << 1) | bit as u32;
                self.pos += 1;
            }
            v
        }

        fn peek_bits(&self, n: usize) -> u32 {
            let mut v: u32 = 0;
            for i in 0..n {
                let p = self.pos + i;
                let byte = self.bytes[p / 8];
                let bit = (byte >> (7 - (p % 8))) & 1;
                v = (v << 1) | bit as u32;
            }
            v
        }
    }

    /// The test decoder's code map for one color: (len, code) ->
    /// (run value, is_makeup). Built from the same T.4 tables the
    /// encoder uses — the round-trip proves encoder/decoder agree
    /// bit-for-bit, and the table spot-checks in
    /// `l156_mh_tables_match_t4_spot_values` pin the tables to the
    /// published T.4 assignments.
    fn mh_decode_map(
        white: bool,
    ) -> std::collections::HashMap<(u32, u32), (u32, bool)> {
        let mut map = std::collections::HashMap::new();
        let (term, makeup) = if white {
            (&MH_TERM_WHITE, &MH_MAKEUP_WHITE)
        } else {
            (&MH_TERM_BLACK, &MH_MAKEUP_BLACK)
        };
        for (run, packed) in term.iter().enumerate() {
            let (code, len) = mh_unpack(*packed);
            map.insert((len, code), (run as u32, false));
        }
        for (idx, packed) in makeup.iter().enumerate().skip(1) {
            let (code, len) = mh_unpack(*packed);
            map.insert((len, code), ((idx * 64) as u32, true));
        }
        map
    }

    /// Hand-rolled MH decoder: decode one strip back to the packed
    /// raster, line by line, expecting an EOL after every line.
    fn mh_decode_strip(strip: &[u8], width: usize, height: usize) -> Vec<u8> {
        let white_map = mh_decode_map(true);
        let black_map = mh_decode_map(false);
        let mut reader = MhBitReader { bytes: strip, pos: 0 };
        let mut out = FaxPageRaster::blank(width, height);
        for y in 0..height {
            let mut x = 0usize;
            let mut white = true;
            // A run is makeup code(s) closed by ONE terminating code:
            // the run is not complete until its terminating code is
            // consumed, even when a makeup code lands exactly on the
            // line width (e.g. an all-white line is makeup 1728 +
            // terminating 0, then EOL).
            while x < width {
                loop {
                    let map = if white { &white_map } else { &black_map };
                    let mut decoded: Option<(u32, bool)> = None;
                    for len in 1..=13u32 {
                        let code = reader.peek_bits(len as usize);
                        if let Some(v) = map.get(&(len, code)) {
                            decoded = Some(*v);
                            reader.pos += len as usize;
                            break;
                        }
                    }
                    let (run, is_makeup) =
                        decoded.unwrap_or_else(|| panic!("no MH code at line {y}"));
                    for _ in 0..run {
                        if !white {
                            out.set_pixel(x, y);
                        }
                        x += 1;
                    }
                    assert!(x <= width, "run overflows the line");
                    if !is_makeup {
                        break;
                    }
                }
                white = !white;
            }
            assert_eq!(x, width, "line {y} must total exactly the page width");
            assert_eq!(reader.read_bits(12), 1, "line {y} must end with EOL 000000000001");
        }
        out.packed
    }

    #[test]
    fn l156_mh_tables_match_t4_spot_values() {
        // Published ITU-T T.4 assignments.
        assert_eq!(mh_unpack(MH_TERM_WHITE[0]), (0b00110101, 8));
        assert_eq!(mh_unpack(MH_TERM_WHITE[1]), (0b000111, 6));
        assert_eq!(mh_unpack(MH_TERM_WHITE[2]), (0b0111, 4));
        assert_eq!(mh_unpack(MH_TERM_BLACK[0]), (0b0000110111, 10));
        assert_eq!(mh_unpack(MH_TERM_BLACK[1]), (0b010, 3));
        assert_eq!(mh_unpack(MH_TERM_BLACK[2]), (0b11, 2));
        assert_eq!(mh_unpack(MH_MAKEUP_WHITE[1]), (0b11011, 5)); // 64
        assert_eq!(mh_unpack(MH_MAKEUP_WHITE[27]), (0b010011011, 9)); // 1728
        assert_eq!(mh_unpack(MH_MAKEUP_BLACK[1]), (0b0000001111, 10)); // 64
        // Prefix-free within each color across term + makeup codes.
        for white in [true, false] {
            let map = mh_decode_map(white);
            let codes: Vec<(u32, u32)> = map.keys().cloned().collect();
            for (len_a, code_a) in &codes {
                for (len_b, code_b) in &codes {
                    if len_a < len_b {
                        assert_ne!(
                            code_b >> (len_b - len_a),
                            *code_a,
                            "a shorter code must not prefix a longer one"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn l156_font_table_well_formed_and_known_glyph_renders_at_expected_position() {
        for glyph in FONT_5X7.iter() {
            assert_eq!(glyph.len(), FONT_GLYPH_H);
            for row in glyph {
                assert_eq!(row.chars().count(), FONT_GLYPH_W);
                assert!(row.chars().all(|c| c == '#' || c == '.'));
            }
        }
        assert_eq!(FAX_TEXT_COLUMNS, 90);
        assert_eq!(FAX_TEXT_ROWS, 67);
        let pages = rasterize_text("A");
        assert_eq!(pages.len(), 1);
        let page = &pages[0];
        assert_eq!(page.width, 1728);
        assert_eq!(page.height, 2156);
        // Every pixel of the scaled 'A' glyph matches the font table
        // (sampled at the center of each scaled font pixel).
        let glyph = glyph_for('A');
        for gy in 0..FONT_GLYPH_H {
            for gx in 0..FONT_GLYPH_W {
                let expect = glyph[gy].as_bytes()[gx] == b'#';
                let x = FAX_MARGIN_X_PX + gx * FONT_SCALE + 1;
                let y = FAX_MARGIN_Y_PX + gy * FONT_SCALE + 1;
                assert_eq!(page.pixel(x, y), expect, "glyph pixel ({gx},{gy})");
            }
        }
        // Spot checks on 'A' row 0 (".###."): margins and cell gaps
        // are white; the three ink columns are black across the
        // whole scaled row band.
        assert!(!page.pixel(FAX_MARGIN_X_PX, FAX_MARGIN_Y_PX));
        assert!(page.pixel(FAX_MARGIN_X_PX + FONT_SCALE, FAX_MARGIN_Y_PX));
        assert!(page.pixel(FAX_MARGIN_X_PX + 2 * FONT_SCALE, FAX_MARGIN_Y_PX + 2));
        assert!(!page.pixel(FAX_MARGIN_X_PX + 4 * FONT_SCALE, FAX_MARGIN_Y_PX));
        // Nothing outside the first cell: the rest of the page is white.
        assert!(!page.pixel(FAX_MARGIN_X_PX + FONT_CELL_W_PX, FAX_MARGIN_Y_PX));
        assert!(!page.pixel(1000, 1000));
    }

    #[test]
    fn l156_word_wrap_pagination_and_form_feeds() {
        // A 91-char unbroken word hard-splits at the 90-column width.
        let pages = layout_text_pages(&"x".repeat(91));
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].len(), 2);
        assert_eq!(pages[0][0].chars().count(), 90);
        assert_eq!(pages[0][1], "x");
        // Word wrap breaks at spaces, never inside a word.
        let text = "word ".repeat(30).trim_end().to_string();
        let pages = layout_text_pages(&text);
        assert_eq!(pages[0].len(), 2);
        assert_eq!(pages[0][0].chars().count(), 89);
        assert!(pages[0][0].ends_with("word"));
        assert_eq!(pages[0][1].chars().count(), 59);
        // 68 one-line rows paginate 67 + 1.
        let text = vec!["line"; 68].join("\n");
        let pages = layout_text_pages(&text);
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].len(), 67);
        assert_eq!(pages[1].len(), 1);
        let rasters = rasterize_text(&text);
        assert_eq!(rasters.len(), 2);
        // The overflow line's ink lands at the first text row of
        // page 2 ('l' row 0 is ".##..": ink from glyph column 1).
        assert!(rasters[1].pixel(FAX_MARGIN_X_PX + FONT_SCALE, FAX_MARGIN_Y_PX));
        // Form feed forces a new page; empty text is one blank page.
        assert_eq!(layout_text_pages("one\u{000C}two").len(), 2);
        let blank = rasterize_text("");
        assert_eq!(blank.len(), 1);
        assert!(blank[0].packed.iter().all(|b| *b == 0));
    }

    #[test]
    fn l156_mh_round_trip_decodes_back_to_the_exact_raster() {
        // A multi-line text page.
        let text = "HELLO FAX\nThe quick brown fox jumps over the lazy dog 0123456789\n\
                    Pack my box with five dozen liquor jugs.\n\n\
                    Runs: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa end";
        for page in rasterize_text(text) {
            let strip = mh_encode_page(&page);
            assert_eq!(mh_decode_strip(&strip, page.width, page.height), page.packed);
        }
        // An all-white page (a single makeup-coded 1728 white run
        // plus terminating 0, per line).
        let blank = FaxPageRaster::blank(FAX_PAGE_WIDTH_PX, FAX_PAGE_HEIGHT_PX);
        let strip = mh_encode_page(&blank);
        assert_eq!(mh_decode_strip(&strip, blank.width, blank.height), blank.packed);
        // A synthetic page exercising long black/white runs (makeup
        // codes on both colors) and single-pixel alternation.
        let mut page = FaxPageRaster::blank(FAX_PAGE_WIDTH_PX, FAX_PAGE_HEIGHT_PX);
        for x in 0..FAX_PAGE_WIDTH_PX {
            page.set_pixel(x, 0); // all-black line: white 0 + black 1728
        }
        for x in 100..600 {
            page.set_pixel(x, 1); // white 100, black 500, white 1128
        }
        for x in (0..64).step_by(2) {
            page.set_pixel(x, 2); // alternating single pixels
        }
        for x in 0..1728 {
            if x % 97 == 0 {
                page.set_pixel(x, 3); // sparse black singles in white
            }
        }
        let strip = mh_encode_page(&page);
        assert_eq!(mh_decode_strip(&strip, page.width, page.height), page.packed);
    }

    /// Minimal TIFF reader for the parse-back proof: walks the IFD
    /// chain and returns each page's tags as (tag, type, count,
    /// value-or-offset) plus resolved rationals and strip slices.
    fn l156_parse_tiff(
        bytes: &[u8],
    ) -> Vec<std::collections::HashMap<u16, (u16, u32, u32)>> {
        let u16le = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]) as u32;
        let u32le =
            |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        assert_eq!(&bytes[0..2], b"II", "little-endian header");
        assert_eq!(u16le(bytes, 2), 42, "TIFF magic");
        let mut pages = Vec::new();
        let mut ifd_at = u32le(bytes, 4) as usize;
        while ifd_at != 0 {
            let count = u16le(bytes, ifd_at) as usize;
            let mut tags = std::collections::HashMap::new();
            for i in 0..count {
                let at = ifd_at + 2 + i * 12;
                let tag = u16le(bytes, at) as u16;
                let ty = u16le(bytes, at + 2) as u16;
                let n = u32le(bytes, at + 4);
                let raw = u32le(bytes, at + 8);
                let value = if ty == 3 && n == 1 { raw & 0xffff } else { raw };
                tags.insert(tag, (ty, n, value));
            }
            pages.push(tags);
            ifd_at = u32le(bytes, ifd_at + 2 + count * 12) as usize;
        }
        pages
    }

    #[test]
    fn l156_tiff_parse_back_tags_offsets_and_strips() {
        let rasters = rasterize_text("page one\nsecond line\u{000C}two");
        assert_eq!(rasters.len(), 2);
        let tiff = build_fax_tiff(&rasters);
        let pages = l156_parse_tiff(&tiff);
        assert_eq!(pages.len(), 2, "IFD chain walks both pages");
        let u32le =
            |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        for (i, tags) in pages.iter().enumerate() {
            let get = |tag: u16| tags.get(&tag).map(|(_, _, v)| *v);
            assert_eq!(get(256), Some(1728), "ImageWidth");
            assert_eq!(get(257), Some(2156), "ImageLength");
            assert_eq!(get(258), Some(1), "BitsPerSample");
            assert_eq!(get(259), Some(3), "Compression = CCITT T.4 Group 3");
            assert_eq!(get(262), Some(0), "Photometric = WhiteIsZero");
            assert_eq!(get(277), Some(1), "SamplesPerPixel");
            assert_eq!(get(278), Some(2156), "RowsPerStrip");
            assert_eq!(get(292), Some(0), "Group3Options = 1-D");
            assert_eq!(get(296), Some(2), "ResolutionUnit = inch");
            // Resolutions resolve through their offsets to 204 / 196.
            let xres_at = get(282).unwrap() as usize;
            assert_eq!((u32le(&tiff, xres_at), u32le(&tiff, xres_at + 4)), (204, 1));
            let yres_at = get(283).unwrap() as usize;
            assert_eq!((u32le(&tiff, yres_at), u32le(&tiff, yres_at + 4)), (196, 1));
            // Strip offsets land exactly on this page's MH data, and
            // the strip decodes back to the exact raster.
            let strip_at = get(273).unwrap() as usize;
            let strip_len = get(279).unwrap() as usize;
            assert!(strip_at + strip_len <= tiff.len());
            let strip = &tiff[strip_at..strip_at + strip_len];
            assert_eq!(strip, mh_encode_page(&rasters[i]).as_slice());
            assert_eq!(
                mh_decode_strip(strip, 1728, 2156),
                rasters[i].packed,
                "strip {i} decodes to the exact raster"
            );
        }
    }

    #[test]
    fn l156_render_seam_typed_errors_and_text_render() {
        // Unconfigured: the exact pre-L-156 seam stop.
        let req = FaxRenderRequest { name: "n.txt", media_class: "text", text: Some("hi"), bytes: b"hi" };
        match UnconfiguredRenderAdapter.render_document(&req) {
            Err(FaxSeamError::NotConfigured { operation }) => {
                assert_eq!(operation, "render_document")
            }
            other => panic!("expected NotConfigured, got {other:?}"),
        }
        // The text renderer refuses other classes typed — remainders,
        // never faked.
        for class in ["pdf", "image", "office"] {
            let req = FaxRenderRequest { name: "x", media_class: class, text: None, bytes: b".." };
            match TextFaxRenderer.render_document(&req) {
                Err(FaxSeamError::UnsupportedMediaClass { media_class, .. }) => {
                    assert_eq!(media_class, class)
                }
                other => panic!("expected UnsupportedMediaClass for {class}, got {other:?}"),
            }
        }
        // RenderFailed is a distinct typed variant with its own text.
        let failed = FaxSeamError::RenderFailed { operation: "render_document", reason: "boom".into() };
        assert!(failed.to_string().contains("render failed"));
        // A real text render from raw bytes (no pre-extracted text).
        let req = FaxRenderRequest { name: "n.txt", media_class: "text", text: None, bytes: b"hello fax" };
        let artifact = TextFaxRenderer.render_document(&req).expect("text renders");
        assert_eq!(artifact.pages, 1);
        assert_eq!(artifact.format, RENDER_FORMAT_TIFF_G3);
        assert_eq!(&artifact.tiff_bytes[0..2], b"II");
        // base64 round-trips (the document view's surfacing codec).
        assert_eq!(base64_decode(&base64_encode(&artifact.tiff_bytes)).unwrap(), artifact.tiff_bytes);
        assert_eq!(base64_encode(b"hello fax"), "aGVsbG8gZmF4");
    }

    #[test]
    fn l156_apply_render_moves_only_text_documents_to_rendered_state() {
        let text_input = FaxDocumentInput {
            name: "note.txt".to_string(),
            content_type: "text/plain".to_string(),
            pages: 9,
            content_base64: base64_encode(b"hello fax"),
        };
        // Default adapter: the document is untouched, exactly as L-105.
        let mut doc = intake_document(&text_input).unwrap_or_else(|_| panic!("intake"));
        apply_render_to_document(&UnconfiguredRenderAdapter, &text_input, &mut doc)
            .unwrap_or_else(|_| panic!("unconfigured is not an error"));
        assert_eq!(doc.render_state, RENDER_STATE_NOT_WIRED);
        assert_eq!(doc.pages, 9);
        assert_eq!(doc.page_count_source, PAGE_COUNT_SOURCE_SUPPLIED);
        assert!(doc.rendered_tiff.is_none());
        // Text renderer: truthful state, true pages, artifact held.
        let mut doc = intake_document(&text_input).unwrap_or_else(|_| panic!("intake"));
        apply_render_to_document(&TextFaxRenderer, &text_input, &mut doc)
            .unwrap_or_else(|_| panic!("renders"));
        assert_eq!(doc.render_state, RENDER_STATE_RENDERED_TEXT_TIFF);
        assert_eq!(doc.pages, 1, "true rendered page count replaces the supplied 9");
        assert_eq!(doc.page_count_source, PAGE_COUNT_SOURCE_RENDERED);
        let tiff = doc.rendered_tiff.clone().expect("artifact held in memory");
        assert_eq!(&tiff[0..2], b"II");
        let view = doc.json();
        assert_eq!(view["rendered_byte_len"], tiff.len());
        assert_eq!(view["render_artifact_storage"], RENDER_ARTIFACT_STORAGE);
        assert_eq!(base64_decode(view["rendered_tiff_base64"].as_str().unwrap()).unwrap(), tiff);
        // A PDF document with the text renderer configured stays
        // not-wired with its supplied count.
        let pdf_input = FaxDocumentInput {
            name: "intake.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            pages: 2,
            content_base64: base64_encode(b"%PDF-1.4 fake"),
        };
        let mut doc = intake_document(&pdf_input).unwrap_or_else(|_| panic!("intake"));
        apply_render_to_document(&TextFaxRenderer, &pdf_input, &mut doc)
            .unwrap_or_else(|_| panic!("typed remainder"));
        assert_eq!(doc.render_state, RENDER_STATE_NOT_WIRED);
        assert_eq!(doc.pages, 2);
        assert!(doc.rendered_tiff.is_none());
        // Job-level derivation is truthful in every mix.
        assert_eq!(job_render_state(&[]), None);
        let mut rendered = doc.clone();
        rendered.render_state = RENDER_STATE_RENDERED_TEXT_TIFF.to_string();
        assert_eq!(job_render_state(&[rendered.clone()]), Some(RENDER_STATE_RENDERED_TEXT_TIFF));
        assert_eq!(job_render_state(&[doc.clone()]), Some(RENDER_STATE_NOT_WIRED));
        assert_eq!(
            job_render_state(&[rendered, doc]),
            Some(RENDER_STATE_PARTIALLY_RENDERED_TEXT_TIFF)
        );
    }

    #[test]
    fn w4_pdf_text_extraction_and_render() {
        let pdf = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n4 0 obj<</Length 44>>stream\nBT /F1 12 Tf (Hello ) Tj (Fax) Tj ET\nendstream endobj\n%%EOF";
        let text = extract_pdf_text(pdf).expect("text layer extracts");
        assert!(text.contains("Hello"), "{text}");
        assert!(text.contains("Fax"), "{text}");
        let req = FaxRenderRequest { name: "x.pdf", media_class: "pdf", text: None, bytes: pdf };
        let artifact = PdfTextFaxRenderer.render_document(&req).expect("pdf renders");
        assert_eq!(artifact.pages, 1);
        assert_eq!(artifact.render_state, RENDER_STATE_RENDERED_PDF_TIFF);
        assert_eq!(&artifact.tiff_bytes[0..2], b"II");
        // not a PDF -> typed failure, never faked
        let bad = FaxRenderRequest { name: "x.pdf", media_class: "pdf", text: None, bytes: b"not pdf" };
        assert!(matches!(PdfTextFaxRenderer.render_document(&bad), Err(FaxSeamError::RenderFailed{..})));
        // scanned (no text) -> typed failure
        let scanned = b"%PDF-1.4\nstream\n/endstream\n%%EOF";
        let bad2 = FaxRenderRequest { name: "x.pdf", media_class: "pdf", text: None, bytes: scanned };
        assert!(matches!(PdfTextFaxRenderer.render_document(&bad2), Err(FaxSeamError::RenderFailed{..})));
        // image/office still unsupported
        for class in ["image","office"] {
            let r = FaxRenderRequest { name: "x", media_class: class, text: None, bytes: b".." };
            assert!(matches!(PdfTextFaxRenderer.render_document(&r), Err(FaxSeamError::UnsupportedMediaClass{..})));
        }
        // text delegation
        let r = FaxRenderRequest { name: "n.txt", media_class: "text", text: None, bytes: b"hi" };
        assert_eq!(PdfTextFaxRenderer.render_document(&r).unwrap().render_state, RENDER_STATE_RENDERED_TEXT_TIFF);
        // job state with pdf
        let mut doc = intake_document(&FaxDocumentInput { name: "a.pdf".into(), content_type: "application/pdf".into(), pages: 5, content_base64: base64_encode(pdf) }).unwrap_or_else(|_| panic!("intake"));
        apply_render_to_document(&PdfTextFaxRenderer, &FaxDocumentInput { name: "a.pdf".into(), content_type: "application/pdf".into(), pages: 5, content_base64: base64_encode(pdf) }, &mut doc).unwrap_or_else(|_| panic!("renders"));
        assert_eq!(doc.render_state, RENDER_STATE_RENDERED_PDF_TIFF);
        assert_eq!(doc.pages, 1);
        assert_eq!(job_render_state(&[doc]), Some(RENDER_STATE_RENDERED_PDF_TIFF));
    }

    #[test]
    fn l156_cover_page_text_renders_through_the_same_adapter_path() {
        let cover = CoverPage {
            to: "+16175550199".to_string(),
            from: "+14075550100".to_string(),
            company: None,
            subject: Some("Records".to_string()),
            message: Some("3 pages follow.".to_string()),
        };
        let text = cover.render();
        let req = FaxRenderRequest {
            name: "cover-page",
            media_class: "text",
            text: Some(&text),
            bytes: text.as_bytes(),
        };
        let artifact = TextFaxRenderer.render_document(&req).expect("cover text renders");
        assert_eq!(artifact.pages, 1);
        // The artifact is the rasterization of the cover text itself.
        let pages = l156_parse_tiff(&artifact.tiff_bytes);
        assert_eq!(pages.len(), 1);
        let strip_at = pages[0][&273].2 as usize;
        let strip_len = pages[0][&279].2 as usize;
        let decoded = mh_decode_strip(&artifact.tiff_bytes[strip_at..strip_at + strip_len], 1728, 2156);
        assert_eq!(decoded, rasterize_text(&text)[0].packed);
    }
}
