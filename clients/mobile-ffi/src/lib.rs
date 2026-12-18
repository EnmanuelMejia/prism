//! `il-mobile-ffi` — the FFI binding layer between the Prism domain cores
//! and the Android (Kotlin) + iOS (Swift) native shells (UNIFIED-APP §2:
//! exactly two client surfaces; the mobile app is Rust cores behind thin
//! native shells). Wave W6.
//!
//! # Binding surface: hand-rolled C ABI (UniFFI is a named remaining step)
//!
//! The program charter (§3.1/§3.2) names UniFFI as the pick. UniFFI is
//! **not** used here, for a verifiable reason: the `uniffi` crate is not
//! in this workspace's `Cargo.lock` set and does not resolve from the
//! local cargo registry cache, and this crate adds no network-fetched
//! dependencies. Following the tree's established pattern (hand-rolled
//! ZIP in `il-zip`, hand-rolled protobuf reader in
//! `il-authenticator-core`'s importers, hand-rolled TIFF elsewhere), the
//! binding surface is a hand-rolled C ABI:
//!
//! * [`prism_session_new`] / [`prism_session_free`] — an opaque session
//!   handle holding the unlocked client-side state (authenticator store
//!   key + items, Drive key). Key material never leaves the session
//!   except in the explicit persistence forms documented per method
//!   (the authenticator enrollment + sealed blob, and the Drive key the
//!   client itself generated/imported — both are the client's own data,
//!   handed back so the shell can persist them).
//! * [`prism_call`] — one dispatch entry point: method name + JSON
//!   request string in, JSON response string out. Every response is
//!   `{"ok":true,"result":...}` or
//!   `{"ok":false,"error":{"kind":...,"message":...}}`.
//! * [`prism_string_free`] — frees every string `prism_call` returns.
//!   Each returned string is freed exactly once by the caller.
//!
//! Generating UniFFI scaffolding (`.udl`/proc-macro surface + generated
//! Kotlin/Swift) over this same safe API remains a **named step** for
//! the shell wave (A10); the safe Rust API in this crate is written so
//! that step is a re-skin, not a redesign.
//!
//! # What is bound (and what is not)
//!
//! Bound, over the real cores — no cryptography is re-implemented here:
//!
//! * **Authenticator** (`il-authenticator-core`, spec §2.10 AU-1/AU-2/AU-4):
//!   `auth.create`, `auth.unlock`, `auth.import_otpauth`, `auth.list`,
//!   `auth.code`, `auth.export`. Codes are computed by the core's own
//!   RFC 4226/6238 engine; the store is the core's own encrypted blob in
//!   its own key domain (Q-21 — nothing here touches `il-pass-core`).
//! * **Drive E2EE** (`il-drive-e2ee`, G-D5): `drive.generate_key`,
//!   `drive.import_key`, `drive.encrypt`, `drive.decrypt` — per-file
//!   keys wrapped under the session's Drive key, chunked AEAD format
//!   exactly as the core defines it.
//! * **Photos** (`il-photos-core`, §2.2 D-9): `photos.add_photo`,
//!   `photos.timeline`, `photos.search`, `photos.create_album`,
//!   `photos.album_add_photo`, `photos.list_albums` — the session
//!   holds one `Library`; all graph invariants (duplicate blob ids,
//!   album membership, covers) are the core's. Metadata only: this
//!   layer never sees image bytes, exactly as the core defines it.
//! * **Wallet** (`il-wallet-core`, §2.10 W block): `wallet.list_assets`,
//!   `wallet.create_account`, `wallet.balance`, `wallet.deposit`,
//!   `wallet.transfer`, `wallet.validate_address`, `wallet.journal` —
//!   the session holds one in-memory `Ledger` seeded with the core's
//!   default asset registry. Amounts cross as decimal strings and are
//!   parsed/formatted by the core (scaled integers; over-precision is a
//!   typed refusal, never rounding). `wallet.deposit` is the core's
//!   deposit seam only (funds from the ledger's external system
//!   account; no rail, chain watcher, or live money movement exists in
//!   this layer — Wallet live rails stay testnet-only / owner-gated),
//!   and `wallet.validate_address` is pure offline validation through
//!   the core's rail codecs. No withdrawal method is bound.
//! * **Assistant** (`il-assistant-core`, §2.10 A block):
//!   `assistant.create_conversation`, `assistant.add_text_message`,
//!   `assistant.list_messages`, `assistant.estimate_tokens`,
//!   `assistant.assemble_context`, `assistant.build_system_prompt`,
//!   `assistant.register_tool`, `assistant.list_tools`,
//!   `assistant.run_turn` — the session holds one `Conversation` and
//!   one `ToolRegistry`. All model behaviour is the core's: token
//!   estimation is its chars/4 heuristic (an estimator, not a
//!   tokenizer), context assembly is its budget/suffix/tool-pair
//!   rules, and system prompts render in its deterministic section
//!   order. `assistant.run_turn` drives the core's turn loop through
//!   the core's own `production_provider()`, which is the
//!   `NotWiredProvider`: every turn therefore ends as the typed
//!   `provider_failed` outcome carrying the core's NotWired error —
//!   no completion is fabricated in this layer, and no tool executor
//!   is wired either (the turn never reaches a tool call while the
//!   provider is unwired).
//! * **Docs** (`il-docs-core`, §2.7 X-1..X-4/X-7 core):
//!   `docs.create_document`, `docs.document`, `docs.apply_op`,
//!   `docs.undo_last`, `docs.snapshot_at`, `docs.log`,
//!   `docs.export_markdown`, `docs.export_html`, `docs.export_docx`,
//!   `docs.export_pdf`, `docs.add_comment`, `docs.list_comments`,
//!   `docs.reply_comment`, `docs.resolve_comment` — the session holds
//!   one `DocHistory` and one `CommentStore`. Operations cross in the
//!   core's own serialized `Op` shape and are validated/applied only
//!   by the core (a rejected op leaves the document unchanged);
//!   undo exists exactly where the core defines an inverse (text
//!   insert/delete — block/format ops are its typed
//!   `UnsupportedUndo`, never a silent no-op); exports are the core's
//!   own Markdown/HTML/.docx/PDF emitters with their named lossy
//!   mappings (PDF character substitutions are reported, not hidden).
//!   Suggestions/track-changes, .docx import, presence/transport and
//!   Drive sync are NOT bound here — named remainders, not faked.
//! * **Meet** (`il-meet-core`, §2.10 T block, scheduling/lifecycle
//!   slice): `meet.create_meeting`, `meet.meeting`,
//!   `meet.update_settings`, `meet.set_recurrence`,
//!   `meet.occurrences`, `meet.start`, `meet.end`, `meet.set_locked`,
//!   `meet.issue_join_token`, `meet.validate_join_token`,
//!   `meet.revoke_join_token`, `meet.join`, `meet.list_participants`,
//!   `meet.admit_participant`, `meet.deny_participant`,
//!   `meet.remove_participant`, `meet.leave_participant` — the
//!   session holds one `Meeting` with its participants and join-token
//!   records. Every state machine, hash, cap and token rule is the
//!   core's: a meeting password crosses only into the core's own
//!   SHA-256 verifier (never stored raw, never returned — not even
//!   the hash), a raw join token is returned exactly once at issue
//!   time exactly as the core defines it, and a joiner's role is
//!   derived from the presented token or password, never
//!   caller-asserted (no `is_host` or `role` field exists on
//!   `meet.join`). This session carries no authenticated Meet
//!   account or plan, so the core's `PlanCaps::accountless_host()`
//!   caps apply (4 participants, 60-minute meetings) — the caller
//!   cannot self-upgrade a plan here; wiring the server-owned plan
//!   is shell-auth work. This is the record/lifecycle layer only:
//!   starting a meeting connects no media. Media tracks/frames and
//!   their relay, WebRTC/ICE/DTLS-SRTP transport, E2EE chat keys and
//!   envelopes, recording records and storage, rooms, the
//!   links-per-day and active-meeting limiters (they count across
//!   meetings this one-meeting session does not hold), calendar
//!   sync, persistence and the meet service itself are NOT bound
//!   here — named remainders, not faked.
//! * **Mail** (`il-mail-core`, mailbox model slice):
//!   `mail.create_mailbox`, `mail.list_folders`, `mail.create_folder`,
//!   `mail.rename_folder`, `mail.move_folder`, `mail.delete_folder`,
//!   `mail.list_labels`, `mail.create_label`, `mail.delete_label`,
//!   `mail.add_message`, `mail.create_draft`, `mail.get_message`,
//!   `mail.list_messages`, `mail.move_message`, `mail.set_flags`,
//!   `mail.apply_label`, `mail.remove_label`, `mail.search`,
//!   `mail.threads`, `mail.queue_send`, `mail.mark_sent`,
//!   `mail.mark_failed`, `mail.sizes`, `mail.analyze_phishing` — the
//!   session holds one in-memory `Mailbox`. Messages cross in the
//!   core's own serialized `Message` shape and every folder/label
//!   invariant, threading rule, search semantic, size sum, phishing
//!   warning and send-state transition is the core's. The send queue
//!   is core state only: `mail.queue_send` / `mail.mark_sent` /
//!   `mail.mark_failed` move a stored message between Drafts, Outbox
//!   and Sent exactly as the core allows and transmit nothing — no
//!   SMTP/IMAP/JMAP transport, server sync, E2EE key handling or
//!   encrypted-at-rest storage, attachment blob upload/download,
//!   MIME import/export, filters, quotas, custom domains, or
//!   persistence is bound here. Those are named remainders, not
//!   faked; a shell must not present `mark_sent` as delivery proof.
//! * **Drive sync model** (`il-drive-core`, §2.2 D-1/D-5/D-6/D-8/D-14):
//!   `drive.create_folder`, `drive.create_file`, `drive.get_node`,
//!   `drive.list_children`, `drive.rename_node`, `drive.move_node`,
//!   `drive.trash_node`, `drive.restore_node`, `drive.delete_node`,
//!   `drive.subtree_bytes`, `drive.usage`, `drive.effective_role`,
//!   `drive.grant`, `drive.revoke`, `drive.acl_entries`,
//!   `drive.create_share_link`, `drive.get_share_link`,
//!   `drive.revoke_share_link`, `drive.validate_share_link` — the
//!   session holds one in-memory `Drive` metadata model alongside the
//!   E2EE key above (the two never meet in this layer). Every tree
//!   invariant (cycles, case-insensitive sibling names, trashed-node
//!   rules, cross-owner refusal), ACL inheritance rule, trash-group
//!   semantic and quota sum is the core's; nodes cross in the core's
//!   own serialized `Node` shape, whose `blob_ref` is the opaque
//!   reference the caller itself supplied — no blob bytes exist here.
//!   Share links are the one deliberate departure from the core
//!   shape: the core stores only SHA-256 hashes of token and
//!   password, and this layer returns neither hash (a link view
//!   carries `has_password`, never hash material); the plaintext
//!   bearer token is returned exactly once, at creation, exactly as
//!   the core defines it, and validation decisions (revocation,
//!   expiry, password) are the core's. The core's
//!   `import_share_link` is NOT bound: it is the service
//!   restart-rebuild path for stored hashed records, and a shell
//!   must not inject hash material. Sync transport, server
//!   reconciliation, blob upload/download, persistence and the
//!   drive service itself are NOT bound here — named remainders,
//!   not faked; a shell must not present this session model as a
//!   synced Drive.
//! * **Contacts** (`il-contacts-core`, §2.3 K-1..K-4/K-6):
//!   `contacts.create_book`, `contacts.list_books`,
//!   `contacts.get_book`, `contacts.create_contact`,
//!   `contacts.get_contact`, `contacts.list_contacts`,
//!   `contacts.search`, `contacts.find_duplicates`,
//!   `contacts.delete_contact`, `contacts.export_vcard`,
//!   `contacts.export_book_vcf` — the session holds one
//!   `ContactsStore`. Books and contacts cross in the core's own
//!   serialized shapes (a contact view is the core `Contact`
//!   serialization plus its core-computed `etag`); every name /
//!   date validation, deterministic ordering, search semantic,
//!   duplicate rule and vCard mapping is the core's. Book
//!   ownership is caller-supplied per call exactly as in the
//!   Drive model above (`owner` on book create/list); contact
//!   create carries no actor and the core checks only that the
//!   book exists — this layer claims no per-contact ACL
//!   enforcement: the core's grant/revoke ACL, merge, replace
//!   (If-Match update), sync change feed and CardDAV shapes are
//!   NOT bound here, and no server sync or persistence exists in
//!   this layer. Named remainders, not faked.
//! * **Calendar** (`il-calendar-core`, §2.3 C-1..C-5 core):
//!   `calendar.create_calendar`, `calendar.list_calendars`,
//!   `calendar.get_calendar`, `calendar.create_event`,
//!   `calendar.get_event`, `calendar.list_events`,
//!   `calendar.occurrences`, `calendar.delete_event`,
//!   `calendar.export_ics` — the session holds one
//!   `CalendarStore`. Calendars and events cross in the core's
//!   own serialized shapes (an event view is the core `Event`
//!   serialization plus its core-computed `etag`); every name /
//!   timezone / time-range validation, RRULE expansion and
//!   ETag rule is the core's. A recurrence rule crosses as an
//!   RRULE string parsed only by the core's own parser
//!   (`parse_rrule`). Calendar ownership is caller-supplied per
//!   call exactly as in the Contacts model above (`owner` on
//!   calendar create/list); event create carries no actor and
//!   the core checks only that the calendar exists — this layer
//!   claims no per-event ACL enforcement: the core's grant /
//!   revoke ACL, calendar update/delete, event replace / split,
//!   detached overrides on the write path (they still expand
//!   through `calendar.occurrences`), free-busy, due reminders,
//!   iTIP / ICS import and the sync change feed are NOT bound
//!   here, and no server sync or persistence exists in this
//!   layer. Named remainders, not faked.
//! * **Sheets** (`il-sheets-core`, §2.7 X-6/X-7 sheets half):
//!   `sheets.new_workbook`, `sheets.list_sheets`,
//!   `sheets.add_sheet`, `sheets.get_cell`, `sheets.set_cell`,
//!   `sheets.set_format`, `sheets.copy_cell`, `sheets.fill_range`,
//!   `sheets.recalc_all`, `sheets.evaluate`, `sheets.export_csv`,
//!   `sheets.import_csv`, `sheets.export_xlsx`,
//!   `sheets.import_xlsx` — the session holds one `Workbook`
//!   (created with the core's default `Sheet1`). Cells cross in
//!   the core's own serialized `Cell` shape and are addressed by
//!   A1 references parsed only by the core's own parser
//!   (`parse_a1` / `parse_range`); every formula evaluation,
//!   recalculation / change-set rule, number-format rendering,
//!   CSV mapping and XLSX emit/import rule is the core's. XLSX
//!   bytes cross base64-encoded; an XLSX import replaces the
//!   session workbook whole and reports the core's import
//!   warnings collapsed to their stable `code()` strings (the
//!   warnings' display text can carry file-supplied sheet / part
//!   names, so no display text crosses this boundary). NOT
//!   bound: charts / collaboration / merged cells (the core's
//!   model holds none), the sheets service, server sync or
//!   persistence. Named remainders, not faked.
//! * **VPN** (`il-vpn-core`, §2.6): `vpn.generate_keypair`,
//!   `vpn.build_network`, `vpn.render_client_config` — model building,
//!   full model validation, and wg-quick rendering are the core's. As
//!   the core itself states, posture flags are model/render only: this
//!   layer installs no tunnel and enforces nothing.
//!
//! **Not bound (remainders, named — not faked):** every declared
//! core dependency now exposes FFI methods through this dispatch;
//! what remains unbound is named per core above (transports, server
//! sync, persistence, media and service layers). The native
//! shells themselves (Kotlin/Swift, `clients/android`, `clients/ios`)
//! are README-only today (DISTILLATION-QA QA-5) and remain shell-wave
//! work: they still need the JNI/Swift bridging code that calls this
//! ABI, an app-lock surface (AU-4 shell scope), and OS keystore
//! integration for persisting what `auth.create` / `drive.generate_key`
//! hand back.
//!
//! # Error discipline
//!
//! Errors are typed by `kind` (`bad_json`, `unknown_handle`,
//! `unknown_method`, `invalid_request`, `auth_locked`,
//! `drive_key_missing`, `authenticator`, `drive_e2ee`, `photos`, `wallet`,
//! `assistant`, `assistant_no_conversation`, `docs`, `calendar`, `sheets`, `sheets_xlsx`,
//! `docs_no_document`, `meet`, `meet_no_meeting`, `mail`,
//! `mail_no_mailbox`, `drive`, `contacts`, `vpn`, `internal`).
//! Core error messages are passed through **only** where
//! they cannot carry secret material; authenticator errors are mapped
//! to fixed messages with their payloads dropped, because
//! `il-authenticator-core`'s `InvalidUri` messages can quote the
//! offending URI — and an otpauth URI contains the OTP secret. No error
//! string produced by this crate contains a password, an OTP secret, a
//! store key, or a Drive key. (VPN errors may quote *public* keys and
//! CIDRs — public material by definition.)
//!
//! # Fixtures
//!
//! Tests use synthetic fixtures only (RFC seed secrets, `.invalid`
//! names, fixed private-key bytes through the core's own test
//! constructor pattern).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::str::FromStr;

use il_authenticator_core::{
    AuthError, AuthenticatorItem, Enrollment, OtpKind, StoreKey,
};
use il_crypto::KdfParams;

// ---------------------------------------------------------------------------
// Typed FFI error
// ---------------------------------------------------------------------------

/// An error crossing the FFI boundary: a stable machine-readable `kind`
/// plus a human message guaranteed free of secret material (see crate
/// docs, "Error discipline").
#[derive(Debug)]
pub struct FfiError {
    pub kind: &'static str,
    pub message: String,
}

type Result<T> = std::result::Result<T, FfiError>;

impl FfiError {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        FfiError { kind, message: message.into() }
    }
    fn invalid_request(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }
}

impl From<AuthError> for FfiError {
    /// Payloads are dropped on purpose: several `AuthError` messages can
    /// quote user input (an otpauth URI carries its secret). The mapping
    /// keeps the failure class, never the quoted material.
    fn from(e: AuthError) -> Self {
        let message = match &e {
            AuthError::Crypto(_) => "authenticator cryptographic operation failed",
            AuthError::Serde(_) => "authenticator store data could not be serialized",
            AuthError::Base64 => "base64 decoding failed",
            AuthError::InvalidSecret => "invalid base32 OTP secret",
            AuthError::InvalidDigits(d) => {
                return FfiError::new(
                    "authenticator",
                    format!("invalid digit count {d} (expected 4..=10)"),
                )
            }
            AuthError::InvalidPeriod(p) => {
                return FfiError::new(
                    "authenticator",
                    format!("invalid period {p} (expected at least 1 second)"),
                )
            }
            AuthError::InvalidUri(_) => "malformed otpauth URI",
            AuthError::MalformedStore => "malformed authenticator store blob",
        };
        FfiError::new("authenticator", message)
    }
}

impl From<il_drive_e2ee::DriveE2eeError> for FfiError {
    fn from(e: il_drive_e2ee::DriveE2eeError) -> Self {
        // DriveE2eeError messages are fixed strings / a chunk-size
        // number; they never carry key or plaintext material.
        FfiError::new("drive_e2ee", e.to_string())
    }
}

impl From<il_drive_core::DriveError> for FfiError {
    fn from(e: il_drive_core::DriveError) -> Self {
        // Every DriveError variant is payload-free: the messages are
        // fixed strings, so no node name, blob reference, share-link
        // token or link password can cross in an error.
        FfiError::new("drive", e.to_string())
    }
}

impl From<il_photos_core::PhotosError> for FfiError {
    fn from(e: il_photos_core::PhotosError) -> Self {
        // PhotosError messages carry metadata identifiers only (blob
        // ids, album ids, filenames, MIME strings) — never content
        // bytes or secrets, because the core never sees content.
        FfiError::new("photos", e.to_string())
    }
}

impl From<il_wallet_core::WalletError> for FfiError {
    fn from(e: il_wallet_core::WalletError) -> Self {
        // WalletError messages carry account/asset identifiers and
        // amounts only — no keys, seeds, or credentials exist in the
        // ledger core, and every message states funds moved: no on error.
        FfiError::new("wallet", e.to_string())
    }
}

impl From<il_assistant_core::AssistantError> for FfiError {
    fn from(e: il_assistant_core::AssistantError) -> Self {
        // AssistantError messages carry a tool name only — no message
        // content, prompt text, or credential material exists in them.
        FfiError::new("assistant", e.to_string())
    }
}

impl From<il_docs_core::DocsError> for FfiError {
    fn from(e: il_docs_core::DocsError) -> Self {
        // DocsError messages carry block/cell/version indices,
        // comment/suggestion identifiers and fixed operation
        // descriptions only — never document or comment text.
        FfiError::new("docs", e.to_string())
    }
}

impl From<il_meet_core::MeetError> for FfiError {
    fn from(e: il_meet_core::MeetError) -> Self {
        // MeetError messages are fixed strings plus field names,
        // state/action names, counts and record identifiers (a join
        // token's id, never the raw token). The password and token
        // failures are payload-free variants, so no message here can
        // carry a meeting password or a raw join token.
        FfiError::new("meet", e.to_string())
    }
}

impl From<il_mail_core::MailError> for FfiError {
    fn from(e: il_mail_core::MailError) -> Self {
        // Mailbox-model MailError messages are fixed strings plus, for
        // an illegal transition, a SendStatus name. The transparent
        // MIME variant is the exception: MimeError payloads can quote
        // header/body input, so that payload is dropped entirely —
        // no error here can carry a message body or header value.
        match e {
            il_mail_core::MailError::Mime(_) => {
                FfiError::new("mail", "mail MIME operation failed")
            }
            other => FfiError::new("mail", other.to_string()),
        }
    }
}

impl From<il_contacts_core::ContactsError> for FfiError {
    fn from(e: il_contacts_core::ContactsError) -> Self {
        // ContactsError messages are fixed strings, except the
        // transparent VCard variant, whose payloads can quote the
        // offending card input; that payload is dropped entirely —
        // no error here can carry a contact's card content.
        match e {
            il_contacts_core::ContactsError::VCard(_) => {
                FfiError::new("contacts", "contacts vCard operation failed")
            }
            other => FfiError::new("contacts", other.to_string()),
        }
    }
}

impl From<il_calendar_core::CalendarError> for FfiError {
    fn from(e: il_calendar_core::CalendarError) -> Self {
        // CalendarError messages are fixed strings, except the
        // transparent Rrule variant, whose payloads quote the
        // offending RRULE component values from caller input;
        // that payload is dropped entirely (the Contacts vCard /
        // Mail MIME discipline) — no error here can carry a rule
        // string back across the boundary.
        match e {
            il_calendar_core::CalendarError::Rrule(_) => {
                FfiError::new("calendar", "calendar recurrence rule operation failed")
            }
            other => FfiError::new("calendar", other.to_string()),
        }
    }
}

impl From<il_sheets_core::SheetsError> for FfiError {
    fn from(e: il_sheets_core::SheetsError) -> Self {
        // SheetsError payloads quote caller input (an A1 reference,
        // a formula source, a sheet name, CSV text) — document
        // content a shell supplied — so every payload is dropped
        // and only the failure class crosses, as a fixed message
        // (the Calendar Rrule / Contacts vCard discipline).
        let message = match &e {
            il_sheets_core::SheetsError::InvalidRef(_) => "invalid A1 reference",
            il_sheets_core::SheetsError::InvalidRange(_) => "invalid range",
            il_sheets_core::SheetsError::FormulaParse(_) => "formula parse error",
            il_sheets_core::SheetsError::UnsupportedFunction(_) => {
                "unsupported function"
            }
            il_sheets_core::SheetsError::SheetNotFound(_) => "sheet not found",
            il_sheets_core::SheetsError::Csv(_) => "csv error",
        };
        FfiError::new("sheets", message)
    }
}

impl From<il_sheets_core::XlsxImportError> for FfiError {
    fn from(e: il_sheets_core::XlsxImportError) -> Self {
        // XlsxImportError messages can carry file-supplied part /
        // sheet / cell strings from the package being imported, so
        // payloads are dropped entirely and only the failure class
        // crosses, as a fixed message.
        let message = match &e {
            il_sheets_core::XlsxImportError::Zip(_) => "xlsx package could not be read",
            il_sheets_core::XlsxImportError::MissingWorkbookXml => {
                "xlsx package has no workbook part"
            }
            il_sheets_core::XlsxImportError::MissingWorksheetPart { .. } => {
                "xlsx worksheet part is missing from the package"
            }
            il_sheets_core::XlsxImportError::InvalidUtf8 { .. } => {
                "xlsx package part is not valid UTF-8"
            }
            il_sheets_core::XlsxImportError::MalformedXml { .. } => {
                "malformed XML in xlsx package"
            }
            il_sheets_core::XlsxImportError::MalformedWorkbook(_) => {
                "malformed xlsx workbook structure"
            }
            il_sheets_core::XlsxImportError::UnsupportedConstruct { .. } => {
                "xlsx construct is not representable in the workbook model"
            }
            il_sheets_core::XlsxImportError::UnsupportedCellType { .. } => {
                "xlsx cell has an unsupported type"
            }
        };
        FfiError::new("sheets_xlsx", message)
    }
}

impl From<il_vpn_core::VpnError> for FfiError {
    fn from(e: il_vpn_core::VpnError) -> Self {
        // VpnError messages quote public keys, CIDRs and endpoints —
        // never private keys (validate_key reports lengths/encodings,
        // not values).
        FfiError::new("vpn", e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Session state (safe Rust API)
// ---------------------------------------------------------------------------

/// The unlocked authenticator state held by a session.
struct AuthState {
    store_key: StoreKey,
    enrollment: Enrollment,
    items: Vec<AuthenticatorItem>,
}

/// The session's one meeting with the records the core's lifecycle
/// rules act on: its participants and its join-token records (token
/// hashes only — the core never stores a raw token).
struct MeetState {
    meeting: il_meet_core::Meeting,
    participants: Vec<il_meet_core::Participant>,
    tokens: Vec<il_meet_core::JoinToken>,
}

/// One mobile-shell session: the client-side state the FFI methods act
/// on. Created empty (locked, no Drive key); `auth.create` /
/// `auth.unlock` unlock the authenticator side, `drive.generate_key` /
/// `drive.import_key` set the Drive key.
pub struct MobileSession {
    auth: Option<AuthState>,
    drive_key: Option<il_drive_e2ee::DriveKey>,
    photos: il_photos_core::Library,
    wallet: il_wallet_core::Ledger,
    assistant_conversation: Option<il_assistant_core::Conversation>,
    assistant_tools: il_assistant_core::ToolRegistry,
    docs_history: Option<il_docs_core::DocHistory>,
    docs_comments: il_docs_core::CommentStore,
    meet: Option<MeetState>,
    mail: Option<il_mail_core::Mailbox>,
    drive: il_drive_core::Drive,
    contacts: il_contacts_core::ContactsStore,
    calendar: il_calendar_core::CalendarStore,
    sheets: il_sheets_core::Workbook,
}

impl Default for MobileSession {
    fn default() -> Self {
        Self::new()
    }
}

impl MobileSession {
    pub fn new() -> Self {
        MobileSession { auth: None, drive_key: None, photos: il_photos_core::Library::new(), wallet: il_wallet_core::Ledger::new(), assistant_conversation: None, assistant_tools: il_assistant_core::ToolRegistry::new(), docs_history: None, docs_comments: il_docs_core::CommentStore::new(), meet: None, mail: None, drive: il_drive_core::Drive::new(), contacts: il_contacts_core::ContactsStore::new(), calendar: il_calendar_core::CalendarStore::new(), sheets: il_sheets_core::Workbook::new() }
    }

    fn auth_mut(&mut self) -> Result<&mut AuthState> {
        self.auth.as_mut().ok_or_else(|| {
            FfiError::new(
                "auth_locked",
                "authenticator is not unlocked in this session (call auth.create or auth.unlock first)",
            )
        })
    }

    fn drive_key(&self) -> Result<&il_drive_e2ee::DriveKey> {
        self.drive_key.as_ref().ok_or_else(|| {
            FfiError::new(
                "drive_key_missing",
                "no Drive key in this session (call drive.generate_key or drive.import_key first)",
            )
        })
    }

    fn assistant_conversation_mut(&mut self) -> Result<&mut il_assistant_core::Conversation> {
        self.assistant_conversation.as_mut().ok_or_else(|| {
            FfiError::new(
                "assistant_no_conversation",
                "no assistant conversation in this session (call assistant.create_conversation first)",
            )
        })
    }

    fn docs_history_mut(&mut self) -> Result<&mut il_docs_core::DocHistory> {
        self.docs_history.as_mut().ok_or_else(|| {
            FfiError::new(
                "docs_no_document",
                "no document in this session (call docs.create_document first)",
            )
        })
    }

    fn meet_mut(&mut self) -> Result<&mut MeetState> {
        self.meet.as_mut().ok_or_else(|| {
            FfiError::new(
                "meet_no_meeting",
                "no meeting in this session (call meet.create_meeting first)",
            )
        })
    }

    fn mail_mut(&mut self) -> Result<&mut il_mail_core::Mailbox> {
        self.mail.as_mut().ok_or_else(|| {
            FfiError::new(
                "mail_no_mailbox",
                "no mailbox in this session (call mail.create_mailbox first)",
            )
        })
    }

    // -- Authenticator ------------------------------------------------------

    /// Enroll a fresh authenticator store under `password` and unlock it
    /// in this session. Returns the server-bound enrollment (JSON value,
    /// exactly `il-authenticator-core`'s `Enrollment` shape) and the
    /// sealed empty store blob (base64) — the pair the shell persists /
    /// syncs. `kdf` selects the core's `KdfParams::suite_default()`
    /// (`"suite_default"`, the default) or `KdfParams::reduced()`
    /// (`"reduced"` — tests and constrained devices only, per the core's
    /// own documentation; never a silent default).
    pub fn auth_create(&mut self, password: &str, kdf: Option<&str>) -> Result<Value> {
        let params = match kdf {
            None | Some("suite_default") => KdfParams::suite_default(),
            Some("reduced") => KdfParams::reduced(),
            Some(other) => {
                return Err(FfiError::invalid_request(format!(
                    "unknown kdf {other:?} (expected \"suite_default\" or \"reduced\")"
                )))
            }
        };
        let (store_key, enrollment) = StoreKey::enroll(password, params)?;
        let blob_b64 = store_key.export_blob_b64(&[])?;
        self.auth = Some(AuthState { store_key, enrollment, items: Vec::new() });
        let enrollment_json = serde_json::to_value(&self.auth.as_ref().unwrap().enrollment)
            .map_err(|e| FfiError::new("internal", format!("enrollment serialization failed: {e}")))?;
        Ok(json!({ "enrollment": enrollment_json, "blob_b64": blob_b64 }))
    }

    /// Unlock an existing authenticator store: `enrollment` is the JSON
    /// value `auth_create` returned (as stored by the server/shell),
    /// `blob_b64` the sealed item-list blob. A wrong password fails in
    /// the core's AEAD unwrap and is reported as kind `authenticator` —
    /// the password is never echoed.
    pub fn auth_unlock(
        &mut self,
        password: &str,
        enrollment: &Value,
        blob_b64: &str,
    ) -> Result<Value> {
        let enrollment: Enrollment = serde_json::from_value(enrollment.clone()).map_err(|e| {
            FfiError::invalid_request(format!("enrollment is not a valid Enrollment object: {e}"))
        })?;
        let store_key = StoreKey::unlock(password, &enrollment)?;
        let items = store_key.import_blob_b64(blob_b64)?;
        let count = items.len();
        self.auth = Some(AuthState { store_key, enrollment, items });
        Ok(json!({ "entries": count }))
    }

    /// Import one `otpauth://` URI into the unlocked store. Returns the
    /// new entry's index and its non-secret metadata.
    pub fn auth_import_otpauth(&mut self, uri: &str) -> Result<Value> {
        let item = il_authenticator_core::parse_otpauth_uri(uri)?;
        let auth = self.auth_mut()?;
        auth.items.push(item);
        let index = auth.items.len() - 1;
        Ok(json!({ "index": index, "entry": entry_metadata(&auth.items[index]) }))
    }

    /// List the unlocked store's entries as non-secret metadata only
    /// (issuer, label, algorithm, digits, period, kind). Secrets never
    /// appear in this output.
    pub fn auth_list(&mut self) -> Result<Value> {
        let auth = self.auth_mut()?;
        let entries: Vec<Value> = auth.items.iter().map(entry_metadata).collect();
        Ok(json!({ "entries": entries }))
    }

    /// Generate the code for entry `index`. With `at_unix`, the code for
    /// that unix time (deterministic; the shell uses this for its
    /// tick-aligned refresh); without it, the core's current code. For
    /// HOTP entries the stored counter is used and **not** advanced —
    /// advancing is a state change the shell must persist via
    /// `auth.export`, and this layer does not silently mutate counters.
    pub fn auth_code(&mut self, index: usize, at_unix: Option<u64>) -> Result<Value> {
        let auth = self.auth_mut()?;
        let item = auth.items.get(index).ok_or_else(|| {
            FfiError::invalid_request(format!("no authenticator entry at index {index}"))
        })?;
        let code = match at_unix {
            Some(t) => item.code_at(t)?,
            None => item.current_code()?,
        };
        Ok(json!({ "index": index, "code": code }))
    }

    /// Reseal the current item list into the store blob (base64) — the
    /// sync/export form the shell persists after imports.
    pub fn auth_export(&mut self) -> Result<Value> {
        let auth = self.auth_mut()?;
        let blob_b64 = auth.store_key.export_blob_b64(&auth.items)?;
        Ok(json!({ "blob_b64": blob_b64 }))
    }

    // -- Drive E2EE -----------------------------------------------------------

    /// Generate a fresh Drive key in this session and return it
    /// (base64, 32 bytes) so the shell can persist it in the OS
    /// keystore. This is the client's own key, generated client-side;
    /// no server ever sees it.
    pub fn drive_generate_key(&mut self) -> Result<Value> {
        let key = il_drive_e2ee::generate_drive_key();
        self.drive_key = Some(key);
        Ok(json!({ "drive_key_b64": B64.encode(key) }))
    }

    /// Load a previously generated Drive key (base64, exactly 32 bytes)
    /// into this session.
    pub fn drive_import_key(&mut self, drive_key_b64: &str) -> Result<Value> {
        let bytes = B64
            .decode(drive_key_b64.trim())
            .map_err(|_| FfiError::invalid_request("drive_key_b64 is not valid base64"))?;
        let key: il_drive_e2ee::DriveKey = bytes.as_slice().try_into().map_err(|_| {
            FfiError::invalid_request(format!(
                "drive key must decode to exactly 32 bytes (got {})",
                bytes.len()
            ))
        })?;
        self.drive_key = Some(key);
        Ok(json!({}))
    }

    /// Encrypt a file payload (base64 in) under a fresh per-file key
    /// wrapped by the session Drive key. Returns the wrapped file key
    /// and the ciphertext blob, both base64 — the pair the core's
    /// `encrypt_file` defines as the upload form.
    pub fn drive_encrypt(&mut self, plaintext_b64: &str) -> Result<Value> {
        let key = *self.drive_key()?;
        let plaintext = B64
            .decode(plaintext_b64.trim())
            .map_err(|_| FfiError::invalid_request("plaintext_b64 is not valid base64"))?;
        let (wrapped, blob) = il_drive_e2ee::encrypt_file(&key, &plaintext);
        Ok(json!({
            "wrapped_file_key_b64": B64.encode(&wrapped.0),
            "blob_b64": B64.encode(&blob),
        }))
    }

    /// Reverse `drive_encrypt`: unwrap the per-file key under the
    /// session Drive key and decrypt. Any tampering or a wrong Drive
    /// key fails in the core with kind `drive_e2ee`; no partial
    /// plaintext is ever returned.
    pub fn drive_decrypt(&mut self, wrapped_file_key_b64: &str, blob_b64: &str) -> Result<Value> {
        let key = *self.drive_key()?;
        let wrapped_bytes = B64.decode(wrapped_file_key_b64.trim()).map_err(|_| {
            FfiError::invalid_request("wrapped_file_key_b64 is not valid base64")
        })?;
        let blob = B64
            .decode(blob_b64.trim())
            .map_err(|_| FfiError::invalid_request("blob_b64 is not valid base64"))?;
        let plaintext = il_drive_e2ee::decrypt_file(
            &key,
            &il_drive_e2ee::WrappedFileKey(wrapped_bytes),
            &blob,
        )?;
        Ok(json!({ "plaintext_b64": B64.encode(&plaintext) }))
    }

    // -- Photos (session-held library graph) --------------------------------

    /// Add one photo's metadata to the session library. Required:
    /// `blob_id`, `filename`, `mime`, `imported_at`. Optional:
    /// `taken_at`, `width`, `height`, `content_hash`, `favorite`,
    /// `archived`. Validation and the duplicate-blob conflict are the
    /// core's; returns the photo's metadata view.
    pub fn photos_add_photo(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let mut meta = il_photos_core::MediaMeta::new(
            req_str(obj, "blob_id")?,
            req_str(obj, "filename")?,
            req_str(obj, "mime")?,
            req_i64(obj, "imported_at")?,
        )?;
        meta.taken_at = opt_i64(obj, "taken_at")?;
        meta.width = opt_u32(obj, "width")?;
        meta.height = opt_u32(obj, "height")?;
        meta.content_hash = opt_str(obj, "content_hash")?.map(str::to_string);
        meta.favorite = opt_bool(obj, "favorite")?.unwrap_or(false);
        meta.archived = opt_bool(obj, "archived")?.unwrap_or(false);
        meta.validate()?;
        let id = self.photos.add_photo(meta)?;
        let stored = self.photos.photo(&id).expect("just inserted");
        Ok(json!({ "photo": photo_metadata(stored) }))
    }

    /// The session library's timeline: month buckets (newest first,
    /// the core's order) plus every photo's metadata view in
    /// blob-id order (the core's storage order).
    pub fn photos_timeline(&mut self) -> Result<Value> {
        let buckets: Vec<Value> = self
            .photos
            .timeline_buckets()
            .into_iter()
            .map(|(month, ids)| json!({ "month": month, "photo_ids": ids }))
            .collect();
        let photos: Vec<Value> = self.photos.photos.values().map(photo_metadata).collect();
        Ok(json!({ "buckets": buckets, "photos": photos }))
    }

    /// Filename substring search (case-insensitive, timeline order —
    /// the core's rule). Returns matching photo ids only.
    pub fn photos_search(&mut self, query: &str) -> Result<Value> {
        Ok(json!({ "photo_ids": self.photos.search(query) }))
    }

    /// Create an empty album under a caller-supplied id.
    pub fn photos_create_album(&mut self, id: &str, name: &str) -> Result<Value> {
        let album_id = self.photos.create_album(id, name)?;
        let album = self.photos.album(&album_id).expect("just created");
        Ok(json!({ "album": album_metadata(album) }))
    }

    /// Add an existing photo to an album (append; re-adding a member
    /// is the core's no-op). Returns the album's updated view.
    pub fn photos_album_add_photo(&mut self, album_id: &str, photo_id: &str) -> Result<Value> {
        self.photos.album_add_photo(album_id, photo_id)?;
        let album = self.photos.album(album_id).expect("album exists after add");
        Ok(json!({ "album": album_metadata(album) }))
    }

    /// Every album in the session library, in album-id order.
    pub fn photos_list_albums(&mut self) -> Result<Value> {
        let albums: Vec<Value> = self.photos.albums.values().map(album_metadata).collect();
        Ok(json!({ "albums": albums }))
    }

    // -- Wallet (session-held in-memory ledger; no live rails) ---------------

    /// The ledger's asset registry (the core's default set): id,
    /// rail, decimals, and kind for each asset.
    pub fn wallet_list_assets(&mut self) -> Result<Value> {
        let assets: Vec<Value> = self.wallet.assets().map(asset_metadata).collect();
        Ok(json!({ "assets": assets }))
    }

    /// Create a ledger account under a caller-supplied id and owner.
    pub fn wallet_create_account(&mut self, id: &str, owner: &str) -> Result<Value> {
        let account = self.wallet.create_account(id, owner)?;
        Ok(json!({ "account": account_metadata(&account) }))
    }

    /// One account's balance in one asset, as the scaled integer
    /// (string, so i128 range survives JSON) plus the core's canonical
    /// formatted decimal. Unknown account/asset are typed refusals.
    pub fn wallet_balance(&mut self, account: &str, asset: &str) -> Result<Value> {
        self.wallet.account(account)?;
        self.wallet.asset(asset)?;
        let scaled = self.wallet.balance(account, asset);
        let formatted = self.wallet.format_amount(asset, scaled)?;
        Ok(json!({ "account": account, "asset": asset, "scaled": scaled.to_string(), "formatted": formatted }))
    }

    /// Deposit seam: credit `account` with the decimal-string `amount`
    /// of `asset` from the ledger's external system account, through
    /// the core's `confirm_deposit`. Ledger seam only — no rail
    /// observes or moves real funds in this layer.
    pub fn wallet_deposit(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let account = req_str(obj, "account")?;
        let asset = req_str(obj, "asset")?;
        let amount = self.wallet.parse_amount(asset, req_str(obj, "amount")?)?;
        let at = opt_u64(obj, "at")?.unwrap_or(0);
        let memo = opt_str(obj, "memo")?.unwrap_or("ffi deposit");
        let key = opt_str(obj, "idempotency_key")?.map(str::to_string);
        let entry = self.wallet.confirm_deposit(at, account, asset, amount, memo, key)?;
        Ok(json!({ "entry": journal_entry_metadata(&entry) }))
    }

    /// Internal transfer between two ledger accounts (same asset,
    /// decimal-string amount), through the core's `transfer`.
    pub fn wallet_transfer(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let from = req_str(obj, "from")?;
        let to = req_str(obj, "to")?;
        let asset = req_str(obj, "asset")?;
        let amount = self.wallet.parse_amount(asset, req_str(obj, "amount")?)?;
        let at = opt_u64(obj, "at")?.unwrap_or(0);
        let memo = opt_str(obj, "memo")?.unwrap_or("ffi transfer");
        let key = opt_str(obj, "idempotency_key")?.map(str::to_string);
        let entry = self.wallet.transfer(at, from, to, asset, amount, memo, key)?;
        Ok(json!({ "entry": journal_entry_metadata(&entry) }))
    }

    /// Offline destination-address validation for `asset`, through
    /// the core's rail codecs. No network is touched.
    pub fn wallet_validate_address(&mut self, asset: &str, address: &str) -> Result<Value> {
        self.wallet.validate_address(asset, address)?;
        Ok(json!({ "asset": asset, "valid": true }))
    }

    /// The session ledger's journal, in append order.
    pub fn wallet_journal(&mut self) -> Result<Value> {
        let entries: Vec<Value> = self.wallet.journal().iter().map(journal_entry_metadata).collect();
        Ok(json!({ "entries": entries }))
    }

    // -- Assistant (session-held conversation + tool registry) ---------------

    /// Create the session's one assistant conversation. `session_mode`
    /// is `"signed_in"` (the core default) or `"guest"`; `title` is
    /// optional. Creating a second conversation in the same session is
    /// a typed refusal — the session model is one conversation, like
    /// the one wallet ledger and one photos library.
    pub fn assistant_create_conversation(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        if self.assistant_conversation.is_some() {
            return Err(FfiError::invalid_request(
                "an assistant conversation already exists in this session",
            ));
        }
        let id = req_str(obj, "id")?;
        let owner = req_str(obj, "owner")?;
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let mut conversation = il_assistant_core::Conversation::new(id, owner, now);
        conversation.session_mode = match opt_str(obj, "session_mode")? {
            None | Some("signed_in") => il_assistant_core::SessionMode::SignedIn,
            Some("guest") => il_assistant_core::SessionMode::Guest,
            Some(other) => {
                return Err(FfiError::invalid_request(format!(
                    "unknown session_mode {other:?} (expected \"signed_in\" or \"guest\")"
                )))
            }
        };
        conversation.title = opt_str(obj, "title")?.map(str::to_string);
        self.assistant_conversation = Some(conversation);
        let conversation = self.assistant_conversation.as_ref().unwrap();
        Ok(json!({ "conversation": conversation_metadata(conversation) }))
    }

    /// Append one text message (`system` / `user` / `assistant` role)
    /// to the session conversation. The `tool` role is refused here:
    /// tool-result messages are structured data the core's turn driver
    /// appends itself, never free text from the shell.
    pub fn assistant_add_text_message(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = req_str(obj, "id")?.to_string();
        let role = parse_assistant_role(req_str(obj, "role")?)?;
        let text = req_str(obj, "text")?.to_string();
        let conversation = self.assistant_conversation_mut()?;
        let now = opt_i64(obj, "now")?.unwrap_or(conversation.updated_at);
        let message = il_assistant_core::Message::text(id, role, text);
        let view = message_metadata(&message);
        conversation.push(message, now);
        Ok(json!({ "message": view, "message_count": conversation.messages.len() }))
    }

    /// Every message in the session conversation, in stored order,
    /// in the core's own serialized message shape.
    pub fn assistant_list_messages(&mut self) -> Result<Value> {
        let conversation = self.assistant_conversation_mut()?;
        let messages: Vec<Value> = conversation.messages.iter().map(message_metadata).collect();
        Ok(json!({ "messages": messages, "message_count": conversation.messages.len() }))
    }

    /// Per-message and total token estimates, computed by the core's
    /// estimator (chars/4 heuristic — an estimator, not a tokenizer).
    pub fn assistant_estimate_tokens(&mut self) -> Result<Value> {
        let conversation = self.assistant_conversation_mut()?;
        let per_message: Vec<Value> = conversation
            .messages
            .iter()
            .map(|m| json!({ "id": m.id, "tokens": il_assistant_core::estimate_tokens(m) }))
            .collect();
        let total: usize = conversation.messages.iter().map(il_assistant_core::estimate_tokens).sum();
        Ok(json!({ "messages": per_message, "total_tokens": total }))
    }

    /// Assemble the provider-bound context under `budget_tokens`,
    /// by the core's rules (system first and never evicted, most-recent
    /// suffix, tool pairs evicted atomically, orphan results dropped).
    pub fn assistant_assemble_context(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let budget = req_u64(obj, "budget_tokens")? as usize;
        let conversation = self.assistant_conversation_mut()?;
        let assembled = il_assistant_core::assemble(conversation, budget);
        let tokens: usize = assembled.iter().map(il_assistant_core::estimate_tokens).sum();
        let messages: Vec<Value> = assembled.iter().map(message_metadata).collect();
        Ok(json!({ "messages": messages, "message_count": messages.len(), "tokens": tokens }))
    }

    /// Compose a system prompt from `persona` (optional),
    /// `instructions` and `overrides` (string arrays, optional) via
    /// the core's builder, and return its deterministic rendering.
    pub fn assistant_build_system_prompt(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let mut builder = il_assistant_core::SystemPromptBuilder::new();
        if let Some(persona) = opt_str(obj, "persona")? {
            builder = builder.persona(persona);
        }
        for block in opt_str_array(obj, "instructions")? {
            builder = builder.instruction(block);
        }
        for block in opt_str_array(obj, "overrides")? {
            builder = builder.conversation_override(block);
        }
        let prompt = builder.build();
        Ok(json!({ "rendered": prompt.render(), "prompt": serde_json::to_value(&prompt).map_err(|e| FfiError::new("internal", format!("system prompt serialization failed: {e}")))? }))
    }

    /// Register one tool definition in the session registry. A
    /// duplicate name is the core's typed `assistant` error and leaves
    /// the original definition in place.
    pub fn assistant_register_tool(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let def = il_assistant_core::ToolDef {
            name: req_str(obj, "name")?.to_string(),
            description: req_str(obj, "description")?.to_string(),
            params_schema_json: req_str(obj, "params_schema_json")?.to_string(),
        };
        self.assistant_tools.register(def.clone())?;
        Ok(json!({ "tool": tool_def_metadata(&def) }))
    }

    /// Every registered tool definition, in registration order.
    pub fn assistant_list_tools(&mut self) -> Result<Value> {
        let tools: Vec<Value> = self.assistant_tools.defs().iter().map(tool_def_metadata).collect();
        Ok(json!({ "tools": tools }))
    }

    /// Drive one turn through the core's turn loop, using the core's
    /// own `production_provider()`. In this build that provider is
    /// the `NotWiredProvider`, so the outcome is `provider_failed`
    /// with the core's NotWired error after one step and the
    /// conversation is left unchanged — reported as data, never
    /// dressed up as a completion. `model_id`, `temperature` and
    /// `max_tokens` are caller-supplied and passed through untouched,
    /// exactly as the core requires.
    pub fn assistant_run_turn(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let model_id = req_str(obj, "model_id")?.to_string();
        let temperature = obj
            .get("temperature")
            .and_then(Value::as_f64)
            .ok_or_else(|| FfiError::invalid_request("missing or non-number field \"temperature\""))?
            as f32;
        let max_tokens = u32::try_from(req_u64(obj, "max_tokens")?).map_err(|_| {
            FfiError::invalid_request("field \"max_tokens\" is out of range")
        })?;
        let mode = match opt_str(obj, "mode")? {
            None | Some("fast") => il_assistant_core::AssistantMode::Fast,
            Some("thinking") => il_assistant_core::AssistantMode::Thinking,
            Some(other) => {
                return Err(FfiError::invalid_request(format!(
                    "unknown mode {other:?} (expected \"fast\" or \"thinking\")"
                )))
            }
        };
        let web_search = if opt_bool(obj, "web_search")?.unwrap_or(false) {
            il_assistant_core::WebSearchPolicy::on()
        } else {
            il_assistant_core::WebSearchPolicy::off()
        };
        let budget = opt_u64(obj, "context_budget_tokens")?.unwrap_or(4096) as usize;
        let max_steps = opt_u64(obj, "max_steps")?.unwrap_or(4) as usize;
        let tools = self.assistant_tools.clone();
        let conversation = self.assistant_conversation_mut()?;
        let now = opt_i64(obj, "now")?.unwrap_or(conversation.updated_at);
        let outcome = il_assistant_core::run_turn(
            &il_assistant_core::production_provider(),
            conversation,
            &tools,
            &NoToolsExecutor,
            &model_id,
            temperature,
            max_tokens,
            mode,
            web_search,
            budget,
            max_steps,
            now,
        );
        let view = match outcome {
            il_assistant_core::TurnOutcome::Completed { answer, steps } => {
                json!({ "outcome": "completed", "answer": answer, "steps": steps })
            }
            il_assistant_core::TurnOutcome::MaxStepsExhausted { steps } => {
                json!({ "outcome": "max_steps_exhausted", "steps": steps })
            }
            il_assistant_core::TurnOutcome::ToolErrorStopped { tool_name, error, steps } => {
                json!({ "outcome": "tool_error_stopped", "tool_name": tool_name, "error": error, "steps": steps })
            }
            il_assistant_core::TurnOutcome::ProviderFailed { error, steps } => {
                json!({ "outcome": "provider_failed", "error": error.to_string(), "steps": steps })
            }
        };
        let mut view = view;
        view["message_count"] = json!(conversation.messages.len());
        Ok(view)
    }


    // -- Docs (session-held history + comment store) --------------------------

    /// Create the session's one document. Required: `id`, `owner`,
    /// `title`. Optional: `now` (unix seconds, default 0),
    /// `drive_node_id` (the core's opaque Drive reference string —
    /// no Drive sync exists in this layer). A second create in the
    /// same session is a typed refusal, like the one conversation,
    /// one wallet ledger and one photos library.
    pub fn docs_create_document(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        if self.docs_history.is_some() {
            return Err(FfiError::invalid_request(
                "a document already exists in this session",
            ));
        }
        let mut doc = il_docs_core::Document::new(
            req_str(obj, "id")?,
            req_str(obj, "owner")?,
            req_str(obj, "title")?,
            opt_i64(obj, "now")?.unwrap_or(0),
        );
        doc.drive_node_id = opt_str(obj, "drive_node_id")?.map(str::to_string);
        self.docs_history = Some(il_docs_core::DocHistory::new(doc));
        self.docs_document()
    }

    /// The current document in the core's own serialized shape, plus
    /// the history version (the number of logged ops).
    pub fn docs_document(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        Ok(json!({ "document": document_value(history.document())?, "version": history.version() }))
    }

    /// Validate and apply one operation, given in the core's own
    /// serialized `Op` shape under `op` (e.g.
    /// `{"op":"insert_block","index":0,"block":{...},"actor":...,"lamport":1}`).
    /// All bounds and block invariants are the core's; a rejected op
    /// is its typed `docs` error and leaves the document and log
    /// unchanged. A value that is not an `Op` object at all is
    /// `invalid_request`.
    pub fn docs_apply_op(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let raw = obj
            .get("op")
            .ok_or_else(|| FfiError::invalid_request("missing required field \"op\""))?;
        let op: il_docs_core::Op = serde_json::from_value(raw.clone()).map_err(|e| {
            FfiError::invalid_request(format!("op is not a valid il-docs-core Op object: {e}"))
        })?;
        self.docs_history_mut()?.apply_op(op)?;
        self.docs_document()
    }

    /// Undo the most recent logged op as `actor` at `lamport`, where
    /// the core defines an inverse (text insert/delete). Block and
    /// format ops are the core's typed `UnsupportedUndo` (`docs`)
    /// and leave the history unchanged — never a silent no-op.
    /// Returns the inverse op the core applied, plus the document.
    pub fn docs_undo_last(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let actor = req_str(obj, "actor")?.to_string();
        let lamport = req_u64(obj, "lamport")?;
        let history = self.docs_history_mut()?;
        let inverse = history.undo_last(&actor, lamport)?;
        Ok(json!({
            "inverse_op": serde_json::to_value(&inverse).map_err(|e| FfiError::new("internal", format!("op serialization failed: {e}")))?,
            "document": document_value(history.document())?,
            "version": history.version(),
        }))
    }

    /// The document reconstructed by the core at history `version`
    /// (replay of the first `version` logged ops). A version past
    /// the log is the core's typed `docs` error.
    pub fn docs_snapshot_at(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let version = req_u64(obj, "version")?;
        let doc = self.docs_history_mut()?.snapshot_at(version)?;
        Ok(json!({ "document": document_value(&doc)?, "version": version }))
    }

    /// Every logged op, in log order, in the core's serialized shape.
    pub fn docs_log(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        Ok(json!({
            "ops": serde_json::to_value(history.log()).map_err(|e| FfiError::new("internal", format!("log serialization failed: {e}")))?,
            "version": history.version(),
        }))
    }

    /// The core's Markdown export of the current document.
    pub fn docs_export_markdown(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        Ok(json!({ "markdown": il_docs_core::to_markdown(history.document()) }))
    }

    /// The core's minimal-HTML export (its own escaping discipline).
    pub fn docs_export_html(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        Ok(json!({ "html": il_docs_core::to_html(history.document()) }))
    }

    /// The core's .docx emit (base64), with its named lossy mappings
    /// (lists as literal-prefix paragraphs, reference-only images as
    /// placeholder text) — exactly as the core documents them.
    pub fn docs_export_docx(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        let bytes = il_docs_core::to_docx(history.document());
        Ok(json!({ "docx_b64": B64.encode(&bytes), "bytes": bytes.len() }))
    }

    /// The core's PDF export (base64) plus the characters its print
    /// pipeline had to substitute, reported by the core itself —
    /// substitutions are named, never hidden.
    pub fn docs_export_pdf(&mut self) -> Result<Value> {
        let history = self.docs_history_mut()?;
        let bytes = il_docs_core::to_pdf(history.document());
        let substituted: Vec<String> = il_docs_core::pdf_substituted_characters(history.document())
            .into_iter()
            .map(|c| c.to_string())
            .collect();
        Ok(json!({ "pdf_b64": B64.encode(&bytes), "bytes": bytes.len(), "substituted_characters": substituted }))
    }

    /// Add one block-anchored comment to the session document.
    /// Required: `id`, `block`, `author`, `text`. Optional: `at`
    /// (unix seconds, default 0) and `range` as `[start, end]`
    /// character offsets — best-effort under edits, exactly as the
    /// core documents its anchors. The comment's document id is the
    /// session document's, never caller-asserted.
    pub fn docs_add_comment(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let doc_id = self.docs_history_mut()?.document().id.clone();
        let range = match obj.get("range") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) if items.len() == 2 => {
                let start = items[0].as_u64().ok_or_else(|| {
                    FfiError::invalid_request("field \"range\" must be [start, end] character offsets")
                })? as usize;
                let end = items[1].as_u64().ok_or_else(|| {
                    FfiError::invalid_request("field \"range\" must be [start, end] character offsets")
                })? as usize;
                Some((start, end))
            }
            Some(_) => {
                return Err(FfiError::invalid_request(
                    "field \"range\" must be [start, end] character offsets",
                ))
            }
        };
        let comment = il_docs_core::Comment {
            id: req_str(obj, "id")?.to_string(),
            doc_id,
            block: req_u64(obj, "block")? as usize,
            range,
            author: req_str(obj, "author")?.to_string(),
            text: req_str(obj, "text")?.to_string(),
            at: opt_i64(obj, "at")?.unwrap_or(0),
            resolved: false,
            replies: Vec::new(),
        };
        let view = comment_value(&comment)?;
        self.docs_comments.add(comment);
        Ok(json!({ "comment": view }))
    }

    /// Every comment on the session document, in stored order.
    pub fn docs_list_comments(&mut self) -> Result<Value> {
        let doc_id = self.docs_history_mut()?.document().id.clone();
        let comments: Vec<Value> = self
            .docs_comments
            .for_doc(&doc_id)
            .into_iter()
            .map(comment_value)
            .collect::<Result<Vec<Value>>>()?;
        Ok(json!({ "comments": comments }))
    }

    /// Append a reply (`author`, `text`, optional `at`) to comment
    /// `id`. An unknown id is the core's typed `docs` error.
    pub fn docs_reply_comment(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        self.docs_history_mut()?;
        let id = req_str(obj, "id")?.to_string();
        let reply = il_docs_core::Reply {
            author: req_str(obj, "author")?.to_string(),
            text: req_str(obj, "text")?.to_string(),
            at: opt_i64(obj, "at")?.unwrap_or(0),
        };
        self.docs_comments.reply(&id, reply)?;
        let comment = self.docs_comments.get(&id).unwrap();
        Ok(json!({ "comment": comment_value(comment)? }))
    }

    /// Mark comment `id` resolved, through the core store. An
    /// unknown id is the core's typed `docs` error.
    pub fn docs_resolve_comment(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        self.docs_history_mut()?;
        let id = req_str(obj, "id")?.to_string();
        self.docs_comments.resolve(&id)?;
        let comment = self.docs_comments.get(&id).unwrap();
        Ok(json!({ "comment": comment_value(comment)? }))
    }

    // -- Meet (session-held meeting + participants + join tokens) ------------
    //
    // The scheduling/lifecycle slice of `il-meet-core` only. The
    // session is the organizer's local record: it carries no
    // authenticated Meet account, so the core's accountless-host plan
    // caps govern duration and participants, and no request field can
    // raise them. Host controls (start/end/lock/admit/deny/remove,
    // token issue) act on the session's own meeting exactly as the
    // core's state machines allow; a joiner's role is derived from
    // the token or password presented, never asserted. Nothing here
    // connects media: tracks/frames, transport, chat keys, recording
    // storage and calendar sync are named remainders (crate docs).

    /// Create the session's one meeting. Required: `tenant`,
    /// `organizer`, `title`, `scheduled_start`, `scheduled_end` (unix
    /// seconds). Optional: `now` (default 0), `waiting_room` (default
    /// false), `mute_on_entry` (default false), `recording_mode`
    /// (`"off"` / `"manual"` / `"auto"`, core default manual),
    /// `room_id`, `series_id`, `recurrence_note` (the core's opaque
    /// references — no room or calendar service exists in this
    /// layer), and `password`, which crosses only into the core's own
    /// SHA-256 verifier and is never returned in any form; an empty
    /// password string is a typed refusal, never a silent downgrade
    /// to a passwordless meeting. The window must fit the
    /// accountless-host duration cap (the core's typed `meet` error
    /// otherwise, with nothing stored). A second create in the same
    /// session is a typed refusal, like the one document.
    pub fn meet_create_meeting(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        if self.meet.is_some() {
            return Err(FfiError::invalid_request(
                "a meeting already exists in this session",
            ));
        }
        let password = opt_str(obj, "password")?;
        if password == Some("") {
            return Err(FfiError::invalid_request(
                "field \"password\" must not be empty (omit it for a passwordless meeting)",
            ));
        }
        let settings = il_meet_core::MeetingSettings {
            mute_on_entry: opt_bool(obj, "mute_on_entry")?.unwrap_or(false),
            recording_mode: match opt_str(obj, "recording_mode")? {
                None => il_meet_core::MeetingSettings::default().recording_mode,
                Some(name) => parse_recording_mode(name)?,
            },
        };
        let meeting = il_meet_core::Meeting::new(
            req_str(obj, "tenant")?,
            req_str(obj, "organizer")?,
            req_str(obj, "title")?,
            req_i64(obj, "scheduled_start")?,
            req_i64(obj, "scheduled_end")?,
            opt_str(obj, "room_id")?.map(str::to_string),
            opt_str(obj, "series_id")?.map(str::to_string),
            opt_str(obj, "recurrence_note")?.map(str::to_string),
            password,
            opt_bool(obj, "waiting_room")?.unwrap_or(false),
            settings,
            opt_i64(obj, "now")?.unwrap_or(0),
        )?;
        meeting.check_duration(&il_meet_core::PlanCaps::accountless_host())?;
        self.meet = Some(MeetState { meeting, participants: Vec::new(), tokens: Vec::new() });
        self.meet_meeting()
    }

    /// The session meeting's shell view: schedule, settings, lifecycle
    /// state, recurrence and the caps in force. `password_protected`
    /// is a boolean only — neither the password nor its hash crosses.
    pub fn meet_meeting(&mut self) -> Result<Value> {
        let state = self.meet_mut()?;
        Ok(json!({ "meeting": meeting_value(&state.meeting) }))
    }

    /// Update the host-controlled settings present in the request:
    /// `waiting_room`, `mute_on_entry`, `recording_mode`. Absent
    /// fields keep their current values; an unknown recording mode is
    /// `invalid_request` and changes nothing.
    pub fn meet_update_settings(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let waiting_room = opt_bool(obj, "waiting_room")?;
        let mute_on_entry = opt_bool(obj, "mute_on_entry")?;
        let recording_mode = match opt_str(obj, "recording_mode")? {
            None => None,
            Some(name) => Some(parse_recording_mode(name)?),
        };
        let meeting = &mut self.meet_mut()?.meeting;
        if let Some(v) = waiting_room {
            meeting.waiting_room = v;
        }
        if let Some(v) = mute_on_entry {
            meeting.settings.mute_on_entry = v;
        }
        if let Some(v) = recording_mode {
            meeting.settings.recording_mode = v;
        }
        self.meet_meeting()
    }

    /// Attach the core's structured recurrence rule: `frequency`
    /// (`"daily"` / `"weekly"`), `interval` (default 1), and exactly
    /// one of `count` or `until` (unix seconds) — both or neither is
    /// `invalid_request`, because the core's end condition is an enum
    /// and the conflict must stay unrepresentable. Rule validation
    /// (interval/count bounds, the series cap) is the core's typed
    /// `meet` error and leaves the meeting unchanged.
    pub fn meet_set_recurrence(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let frequency = match req_str(obj, "frequency")? {
            "daily" => il_meet_core::RecurrenceFreq::Daily,
            "weekly" => il_meet_core::RecurrenceFreq::Weekly,
            other => {
                return Err(FfiError::invalid_request(format!(
                    "unknown recurrence frequency {other:?} (expected \"daily\" or \"weekly\")"
                )))
            }
        };
        let end = match (opt_u32(obj, "count")?, opt_i64(obj, "until")?) {
            (Some(count), None) => il_meet_core::RecurrenceEnd::Count(count),
            (None, Some(until)) => il_meet_core::RecurrenceEnd::Until(until),
            _ => {
                return Err(FfiError::invalid_request(
                    "recurrence needs exactly one of \"count\" or \"until\"",
                ))
            }
        };
        let rule = il_meet_core::MeetingRecurrence {
            frequency,
            interval: opt_u32(obj, "interval")?.unwrap_or(1),
            end,
        };
        self.meet_mut()?.meeting.set_recurrence(rule)?;
        self.meet_meeting()
    }

    /// The meeting's occurrence windows from the core: the full series
    /// set when a rule is attached, its own single window otherwise.
    pub fn meet_occurrences(&mut self) -> Result<Value> {
        let windows = self.meet_mut()?.meeting.occurrence_windows()?;
        let windows: Vec<Value> = windows
            .into_iter()
            .map(|(start, end)| json!({ "start": start, "end": end }))
            .collect();
        Ok(json!({ "occurrences": windows }))
    }

    /// Scheduled -> Active at `now` (default 0), through the core.
    /// A record transition only — no media connects. Starting an
    /// active or ended meeting is the core's typed `meet` error.
    pub fn meet_start(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        self.meet_mut()?.meeting.start(now)?;
        self.meet_meeting()
    }

    /// Active -> Ended at `now` (default 0), through the core.
    pub fn meet_end(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        self.meet_mut()?.meeting.end(now)?;
        self.meet_meeting()
    }

    /// Set the host lock (`locked`, required boolean). While locked,
    /// `meet.join` refuses everyone except a co-host token holder,
    /// exactly the meet service's rule over the core's flag.
    pub fn meet_set_locked(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let locked = opt_bool(obj, "locked")?.ok_or_else(|| {
            FfiError::invalid_request("missing required field \"locked\"")
        })?;
        self.meet_mut()?.meeting.locked = locked;
        self.meet_meeting()
    }

    /// Issue one join capability token through the core: `role`
    /// (`"guest"` default / `"participant"` / `"co_host"`), `ttl_secs`
    /// (required, positive), `now` (default 0). The raw token is in
    /// this response exactly once, as the core defines it — only its
    /// SHA-256 record is held by the session, and no later method
    /// returns the raw value again.
    pub fn meet_issue_join_token(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let role = parse_meet_role(opt_str(obj, "role")?.unwrap_or("guest"))?;
        let ttl_secs = req_i64(obj, "ttl_secs")?;
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let (record, raw) = il_meet_core::issue_join_token(&state.meeting, role, ttl_secs, now)?;
        let view = json!({
            "token_id": record.id,
            "token": raw,
            "role": meet_role_name(record.role),
            "created_at": record.created_at,
            "expires_at": record.expires_at,
        });
        state.tokens.push(record);
        Ok(view)
    }

    /// Validate a presented raw `token` at `now` (default 0) against
    /// the session meeting, through the core: unknown, revoked and
    /// expired tokens are its typed `meet` errors. Returns the token
    /// record's id, role and expiry — the raw token is not echoed.
    pub fn meet_validate_join_token(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let raw = req_str(obj, "token")?.to_string();
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let record =
            il_meet_core::validate_join_token(&state.tokens, &raw, &state.meeting.id, now)?;
        Ok(json!({
            "token_id": record.id,
            "role": meet_role_name(record.role),
            "expires_at": record.expires_at,
        }))
    }

    /// Revoke a join token by `token_id`, through the core. An unknown
    /// id is its typed `meet` error.
    pub fn meet_revoke_join_token(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let token_id = req_str(obj, "token_id")?.to_string();
        let state = self.meet_mut()?;
        il_meet_core::revoke_join_token(&mut state.tokens, &token_id)?;
        Ok(json!({ "token_id": token_id, "revoked": true }))
    }

    /// Join the session meeting as `display_name` at `now` (default
    /// 0), mirroring the meet service's credential rules over the
    /// core: a presented `token` is validated by the core and its
    /// record fixes the role; otherwise a password-protected meeting
    /// requires the correct `password` (the core's verifier) and
    /// admits a participant; a passwordless meeting admits a guest.
    /// There is deliberately no `role`, `is_host` or identity field —
    /// privilege comes from the credential, never the caller. A
    /// locked meeting refuses everyone except a co-host token holder,
    /// a denied participant's token cannot re-request, the waiting
    /// room and its co-host bypass are the core's, and a direct
    /// admission must fit the accountless-host participant cap.
    pub fn meet_join(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let display_name = req_str(obj, "display_name")?.to_string();
        let raw_token = opt_str(obj, "token")?.map(str::to_string);
        let password = opt_str(obj, "password")?.map(str::to_string);
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let (role, token_id) = if let Some(raw) = &raw_token {
            let record =
                il_meet_core::validate_join_token(&state.tokens, raw, &state.meeting.id, now)?;
            (record.role, Some(record.id.clone()))
        } else if state.meeting.password_hash.is_some() {
            state.meeting.verify_password(password.as_deref())?;
            (il_meet_core::Role::Participant, None)
        } else {
            (il_meet_core::Role::Guest, None)
        };
        if state.meeting.locked && role != il_meet_core::Role::CoHost {
            return Err(il_meet_core::MeetError::MeetingLocked.into());
        }
        if let Some(tid) = &token_id {
            if state.participants.iter().any(|p| {
                p.token_id.as_deref() == Some(tid.as_str())
                    && p.state == il_meet_core::ParticipantState::Denied
            }) {
                return Err(il_meet_core::MeetError::ParticipantDenied.into());
            }
        }
        let mut participant = il_meet_core::Participant::invited(
            &state.meeting,
            &display_name,
            role,
            false,
            token_id,
        )?;
        // A join the waiting room will not hold is an admission, so
        // the participant cap is checked before the core transition:
        // a refused join stores no participant record.
        if !state.meeting.waiting_room || participant.bypasses_waiting_room() {
            il_meet_core::check_participant_cap(
                &il_meet_core::PlanCaps::accountless_host(),
                admitted_count(state),
            )?;
        }
        participant.request_join(&state.meeting, now)?;
        let view = participant_value(&participant);
        state.participants.push(participant);
        Ok(json!({ "participant": view }))
    }

    /// Every participant record on the session meeting, in join order.
    pub fn meet_list_participants(&mut self) -> Result<Value> {
        let state = self.meet_mut()?;
        let participants: Vec<Value> = state.participants.iter().map(participant_value).collect();
        Ok(json!({ "participants": participants }))
    }

    /// Admit a waiting participant (`participant_id`) at `now`
    /// (default 0). The accountless-host participant cap is checked
    /// first; admitting anyone not in the waiting room is the core's
    /// typed illegal transition.
    pub fn meet_admit_participant(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = req_str(obj, "participant_id")?.to_string();
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let idx = participant_index(state, &id)?;
        if state.participants[idx].state == il_meet_core::ParticipantState::JoinRequested {
            il_meet_core::check_participant_cap(
                &il_meet_core::PlanCaps::accountless_host(),
                admitted_count(state),
            )?;
        }
        state.participants[idx].admit(now)?;
        Ok(json!({ "participant": participant_value(&state.participants[idx]) }))
    }

    /// Deny a waiting participant through the core, revoking the join
    /// token they presented so the same credential cannot re-request
    /// (the core rule, the service's arm).
    pub fn meet_deny_participant(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = req_str(obj, "participant_id")?.to_string();
        let state = self.meet_mut()?;
        let idx = participant_index(state, &id)?;
        state.participants[idx].deny()?;
        if let Some(tid) = state.participants[idx].token_id.clone() {
            let _ = il_meet_core::revoke_join_token(&mut state.tokens, &tid);
        }
        Ok(json!({ "participant": participant_value(&state.participants[idx]) }))
    }

    /// Host removal at `now` (default 0): the core's removal
    /// transition, then the meeting's membership epoch bumps exactly
    /// as the core records it. No tracks or chat keys exist in this
    /// layer to end or re-key — named remainders, not claimed effects.
    pub fn meet_remove_participant(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = req_str(obj, "participant_id")?.to_string();
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let idx = participant_index(state, &id)?;
        state.participants[idx].remove(now)?;
        state.meeting.record_participant_removal();
        Ok(json!({
            "participant": participant_value(&state.participants[idx]),
            "membership_epoch": state.meeting.membership_epoch,
        }))
    }

    /// An admitted participant leaves at `now` (default 0), through
    /// the core; any other state is its typed illegal transition.
    pub fn meet_leave_participant(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = req_str(obj, "participant_id")?.to_string();
        let now = opt_i64(obj, "now")?.unwrap_or(0);
        let state = self.meet_mut()?;
        let idx = participant_index(state, &id)?;
        state.participants[idx].leave(now)?;
        Ok(json!({ "participant": participant_value(&state.participants[idx]) }))
    }


    // -- Mail (session-held mailbox model) ----------------------------------
    //
    // The il-mail-core mailbox model only: folders, labels, stored
    // messages, search, threading, the draft/send-queue state machine,
    // storage sums and the core's deterministic phishing analysis.
    // Nothing here opens a socket or claims delivery — transport,
    // server sync, E2EE, attachment blobs, MIME import/export and
    // persistence are named remainders (crate docs). One session
    // invariant is added over the core, stated plainly: a message id
    // already stored in this mailbox is refused, because the core's
    // add_message does not check id uniqueness and every id-addressed
    // method here would otherwise be ambiguous.

    /// Create the session's one mailbox for non-empty `owner`, with
    /// the core's seven system folders. A second create is a typed
    /// refusal, like the one document and one meeting.
    pub fn mail_create_mailbox(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        if self.mail.is_some() {
            return Err(FfiError::invalid_request("a mailbox already exists in this session"));
        }
        let owner = req_str(obj, "owner")?;
        if owner.trim().is_empty() {
            return Err(FfiError::invalid_request("field \"owner\" must not be empty"));
        }
        self.mail = Some(il_mail_core::Mailbox::new(owner.to_string()));
        let mb = self.mail_mut()?;
        Ok(json!({ "owner": mb.owner, "folders": mail_folders_value(mb)? }))
    }

    pub fn mail_list_folders(&mut self) -> Result<Value> {
        Ok(json!({ "folders": mail_folders_value(self.mail_mut()?)? }))
    }

    /// Create a custom folder `name`, optionally under `parent_id`.
    /// Name, parent and sibling-conflict rules are the core's.
    pub fn mail_create_folder(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let name = req_str(obj, "name")?.to_string();
        let parent = opt_str(obj, "parent_id")?.map(|s| il_mail_core::FolderId(s.to_string()));
        let mb = self.mail_mut()?;
        let id = mb.create_folder(&name, parent)?;
        Ok(json!({ "folder": mail_folder_value(mb.folder(&id).unwrap())? }))
    }

    pub fn mail_rename_folder(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::FolderId(req_str(obj, "id")?.to_string());
        let name = req_str(obj, "name")?.to_string();
        let mb = self.mail_mut()?;
        mb.rename_folder(&id, &name)?;
        Ok(json!({ "folder": mail_folder_value(mb.folder(&id).unwrap())? }))
    }

    /// Move a custom folder under `parent_id`; absent/null means the
    /// root. System-folder and cycle rules are the core's.
    pub fn mail_move_folder(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::FolderId(req_str(obj, "id")?.to_string());
        let parent = opt_str(obj, "parent_id")?.map(|s| il_mail_core::FolderId(s.to_string()));
        let mb = self.mail_mut()?;
        mb.move_folder(&id, parent)?;
        Ok(json!({ "folder": mail_folder_value(mb.folder(&id).unwrap())? }))
    }

    /// Delete an empty custom folder; a system or non-empty folder
    /// is the core's typed `mail` error and nothing is removed.
    pub fn mail_delete_folder(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::FolderId(req_str(obj, "id")?.to_string());
        self.mail_mut()?.delete_folder(&id)?;
        Ok(json!({ "deleted": id.as_str() }))
    }

    pub fn mail_list_labels(&mut self) -> Result<Value> {
        let mb = self.mail_mut()?;
        let mut labels = Vec::new();
        for l in &mb.labels { labels.push(mail_label_value(l)?); }
        Ok(json!({ "labels": labels }))
    }

    pub fn mail_create_label(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let name = req_str(obj, "name")?.to_string();
        let mb = self.mail_mut()?;
        let id = mb.create_label(&name)?;
        Ok(json!({ "label": mail_label_value(mb.label(&id).unwrap())? }))
    }

    /// Delete a label; the core also removes it from every message.
    pub fn mail_delete_label(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::LabelId(req_str(obj, "id")?.to_string());
        self.mail_mut()?.delete_label(&id)?;
        Ok(json!({ "deleted": id.as_str() }))
    }

    /// Store `message`, in the core's own serialized `Message`
    /// shape. Folder/label/Message-ID validation and the zero-size
    /// computation are the core's; attachment entries are descriptors
    /// as the core models them — no blob is fetched or uploaded here.
    pub fn mail_add_message(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let message = mail_message_from(obj)?;
        let mb = self.mail_mut()?;
        mail_refuse_duplicate_id(mb, &message.id)?;
        let id = mb.add_message(message)?;
        mail_message_result(mb, &id)
    }

    /// Store `message` as a draft: the core forces Drafts + Draft
    /// status whatever folder/status the request carried.
    pub fn mail_create_draft(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let message = mail_message_from(obj)?;
        let mb = self.mail_mut()?;
        mail_refuse_duplicate_id(mb, &message.id)?;
        let id = mb.create_draft(message)?;
        mail_message_result(mb, &id)
    }

    pub fn mail_get_message(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        mail_message_result(self.mail_mut()?, &id)
    }

    /// Stored messages in storage order, optionally only those in
    /// `folder_id` (an unknown folder is the core's typed error,
    /// never an empty list pretending the folder exists).
    /// `mail.search` is the deterministically ordered query surface.
    pub fn mail_list_messages(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let folder = opt_str(obj, "folder_id")?.map(|s| il_mail_core::FolderId(s.to_string()));
        let mb = self.mail_mut()?;
        if let Some(f) = &folder {
            if mb.folder(f).is_none() { return Err(il_mail_core::MailError::FolderNotFound.into()); }
        }
        let mut messages = Vec::new();
        for m in &mb.messages {
            if folder.as_ref().is_none_or(|f| &m.folder_id == f) { messages.push(mail_message_value(m)?); }
        }
        Ok(json!({ "messages": messages }))
    }

    pub fn mail_move_message(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let folder = il_mail_core::FolderId(req_str(obj, "folder_id")?.to_string());
        let mb = self.mail_mut()?;
        mb.move_message(&id, &folder)?;
        mail_message_result(mb, &id)
    }

    /// Update the flags present in the request (`read`, `starred`,
    /// `answered`); absent flags keep their current values.
    pub fn mail_set_flags(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let (read, starred, answered) = (opt_bool(obj, "read")?, opt_bool(obj, "starred")?, opt_bool(obj, "answered")?);
        let mb = self.mail_mut()?;
        let mut flags = mb.message(&id).ok_or(il_mail_core::MailError::MessageNotFound)?.flags;
        if let Some(v) = read { flags.read = v; }
        if let Some(v) = starred { flags.starred = v; }
        if let Some(v) = answered { flags.answered = v; }
        mb.set_flags(&id, flags)?;
        mail_message_result(mb, &id)
    }

    /// Apply `label_id` to a message (idempotent; never moves it).
    pub fn mail_apply_label(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let label = il_mail_core::LabelId(req_str(obj, "label_id")?.to_string());
        let mb = self.mail_mut()?;
        mb.apply_label(&id, &label)?;
        mail_message_result(mb, &id)
    }

    pub fn mail_remove_label(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let label = il_mail_core::LabelId(req_str(obj, "label_id")?.to_string());
        let mb = self.mail_mut()?;
        mb.remove_label(&id, &label)?;
        mail_message_result(mb, &id)
    }

    /// The core's `SearchQuery`, field for field: `text` (default
    /// empty = match all), `folder_id`, `label_id`, `has_attachment`,
    /// `unread_only` (default false), `date_from`, `date_to`
    /// (inclusive unix seconds). Ordering is the core's: date
    /// descending, id ascending.
    pub fn mail_search(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let query = il_mail_core::SearchQuery {
            text: opt_str(obj, "text")?.unwrap_or("").to_string(),
            folder_id: opt_str(obj, "folder_id")?.map(|s| il_mail_core::FolderId(s.to_string())),
            label_id: opt_str(obj, "label_id")?.map(|s| il_mail_core::LabelId(s.to_string())),
            has_attachment: opt_bool(obj, "has_attachment")?,
            unread_only: opt_bool(obj, "unread_only")?.unwrap_or(false),
            date_from: opt_i64(obj, "date_from")?,
            date_to: opt_i64(obj, "date_to")?,
        };
        let mb = self.mail_mut()?;
        let mut messages = Vec::new();
        for m in &mb.search(&query) { messages.push(mail_message_value(m)?); }
        Ok(json!({ "messages": messages }))
    }

    /// All threads by the core's header-graph + subject-fallback
    /// rules, in its deterministic order.
    pub fn mail_threads(&mut self) -> Result<Value> {
        let mb = self.mail_mut()?;
        let mut threads = Vec::new();
        for t in &mb.threads() {
            threads.push(serde_json::to_value(t).map_err(|e| FfiError::new("internal", format!("thread serialization failed: {e}")))?);
        }
        Ok(json!({ "threads": threads }))
    }

    /// Draft/Failed → Queued at `now`, through the core's send
    /// validation (recipient, sender, 100-recipient cap). State
    /// only: nothing is transmitted by this layer.
    pub fn mail_queue_send(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let now = req_i64(obj, "now")?;
        let mb = self.mail_mut()?;
        mb.queue_send(&id, now)?;
        mail_message_result(mb, &id)
    }

    /// Queued → Sent at `now`. This records the core state a real
    /// transport would report back; it is not delivery proof and no
    /// transport exists in this layer.
    pub fn mail_mark_sent(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let now = req_i64(obj, "now")?;
        let mb = self.mail_mut()?;
        mb.mark_sent(&id, now)?;
        mail_message_result(mb, &id)
    }

    /// Queued → Failed at `now`; the message stays in Outbox.
    pub fn mail_mark_failed(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let now = req_i64(obj, "now")?;
        let mb = self.mail_mut()?;
        mb.mark_failed(&id, now)?;
        mail_message_result(mb, &id)
    }

    /// The core's storage sums: total bytes plus every folder's sum
    /// (empty folders included, folder-id order).
    pub fn mail_sizes(&mut self) -> Result<Value> {
        let mb = self.mail_mut()?;
        let folders: Vec<Value> = mb.size_by_folder().iter()
            .map(|(id, bytes)| json!({ "folder_id": id.as_str(), "bytes": bytes })).collect();
        Ok(json!({ "total_bytes": mb.total_size(), "folders": folders }))
    }

    /// The core's deterministic phishing report for a stored message
    /// (display-name and rendered-link rules; the model carries no
    /// Reply-To, exactly as the core documents).
    pub fn mail_analyze_phishing(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_mail_core::MessageId(req_str(obj, "id")?.to_string());
        let mb = self.mail_mut()?;
        let message = mb.message(&id).ok_or(il_mail_core::MailError::MessageNotFound)?;
        let report = il_mail_core::analyze_message_phishing(message);
        Ok(json!({ "report": serde_json::to_value(&report).map_err(|e| FfiError::new("internal", format!("phishing report serialization failed: {e}")))? }))
    }

    // -- Drive sync model (session-held metadata model) ----------------------
    //
    // The il-drive-core metadata model only: nodes, tree invariants,
    // ACLs, share links, trash and quota accounting, in session memory.
    // Nothing here syncs, persists or touches a blob — sync transport,
    // server reconciliation, blob storage and the drive service are
    // named remainders (crate docs), as is the core's service-only
    // import_share_link. Where the core answers an unknown id with an
    // empty/zero/None that would pretend the node exists (children,
    // subtree bytes, effective role, ACL entries), this layer states
    // the core's own NotFound instead.

    /// Create a folder `name` for `owner_id`, optionally under
    /// `parent_id`, stamped `now` (unix seconds, caller-supplied as
    /// the core defines). Name, parent and owner rules are the core's.
    pub fn drive_create_folder(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner_id")?.to_string();
        let name = req_str(obj, "name")?.to_string();
        let parent = opt_str(obj, "parent_id")?.map(|s| il_drive_core::NodeId(s.to_string()));
        let now = req_i64(obj, "now")?;
        let id = self.drive.create_folder(&owner, parent, &name, now)?;
        drive_node_result(&self.drive, &id)
    }

    /// Create a file node: `size_bytes` plus the opaque `blob_ref`
    /// the caller holds. The model stores no blob bytes and this
    /// layer uploads nothing.
    pub fn drive_create_file(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner_id")?.to_string();
        let name = req_str(obj, "name")?.to_string();
        let parent = opt_str(obj, "parent_id")?.map(|s| il_drive_core::NodeId(s.to_string()));
        let size = req_u64(obj, "size_bytes")?;
        let blob_ref = req_str(obj, "blob_ref")?.to_string();
        let now = req_i64(obj, "now")?;
        let id = self.drive.create_file(&owner, parent, &name, size, &blob_ref, now)?;
        drive_node_result(&self.drive, &id)
    }

    pub fn drive_get_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        drive_node_result(&self.drive, &id)
    }

    /// Direct children of `parent_id` (absent/null = root level),
    /// trashed and live alike exactly as the core returns them;
    /// callers filter on `trashed`. An unknown parent is NotFound,
    /// never an empty list pretending it exists.
    pub fn drive_list_children(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let parent = opt_str(obj, "parent_id")?.map(|s| il_drive_core::NodeId(s.to_string()));
        if let Some(pid) = &parent {
            if self.drive.get(pid).is_none() { return Err(il_drive_core::DriveError::NotFound.into()); }
        }
        let mut nodes = Vec::new();
        for n in self.drive.children(parent.as_ref()) { nodes.push(drive_node_value(n)?); }
        Ok(json!({ "nodes": nodes }))
    }

    pub fn drive_rename_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let name = req_str(obj, "name")?.to_string();
        let now = req_i64(obj, "now")?;
        self.drive.rename(&id, &name, now)?;
        drive_node_result(&self.drive, &id)
    }

    /// Move a node under `parent_id`; absent/null means root level.
    /// Cycle, trashed, owner and name rules are the core's.
    pub fn drive_move_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let parent = opt_str(obj, "parent_id")?.map(|s| il_drive_core::NodeId(s.to_string()));
        let now = req_i64(obj, "now")?;
        self.drive.move_node(&id, parent, now)?;
        drive_node_result(&self.drive, &id)
    }

    /// Trash a node and its subtree (the core's trash-group
    /// semantics: nodes already trashed on their own stay their own).
    pub fn drive_trash_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let now = req_i64(obj, "now")?;
        self.drive.trash(&id, now)?;
        drive_node_result(&self.drive, &id)
    }

    pub fn drive_restore_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let now = req_i64(obj, "now")?;
        self.drive.restore(&id, now)?;
        drive_node_result(&self.drive, &id)
    }

    /// Permanently delete a trashed node and its subtree, ACL
    /// entries and share links included; returns the bytes freed.
    /// A live node is the core's typed refusal, never a force delete.
    pub fn drive_delete_node(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let freed = self.drive.permanent_delete(&id)?;
        Ok(json!({ "deleted": id.as_str(), "freed_bytes": freed }))
    }

    pub fn drive_subtree_bytes(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        if self.drive.get(&id).is_none() { return Err(il_drive_core::DriveError::NotFound.into()); }
        Ok(json!({ "id": id.as_str(), "subtree_bytes": self.drive.subtree_bytes(&id) }))
    }

    /// Quota accounting: the pooled total and per-owner breakdown
    /// always; with `owner_id`, that owner's charged and trashed
    /// bytes too. Every sum is the core's.
    pub fn drive_usage(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let by_owner: Vec<Value> = self.drive.usage_by_owner().into_iter()
            .map(|(owner, bytes)| json!({ "owner_id": owner, "usage_bytes": bytes })).collect();
        let mut out = json!({ "pooled_bytes": self.drive.pooled_usage(), "by_owner": by_owner });
        if let Some(owner) = opt_str(obj, "owner_id")? {
            out["owner"] = json!({ "owner_id": owner,
                "usage_bytes": self.drive.usage(owner),
                "trashed_bytes": self.drive.trashed_bytes(owner) });
        }
        Ok(out)
    }

    /// The role `user` effectively holds on a node (implicit
    /// ownership, direct and inherited grants, highest wins — all
    /// the core's), or null when they hold none.
    pub fn drive_effective_role(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let user = req_str(obj, "user")?.to_string();
        if self.drive.get(&id).is_none() { return Err(il_drive_core::DriveError::NotFound.into()); }
        Ok(json!({ "id": id.as_str(), "user": user,
            "role": self.drive.effective_role(&user, &id).map(drive_role_name) }))
    }

    /// Grant `role` (`viewer`/`editor`/`owner`) on a node to
    /// `principal`, acting as `actor`. Only an effective Owner may
    /// grant Owner — the core's rule, not re-decided here.
    pub fn drive_grant(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let actor = req_str(obj, "actor")?.to_string();
        let principal = req_str(obj, "principal")?.to_string();
        let role = drive_role_from(obj)?;
        self.drive.grant(&actor, &id, &principal, role)?;
        drive_acl_result(&self.drive, &id)
    }

    pub fn drive_revoke(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let actor = req_str(obj, "actor")?.to_string();
        let principal = req_str(obj, "principal")?.to_string();
        self.drive.revoke(&actor, &id, &principal)?;
        drive_acl_result(&self.drive, &id)
    }

    pub fn drive_acl_entries(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        if self.drive.get(&id).is_none() { return Err(il_drive_core::DriveError::NotFound.into()); }
        drive_acl_result(&self.drive, &id)
    }

    /// Create a share link (`viewer`/`editor` only — links never
    /// confer Owner), optionally expiring and password-protected.
    /// The plaintext bearer token is returned exactly once, here;
    /// the core stores only its hash and no later method returns
    /// the token or either hash.
    pub fn drive_create_share_link(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::NodeId(req_str(obj, "id")?.to_string());
        let actor = req_str(obj, "actor")?.to_string();
        let role = drive_role_from(obj)?;
        let expires_at = opt_i64(obj, "expires_at")?;
        let password = opt_str(obj, "password")?.map(str::to_string);
        let now = req_i64(obj, "now")?;
        let (link, token) = self.drive.create_share_link(
            &actor, &id, role, expires_at, password.as_deref(), now)?;
        Ok(json!({ "link": drive_link_value(&link), "token": token }))
    }

    pub fn drive_get_share_link(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::ShareLinkId(req_str(obj, "id")?.to_string());
        let link = self.drive.get_share_link(&id)
            .ok_or(il_drive_core::DriveError::LinkNotFound)?;
        Ok(json!({ "link": drive_link_value(link) }))
    }

    pub fn drive_revoke_share_link(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_drive_core::ShareLinkId(req_str(obj, "id")?.to_string());
        let actor = req_str(obj, "actor")?.to_string();
        self.drive.revoke_share_link(&actor, &id)?;
        let link = self.drive.get_share_link(&id)
            .ok_or(il_drive_core::DriveError::LinkNotFound)?;
        Ok(json!({ "link": drive_link_value(link) }))
    }

    /// Validate a bearer `token` at `now`, with `password` when the
    /// link has one. Revocation, expiry and password decisions are
    /// the core's typed errors; success names the node and the role
    /// the link confers — never the link record or its hashes.
    pub fn drive_validate_share_link(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let token = req_str(obj, "token")?.to_string();
        let now = req_i64(obj, "now")?;
        let password = opt_str(obj, "password")?.map(str::to_string);
        let (node, role) = self.drive.validate_share_link(&token, now, password.as_deref())?;
        Ok(json!({ "node_id": node.as_str(), "role": drive_role_name(role) }))
    }

    // -- Contacts (session-held store; no server sync) -----------------------

    /// Create one address book for `owner`. Returns the book's view.
    pub fn contacts_create_book(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner")?.to_string();
        let name = req_str(obj, "name")?.to_string();
        let now = req_i64(obj, "now")?;
        let id = self.contacts.create_book(&owner, &name, now)?;
        Ok(json!({ "book": contact_book_value(self.contacts.get_book(&id).expect("just created")) }))
    }

    /// Every book owned by `owner`, in the core's deterministic
    /// (name, id) order. Another owner's books are not listed.
    pub fn contacts_list_books(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner")?;
        let books: Vec<Value> = self.contacts.books_of(owner).iter().map(|b| contact_book_value(b)).collect();
        Ok(json!({ "books": books }))
    }

    /// One book by id; an unknown id is the core's typed
    /// `BookNotFound` (kind `contacts`), never an empty view.
    pub fn contacts_get_book(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        let book = self.contacts.get_book(&id).ok_or(il_contacts_core::ContactsError::BookNotFound)?;
        Ok(json!({ "book": contact_book_value(book) }))
    }

    /// Create one contact in `book_id`. Required: `book_id`,
    /// `fn_name`, `now`. Optional: `given`, `family`, `additional`
    /// (string array), `org`, `title`, `emails` / `phones` (arrays
    /// of `{kind, value}`), `addresses` (array of `{kind, po_box,
    /// extended, street, locality, region, postal_code, country}`,
    /// missing components default empty), `urls` (string array),
    /// `birthday`, `anniversary`, `notes`, `groups` (string
    /// array), `photo_ref`. Validation is the core's; returns the
    /// stored contact's view (which carries its `etag`).
    pub fn contacts_create_contact(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let book_id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        let mut draft = il_contacts_core::ContactDraft::new(book_id, req_str(obj, "fn_name")?);
        draft.names = il_contacts_core::ContactName {
            given: opt_str(obj, "given")?.unwrap_or("").to_string(),
            family: opt_str(obj, "family")?.unwrap_or("").to_string(),
            additional: opt_str_array(obj, "additional")?,
        };
        draft.org = opt_str(obj, "org")?.map(str::to_string);
        draft.title = opt_str(obj, "title")?.map(str::to_string);
        draft.emails = typed_values(obj, "emails")?;
        draft.phones = typed_values(obj, "phones")?;
        draft.addresses = postal_addresses(obj)?;
        draft.urls = opt_str_array(obj, "urls")?;
        draft.birthday = opt_str(obj, "birthday")?.map(str::to_string);
        draft.anniversary = opt_str(obj, "anniversary")?.map(str::to_string);
        draft.notes = opt_str(obj, "notes")?.map(str::to_string);
        draft.groups = opt_str_array(obj, "groups")?;
        draft.photo_ref = opt_str(obj, "photo_ref")?.map(str::to_string);
        let now = req_i64(obj, "now")?;
        let id = self.contacts.create_contact(draft, now)?;
        let stored = self.contacts.get_contact(&id).expect("just created");
        Ok(json!({ "contact": contact_value(&self.contacts, stored) }))
    }

    /// One contact by id, with its current `etag`; an unknown id
    /// is the core's typed `ContactNotFound`.
    pub fn contacts_get_contact(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_contacts_core::ContactId(req_str(obj, "contact_id")?.to_string());
        let contact = self.contacts.get_contact(&id).ok_or(il_contacts_core::ContactsError::ContactNotFound)?;
        Ok(json!({ "contact": contact_value(&self.contacts, contact) }))
    }

    /// Every contact of `book_id` in the core's deterministic
    /// (fn_name, id) order; an unknown book is `BookNotFound`.
    pub fn contacts_list_contacts(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let book_id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        if self.contacts.get_book(&book_id).is_none() {
            return Err(il_contacts_core::ContactsError::BookNotFound.into());
        }
        let contacts: Vec<Value> = self.contacts.contacts_in_book(&book_id).iter().map(|c| contact_value(&self.contacts, c)).collect();
        Ok(json!({ "contacts": contacts }))
    }

    /// The core's search over one book: case-insensitive substring
    /// over name/org/email/phone fields, with an optional exact
    /// `group` filter. An unknown book is `BookNotFound`.
    pub fn contacts_search(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let book_id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        if self.contacts.get_book(&book_id).is_none() {
            return Err(il_contacts_core::ContactsError::BookNotFound.into());
        }
        let query = req_str(obj, "query")?;
        let group = opt_str(obj, "group")?;
        let contacts: Vec<Value> = self.contacts.search(&book_id, query, group).iter().map(|c| contact_value(&self.contacts, c)).collect();
        Ok(json!({ "contacts": contacts }))
    }

    /// The core's report-only duplicate detection over one book:
    /// groups sharing a normalized email or phone. Nothing is
    /// merged or edited. An unknown book is `BookNotFound`.
    pub fn contacts_find_duplicates(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let book_id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        if self.contacts.get_book(&book_id).is_none() {
            return Err(il_contacts_core::ContactsError::BookNotFound.into());
        }
        let duplicates: Vec<Value> = self.contacts.find_duplicates(&book_id).iter().map(|g| json!({
            "kind": match g.kind { il_contacts_core::DuplicateKind::Email => "email", il_contacts_core::DuplicateKind::Phone => "phone" },
            "key": g.key,
            "contact_ids": g.contact_ids.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
        })).collect();
        Ok(json!({ "duplicates": duplicates }))
    }

    /// Delete one contact. Optional `if_match` carries the
    /// caller's last-seen etag: a mismatch is the core's typed
    /// `PreconditionFailed` and deletes nothing.
    pub fn contacts_delete_contact(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_contacts_core::ContactId(req_str(obj, "contact_id")?.to_string());
        let if_match = opt_str(obj, "if_match")?;
        let now = req_i64(obj, "now")?;
        self.contacts.delete_contact(&id, if_match, now)?;
        Ok(json!({ "deleted": true }))
    }

    /// One contact as vCard 4.0 text, serialized by the core.
    pub fn contacts_export_vcard(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_contacts_core::ContactId(req_str(obj, "contact_id")?.to_string());
        let contact = self.contacts.get_contact(&id).ok_or(il_contacts_core::ContactsError::ContactNotFound)?;
        Ok(json!({ "vcard": il_contacts_core::contact_to_vcard(contact) }))
    }

    /// A whole book as one .vcf stream, concatenated by the core
    /// in the book's deterministic order. An unknown book is
    /// `BookNotFound` (never an empty stream pretending it exists).
    pub fn contacts_export_book_vcf(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let book_id = il_contacts_core::BookId(req_str(obj, "book_id")?.to_string());
        if self.contacts.get_book(&book_id).is_none() {
            return Err(il_contacts_core::ContactsError::BookNotFound.into());
        }
        Ok(json!({ "vcf": self.contacts.export_book_vcf(&book_id) }))
    }

    // -- Calendar (session-held store; no server sync) -----------------------

    /// Create one calendar for `owner`. Required: `owner`, `name`,
    /// `timezone`, `now`. Optional: `color`. Returns the calendar's
    /// view. Validation (non-empty trimmed name/timezone) is the
    /// core's.
    pub fn calendar_create_calendar(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner")?.to_string();
        let name = req_str(obj, "name")?.to_string();
        let color = opt_str(obj, "color")?;
        let timezone = req_str(obj, "timezone")?.to_string();
        let now = req_i64(obj, "now")?;
        let id = self.calendar.create_calendar(&owner, &name, color, &timezone, now)?;
        Ok(json!({ "calendar": calendar_value(self.calendar.get_calendar(&id).expect("just created")) }))
    }

    /// Every calendar owned by `owner`, in the core's deterministic
    /// (name) order. Another owner's calendars are not listed.
    pub fn calendar_list_calendars(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let owner = req_str(obj, "owner")?;
        let calendars: Vec<Value> = self.calendar.calendars_of(owner).iter().map(|c| calendar_value(c)).collect();
        Ok(json!({ "calendars": calendars }))
    }

    /// One calendar by id; an unknown id is the core's typed
    /// `CalendarNotFound` (kind `calendar`), never an empty view.
    pub fn calendar_get_calendar(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::CalendarId(req_str(obj, "calendar_id")?.to_string());
        let cal = self.calendar.get_calendar(&id).ok_or(il_calendar_core::CalendarError::CalendarNotFound)?;
        Ok(json!({ "calendar": calendar_value(cal) }))
    }

    /// Create one event in `calendar_id`. Required: `calendar_id`,
    /// `title`, `start`, `end`, `now`. Optional: `all_day`,
    /// `timezone` (default "UTC"), `location`, `description`,
    /// `rrule` (an RRULE string parsed only by the core's parser),
    /// `exdates` (array of unix-second integers), `reminders`
    /// (array of offset-second integers, negative fires after the
    /// start), `attendees` (array of `{email, status}`; status is
    /// `needs_action` / `accepted` / `tentative` / `declined`,
    /// default `needs_action`), `attachments` (array of
    /// `{filename, content_type, reference, size_bytes}` —
    /// references only, never bytes), `status` (`confirmed` /
    /// `tentative` / `cancelled`, default `confirmed`). Detached
    /// overrides are NOT accepted on this write path (named
    /// remainder). Validation is the core's; returns the stored
    /// event's view (which carries its `etag`).
    pub fn calendar_create_event(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let draft = event_draft_from(obj)?;
        let now = req_i64(obj, "now")?;
        let id = self.calendar.create_event(draft, now)?;
        let stored = self.calendar.get_event(&id).expect("just created");
        Ok(json!({ "event": event_value(&self.calendar, stored) }))
    }

    /// One event by id; an unknown id is the core's typed
    /// `EventNotFound` (kind `calendar`).
    pub fn calendar_get_event(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::EventId(req_str(obj, "event_id")?.to_string());
        let event = self.calendar.get_event(&id).ok_or(il_calendar_core::CalendarError::EventNotFound)?;
        Ok(json!({ "event": event_value(&self.calendar, event) }))
    }

    /// Every event of a calendar, in the core's (start, id) order.
    /// An unknown calendar is `CalendarNotFound`, never an empty
    /// list pretending it exists.
    pub fn calendar_list_events(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::CalendarId(req_str(obj, "calendar_id")?.to_string());
        if self.calendar.get_calendar(&id).is_none() {
            return Err(il_calendar_core::CalendarError::CalendarNotFound.into());
        }
        let events: Vec<Value> = self.calendar.events_in_calendar(&id).iter().map(|e| event_value(&self.calendar, e)).collect();
        Ok(json!({ "events": events }))
    }

    /// The event's occurrences overlapping
    /// `[window_start, window_end)`, expanded by the core (RRULE
    /// generation, EXDATE removal and detached-override
    /// replacement are all the core's). An unknown event is
    /// `EventNotFound`.
    pub fn calendar_occurrences(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::EventId(req_str(obj, "event_id")?.to_string());
        let window_start = req_i64(obj, "window_start")?;
        let window_end = req_i64(obj, "window_end")?;
        let event = self.calendar.get_event(&id).ok_or(il_calendar_core::CalendarError::EventNotFound)?;
        let occurrences: Vec<Value> = il_calendar_core::expand(event, window_start, window_end)
            .iter()
            .map(occurrence_value)
            .collect::<std::result::Result<_, _>>()?;
        Ok(json!({ "occurrences": occurrences }))
    }

    /// Delete one event. Optional `if_match` carries the caller's
    /// last-seen etag: a mismatch is the core's typed
    /// `PreconditionFailed` and deletes nothing.
    pub fn calendar_delete_event(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::EventId(req_str(obj, "event_id")?.to_string());
        let if_match = opt_str(obj, "if_match")?;
        let now = req_i64(obj, "now")?;
        self.calendar.delete_event(&id, if_match, now)?;
        Ok(json!({ "deleted": true }))
    }

    /// The whole calendar as one iCalendar (.ics) document,
    /// rendered by the core over the calendar's events in the
    /// core's order. An unknown calendar is `CalendarNotFound`
    /// (never an empty document pretending it exists).
    pub fn calendar_export_ics(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let id = il_calendar_core::CalendarId(req_str(obj, "calendar_id")?.to_string());
        let cal = self.calendar.get_calendar(&id).ok_or(il_calendar_core::CalendarError::CalendarNotFound)?.clone();
        let events: Vec<il_calendar_core::Event> =
            self.calendar.events_in_calendar(&id).into_iter().cloned().collect();
        Ok(json!({ "ics": il_calendar_core::calendar_to_ics(&cal, &events) }))
    }

    // -- Sheets (session-held workbook; no server sync) ----------------------

    /// Replace the session workbook with a fresh core workbook
    /// (one empty `Sheet1`). Returns the sheet list.
    pub fn sheets_new_workbook(&mut self) -> Result<Value> {
        self.sheets = il_sheets_core::Workbook::new();
        self.sheets_list_sheets()
    }

    /// Every sheet in the session workbook, in workbook order,
    /// with its populated-cell and stored-format counts.
    pub fn sheets_list_sheets(&mut self) -> Result<Value> {
        let sheets: Vec<Value> = self
            .sheets
            .sheets
            .iter()
            .map(|s| json!({ "name": s.name, "cells": s.cells.len(), "formats": s.formats.len() }))
            .collect();
        Ok(json!({ "sheets": sheets }))
    }

    /// Append one sheet named `name`. Required: `name`. The core
    /// performs no name validation (a duplicate name is accepted
    /// and name lookup then finds the first sheet of that name —
    /// stated here, never hidden). Returns the sheet list.
    pub fn sheets_add_sheet(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let name = req_str(obj, "name")?.to_string();
        self.sheets.add_sheet(name);
        self.sheets_list_sheets()
    }

    /// One cell of `sheet`, addressed by `ref` (an A1 reference
    /// parsed by the core; a sheet-qualified reference is refused,
    /// the sheet is named by `sheet`). Returns the cell in the
    /// core's serialized shape (`"Empty"` for an unpopulated
    /// cell), its effective value, its display text under any
    /// stored number format, and that format. An unknown sheet is
    /// the core's typed `SheetNotFound` (kind `sheets`).
    pub fn sheets_get_cell(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let (row, col) = sheets_ref(obj, "ref")?;
        let sheet = self
            .sheets
            .sheet(&sheet_name)
            .ok_or(il_sheets_core::SheetsError::SheetNotFound(sheet_name.clone()))?;
        let cell = sheet.get(row, col).cloned().unwrap_or(il_sheets_core::Cell::Empty);
        let display = sheet.display_value(row, col);
        Ok(json!({
            "cell": sheets_cell_value(&cell)?,
            "value": sheets_value_value(&cell.effective_value())?,
            "display": display.text(),
            "formatted": display.is_formatted(),
            "format": sheet.format_of(row, col),
        }))
    }

    /// Set (or clear, with the core's `Empty` cell) one cell.
    /// Required: `sheet`, `ref`, `cell` (the core's serialized
    /// `Cell` shape, e.g. `{"Number": 2}`, `{"Text": "x"}`,
    /// `{"Formula": ["=SUM(A1:A2)", null]}`, `"Empty"`).
    /// Recalculation is the core's; returns the changed-cell set
    /// (A1 addresses) the core reports.
    pub fn sheets_set_cell(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let (row, col) = sheets_ref(obj, "ref")?;
        let cell = sheets_cell_from(obj)?;
        let changed = self.sheets.set_cell(&sheet_name, row, col, cell)?;
        Ok(json!({ "changed": sheets_changed_value(&changed) }))
    }

    /// Store a number-format string on one cell (the core's
    /// display layer; the stored value never changes). Required:
    /// `sheet`, `ref`, `format`. An unknown sheet is
    /// `SheetNotFound`.
    pub fn sheets_set_format(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let (row, col) = sheets_ref(obj, "ref")?;
        let format = req_str(obj, "format")?.to_string();
        let sheet = self
            .sheets
            .sheet_mut(&sheet_name)
            .ok_or(il_sheets_core::SheetsError::SheetNotFound(sheet_name))?;
        sheet.set_format(row, col, format);
        Ok(json!({ "formatted": true }))
    }

    /// Copy one cell to another on the same sheet; a formula
    /// source is adjusted by the displacement, exactly as the
    /// core's `copy_cell` defines. Required: `sheet`, `from_ref`,
    /// `to_ref`. Returns the changed-cell set.
    pub fn sheets_copy_cell(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let from = sheets_ref(obj, "from_ref")?;
        let to = sheets_ref(obj, "to_ref")?;
        let changed = self.sheets.copy_cell(&sheet_name, from, to)?;
        Ok(json!({ "changed": sheets_changed_value(&changed) }))
    }

    /// Fill one source cell across a target range on the same
    /// sheet. Required: `sheet`, `from_ref`, `range` (an A1 range
    /// parsed by the core, e.g. `B2:B5`). Returns the changed-cell
    /// set.
    pub fn sheets_fill_range(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let from = sheets_ref(obj, "from_ref")?;
        let range = il_sheets_core::parse_range(req_str(obj, "range")?)?;
        let changed = self.sheets.fill_range(
            &sheet_name,
            from,
            (range.start_row, range.start_col),
            (range.end_row, range.end_col),
        )?;
        Ok(json!({ "changed": sheets_changed_value(&changed) }))
    }

    /// Recalculate every formula cell in the workbook. Returns
    /// the changed-cell set the core reports.
    pub fn sheets_recalc_all(&mut self) -> Result<Value> {
        let changed = self.sheets.recalc_all();
        Ok(json!({ "changed": sheets_changed_value(&changed) }))
    }

    /// Evaluate one formula against the session workbook without
    /// storing it. Required: `sheet`, `formula` (with its leading
    /// `=`). Returns the core's evaluated `Value`. An unsupported
    /// function is the core's typed refusal (kind `sheets`, the
    /// function name never echoed).
    pub fn sheets_evaluate(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        if self.sheets.sheet(&sheet_name).is_none() {
            return Err(il_sheets_core::SheetsError::SheetNotFound(sheet_name).into());
        }
        let formula = req_str(obj, "formula")?;
        let value = il_sheets_core::evaluate_formula(&self.sheets, &sheet_name, formula)?;
        Ok(json!({ "value": sheets_value_value(&value)? }))
    }

    /// Export one sheet as CSV, rendered by the core (formula
    /// cells export as their cached values, per the core's
    /// documented rule). Required: `sheet`.
    pub fn sheets_export_csv(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let sheet_name = req_str(obj, "sheet")?.to_string();
        let sheet = self
            .sheets
            .sheet(&sheet_name)
            .ok_or(il_sheets_core::SheetsError::SheetNotFound(sheet_name))?;
        Ok(json!({ "csv": il_sheets_core::export_csv(sheet) }))
    }

    /// Import CSV text as a sheet of the session workbook: a
    /// sheet named `name` is replaced when one exists, appended
    /// otherwise (the core's CSV mapping: numeric fields become
    /// number cells, empty fields stay sparse). Required:
    /// `name`, `csv`. Returns the sheet list.
    pub fn sheets_import_csv(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let name = req_str(obj, "name")?.to_string();
        let sheet = il_sheets_core::import_csv(req_str(obj, "csv")?, &name)?;
        match self.sheets.sheets.iter_mut().find(|s| s.name == name) {
            Some(existing) => *existing = sheet,
            None => {
                self.sheets.sheets.push(sheet);
            }
        }
        self.sheets_list_sheets()
    }

    /// Export the whole session workbook as one `.xlsx` package,
    /// emitted by the core and returned base64-encoded.
    pub fn sheets_export_xlsx(&mut self) -> Result<Value> {
        Ok(json!({ "xlsx_b64": B64.encode(il_sheets_core::to_xlsx(&self.sheets)) }))
    }

    /// Import one `.xlsx` package (base64 in `xlsx_b64`),
    /// replacing the session workbook whole on success; a refused
    /// package imports nothing and leaves the workbook untouched.
    /// Returns the new sheet list plus the core's import warnings
    /// collapsed to their stable codes.
    pub fn sheets_import_xlsx(&mut self, obj: &Map<String, Value>) -> Result<Value> {
        let bytes = B64
            .decode(req_str(obj, "xlsx_b64")?)
            .map_err(|_| FfiError::invalid_request("field \"xlsx_b64\" must be base64"))?;
        let imported = il_sheets_core::from_xlsx(&bytes)?;
        let warnings: Vec<Value> = imported
            .warnings
            .iter()
            .map(|w| json!({ "code": w.code() }))
            .collect();
        self.sheets = imported.workbook;
        let mut out = self.sheets_list_sheets()?;
        out["warnings"] = json!(warnings);
        Ok(out)
    }

    // -- VPN (stateless; the session handle is still required) ----------------

    /// Generate a WireGuard keypair via the core. The private key is
    /// returned to the shell because the shell is the client that must
    /// persist its own key (OS keystore) — it is the caller's own key,
    /// generated on-device, never transmitted by this layer.
    pub fn vpn_generate_keypair(&mut self) -> Result<Value> {
        let kp = il_vpn_core::generate_keypair();
        Ok(json!({ "private_key": kp.private_key, "public_key": kp.public_key }))
    }

    /// Build a network model from a spec (see `network_from_spec`) and
    /// return its wg-quick rendering plus the interface's derived
    /// public key. Validation is the core's full `Network::validate`.
    pub fn vpn_build_network(&mut self, spec: &Value) -> Result<Value> {
        let network = network_from_spec(spec)?;
        let rendered = il_vpn_core::render(&network)?;
        let server_public_key = network.interface.public_key()?;
        Ok(json!({ "config": rendered, "server_public_key": server_public_key }))
    }

    /// Render a single-peer client config via the core's
    /// `render_client_config`: `spec` is the same network spec as
    /// `vpn.build_network`, plus `client_public_key`,
    /// `client_private_key`, `server_endpoint`, and an optional
    /// `profile` object (`full_tunnel`, `dns_via_tunnel`,
    /// `kill_switch`; core defaults when absent).
    pub fn vpn_render_client_config(&mut self, spec: &Value) -> Result<Value> {
        let network = network_from_spec(spec)?;
        let obj = as_object(spec)?;
        let client_public_key = req_str(obj, "client_public_key")?;
        let client_private_key = req_str(obj, "client_private_key")?;
        let server_endpoint = req_str(obj, "server_endpoint")?;
        let profile = match obj.get("profile") {
            None => il_vpn_core::ClientProfile::default(),
            Some(p) => {
                let p = as_object(p)?;
                il_vpn_core::ClientProfile {
                    full_tunnel: opt_bool(p, "full_tunnel")?.unwrap_or(false),
                    dns_via_tunnel: opt_bool(p, "dns_via_tunnel")?.unwrap_or(true),
                    kill_switch: opt_bool(p, "kill_switch")?.unwrap_or(false),
                }
            }
        };
        let config = il_vpn_core::render_client_config(
            &network,
            client_public_key,
            client_private_key,
            server_endpoint,
            &profile,
        )?;
        Ok(json!({ "config": config }))
    }

    /// Dispatch one method by name — the single entry the C ABI calls.
    pub fn call(&mut self, method: &str, request: &Value) -> Result<Value> {
        let obj = as_object(request)?;
        match method {
            "auth.create" => {
                let password = req_str(obj, "password")?;
                self.auth_create(password, opt_str(obj, "kdf")?)
            }
            "auth.unlock" => {
                let password = req_str(obj, "password")?;
                let enrollment = obj.get("enrollment").ok_or_else(|| {
                    FfiError::invalid_request("missing required field \"enrollment\"")
                })?;
                let blob_b64 = req_str(obj, "blob_b64")?;
                self.auth_unlock(password, enrollment, blob_b64)
            }
            "auth.import_otpauth" => self.auth_import_otpauth(req_str(obj, "uri")?),
            "auth.list" => self.auth_list(),
            "auth.code" => {
                let index = req_u64(obj, "index")? as usize;
                let at_unix = opt_u64(obj, "at_unix")?;
                self.auth_code(index, at_unix)
            }
            "auth.export" => self.auth_export(),
            "drive.generate_key" => self.drive_generate_key(),
            "drive.import_key" => self.drive_import_key(req_str(obj, "drive_key_b64")?),
            "drive.encrypt" => self.drive_encrypt(req_str(obj, "plaintext_b64")?),
            "drive.decrypt" => self.drive_decrypt(
                req_str(obj, "wrapped_file_key_b64")?,
                req_str(obj, "blob_b64")?,
            ),
            "photos.add_photo" => self.photos_add_photo(obj),
            "photos.timeline" => self.photos_timeline(),
            "photos.search" => self.photos_search(req_str(obj, "query")?),
            "photos.create_album" => {
                self.photos_create_album(req_str(obj, "id")?, req_str(obj, "name")?)
            }
            "photos.album_add_photo" => self
                .photos_album_add_photo(req_str(obj, "album_id")?, req_str(obj, "photo_id")?),
            "photos.list_albums" => self.photos_list_albums(),
            "wallet.list_assets" => self.wallet_list_assets(),
            "wallet.create_account" => {
                self.wallet_create_account(req_str(obj, "id")?, req_str(obj, "owner")?)
            }
            "wallet.balance" => {
                self.wallet_balance(req_str(obj, "account")?, req_str(obj, "asset")?)
            }
            "wallet.deposit" => self.wallet_deposit(obj),
            "wallet.transfer" => self.wallet_transfer(obj),
            "wallet.validate_address" => {
                self.wallet_validate_address(req_str(obj, "asset")?, req_str(obj, "address")?)
            }
            "wallet.journal" => self.wallet_journal(),
            "assistant.create_conversation" => self.assistant_create_conversation(obj),
            "assistant.add_text_message" => self.assistant_add_text_message(obj),
            "assistant.list_messages" => self.assistant_list_messages(),
            "assistant.estimate_tokens" => self.assistant_estimate_tokens(),
            "assistant.assemble_context" => self.assistant_assemble_context(obj),
            "assistant.build_system_prompt" => self.assistant_build_system_prompt(obj),
            "assistant.register_tool" => self.assistant_register_tool(obj),
            "assistant.list_tools" => self.assistant_list_tools(),
            "assistant.run_turn" => self.assistant_run_turn(obj),
            "docs.create_document" => self.docs_create_document(obj),
            "docs.document" => self.docs_document(),
            "docs.apply_op" => self.docs_apply_op(obj),
            "docs.undo_last" => self.docs_undo_last(obj),
            "docs.snapshot_at" => self.docs_snapshot_at(obj),
            "docs.log" => self.docs_log(),
            "docs.export_markdown" => self.docs_export_markdown(),
            "docs.export_html" => self.docs_export_html(),
            "docs.export_docx" => self.docs_export_docx(),
            "docs.export_pdf" => self.docs_export_pdf(),
            "docs.add_comment" => self.docs_add_comment(obj),
            "docs.list_comments" => self.docs_list_comments(),
            "docs.reply_comment" => self.docs_reply_comment(obj),
            "docs.resolve_comment" => self.docs_resolve_comment(obj),
            "meet.create_meeting" => self.meet_create_meeting(obj),
            "meet.meeting" => self.meet_meeting(),
            "meet.update_settings" => self.meet_update_settings(obj),
            "meet.set_recurrence" => self.meet_set_recurrence(obj),
            "meet.occurrences" => self.meet_occurrences(),
            "meet.start" => self.meet_start(obj),
            "meet.end" => self.meet_end(obj),
            "meet.set_locked" => self.meet_set_locked(obj),
            "meet.issue_join_token" => self.meet_issue_join_token(obj),
            "meet.validate_join_token" => self.meet_validate_join_token(obj),
            "meet.revoke_join_token" => self.meet_revoke_join_token(obj),
            "meet.join" => self.meet_join(obj),
            "meet.list_participants" => self.meet_list_participants(),
            "meet.admit_participant" => self.meet_admit_participant(obj),
            "meet.deny_participant" => self.meet_deny_participant(obj),
            "meet.remove_participant" => self.meet_remove_participant(obj),
            "meet.leave_participant" => self.meet_leave_participant(obj),
            "mail.create_mailbox" => self.mail_create_mailbox(obj),
            "mail.list_folders" => self.mail_list_folders(),
            "mail.create_folder" => self.mail_create_folder(obj),
            "mail.rename_folder" => self.mail_rename_folder(obj),
            "mail.move_folder" => self.mail_move_folder(obj),
            "mail.delete_folder" => self.mail_delete_folder(obj),
            "mail.list_labels" => self.mail_list_labels(),
            "mail.create_label" => self.mail_create_label(obj),
            "mail.delete_label" => self.mail_delete_label(obj),
            "mail.add_message" => self.mail_add_message(obj),
            "mail.create_draft" => self.mail_create_draft(obj),
            "mail.get_message" => self.mail_get_message(obj),
            "mail.list_messages" => self.mail_list_messages(obj),
            "mail.move_message" => self.mail_move_message(obj),
            "mail.set_flags" => self.mail_set_flags(obj),
            "mail.apply_label" => self.mail_apply_label(obj),
            "mail.remove_label" => self.mail_remove_label(obj),
            "mail.search" => self.mail_search(obj),
            "mail.threads" => self.mail_threads(),
            "mail.queue_send" => self.mail_queue_send(obj),
            "mail.mark_sent" => self.mail_mark_sent(obj),
            "mail.mark_failed" => self.mail_mark_failed(obj),
            "mail.sizes" => self.mail_sizes(),
            "mail.analyze_phishing" => self.mail_analyze_phishing(obj),
            "drive.create_folder" => self.drive_create_folder(obj),
            "drive.create_file" => self.drive_create_file(obj),
            "drive.get_node" => self.drive_get_node(obj),
            "drive.list_children" => self.drive_list_children(obj),
            "drive.rename_node" => self.drive_rename_node(obj),
            "drive.move_node" => self.drive_move_node(obj),
            "drive.trash_node" => self.drive_trash_node(obj),
            "drive.restore_node" => self.drive_restore_node(obj),
            "drive.delete_node" => self.drive_delete_node(obj),
            "drive.subtree_bytes" => self.drive_subtree_bytes(obj),
            "drive.usage" => self.drive_usage(obj),
            "drive.effective_role" => self.drive_effective_role(obj),
            "drive.grant" => self.drive_grant(obj),
            "drive.revoke" => self.drive_revoke(obj),
            "drive.acl_entries" => self.drive_acl_entries(obj),
            "drive.create_share_link" => self.drive_create_share_link(obj),
            "drive.get_share_link" => self.drive_get_share_link(obj),
            "drive.revoke_share_link" => self.drive_revoke_share_link(obj),
            "drive.validate_share_link" => self.drive_validate_share_link(obj),
            "contacts.create_book" => self.contacts_create_book(obj),
            "contacts.list_books" => self.contacts_list_books(obj),
            "contacts.get_book" => self.contacts_get_book(obj),
            "contacts.create_contact" => self.contacts_create_contact(obj),
            "contacts.get_contact" => self.contacts_get_contact(obj),
            "contacts.list_contacts" => self.contacts_list_contacts(obj),
            "contacts.search" => self.contacts_search(obj),
            "contacts.find_duplicates" => self.contacts_find_duplicates(obj),
            "contacts.delete_contact" => self.contacts_delete_contact(obj),
            "contacts.export_vcard" => self.contacts_export_vcard(obj),
            "contacts.export_book_vcf" => self.contacts_export_book_vcf(obj),
            "calendar.create_calendar" => self.calendar_create_calendar(obj),
            "calendar.list_calendars" => self.calendar_list_calendars(obj),
            "calendar.get_calendar" => self.calendar_get_calendar(obj),
            "calendar.create_event" => self.calendar_create_event(obj),
            "calendar.get_event" => self.calendar_get_event(obj),
            "calendar.list_events" => self.calendar_list_events(obj),
            "calendar.occurrences" => self.calendar_occurrences(obj),
            "calendar.delete_event" => self.calendar_delete_event(obj),
            "calendar.export_ics" => self.calendar_export_ics(obj),
            "sheets.new_workbook" => self.sheets_new_workbook(),
            "sheets.list_sheets" => self.sheets_list_sheets(),
            "sheets.add_sheet" => self.sheets_add_sheet(obj),
            "sheets.get_cell" => self.sheets_get_cell(obj),
            "sheets.set_cell" => self.sheets_set_cell(obj),
            "sheets.set_format" => self.sheets_set_format(obj),
            "sheets.copy_cell" => self.sheets_copy_cell(obj),
            "sheets.fill_range" => self.sheets_fill_range(obj),
            "sheets.recalc_all" => self.sheets_recalc_all(),
            "sheets.evaluate" => self.sheets_evaluate(obj),
            "sheets.export_csv" => self.sheets_export_csv(obj),
            "sheets.import_csv" => self.sheets_import_csv(obj),
            "sheets.export_xlsx" => self.sheets_export_xlsx(),
            "sheets.import_xlsx" => self.sheets_import_xlsx(obj),
            "vpn.generate_keypair" => self.vpn_generate_keypair(),
            "vpn.build_network" => self.vpn_build_network(request),
            "vpn.render_client_config" => self.vpn_render_client_config(request),
            other => Err(FfiError::new(
                "unknown_method",
                format!("unknown method {other:?}"),
            )),
        }
    }
}


/// A document in the core's own serialized shape.
fn document_value(doc: &il_docs_core::Document) -> Result<Value> {
    serde_json::to_value(doc)
        .map_err(|e| FfiError::new("internal", format!("document serialization failed: {e}")))
}

/// A comment in the core's own serialized shape.
fn comment_value(comment: &il_docs_core::Comment) -> Result<Value> {
    serde_json::to_value(comment)
        .map_err(|e| FfiError::new("internal", format!("comment serialization failed: {e}")))
}


/// A folder in the core's own serialized shape.
fn mail_folder_value(folder: &il_mail_core::Folder) -> Result<Value> {
    serde_json::to_value(folder)
        .map_err(|e| FfiError::new("internal", format!("folder serialization failed: {e}")))
}

fn mail_folders_value(mb: &il_mail_core::Mailbox) -> Result<Vec<Value>> {
    mb.folders.iter().map(mail_folder_value).collect()
}

/// A label in the core's own serialized shape.
fn mail_label_value(label: &il_mail_core::Label) -> Result<Value> {
    serde_json::to_value(label)
        .map_err(|e| FfiError::new("internal", format!("label serialization failed: {e}")))
}

/// A message in the core's own serialized shape — the same shape
/// `mail.add_message` accepts, so a shell round-trips one model.
fn mail_message_value(message: &il_mail_core::Message) -> Result<Value> {
    serde_json::to_value(message)
        .map_err(|e| FfiError::new("internal", format!("message serialization failed: {e}")))
}

fn mail_message_result(mb: &il_mail_core::Mailbox, id: &il_mail_core::MessageId) -> Result<Value> {
    let message = mb.message(id).ok_or(il_mail_core::MailError::MessageNotFound)?;
    Ok(json!({ "message": mail_message_value(message)? }))
}

/// Parse the request's `message` field as the core's `Message`. The
/// serde error detail is dropped on purpose: it can quote offending
/// field values, and no error from this layer may carry message
/// content.
fn mail_message_from(obj: &Map<String, Value>) -> Result<il_mail_core::Message> {
    let raw = obj.get("message")
        .ok_or_else(|| FfiError::invalid_request("missing required field \"message\""))?;
    serde_json::from_value(raw.clone()).map_err(|_| {
        FfiError::invalid_request("message is not a valid il-mail-core Message object")
    })
}

fn mail_refuse_duplicate_id(mb: &il_mail_core::Mailbox, id: &il_mail_core::MessageId) -> Result<()> {
    if mb.message(id).is_some() {
        return Err(FfiError::invalid_request("a message with that id already exists in this mailbox"));
    }
    Ok(())
}

/// A meeting's shell view. Hand-built, never the core's serialized
/// record: that record carries `password_hash`, and neither the
/// password nor its verifier may cross this boundary.
fn meeting_value(m: &il_meet_core::Meeting) -> Value {
    let caps = il_meet_core::PlanCaps::accountless_host();
    json!({
        "id": m.id,
        "tenant": m.tenant,
        "organizer": m.organizer,
        "title": m.title,
        "scheduled_start": m.scheduled_start,
        "scheduled_end": m.scheduled_end,
        "duration_minutes": m.duration_minutes(),
        "state": match m.state {
            il_meet_core::MeetingState::Scheduled => "scheduled",
            il_meet_core::MeetingState::Active => "active",
            il_meet_core::MeetingState::Ended => "ended",
        },
        "started_at": m.started_at,
        "ended_at": m.ended_at,
        "room_id": m.room_id,
        "series_id": m.series_id,
        "recurrence_note": m.recurrence_note,
        "recurrence": m.recurrence.map(|rule| json!({
            "frequency": match rule.frequency {
                il_meet_core::RecurrenceFreq::Daily => "daily",
                il_meet_core::RecurrenceFreq::Weekly => "weekly",
            },
            "interval": rule.interval,
            "count": match rule.end {
                il_meet_core::RecurrenceEnd::Count(c) => Some(c),
                il_meet_core::RecurrenceEnd::Until(_) => None,
            },
            "until": match rule.end {
                il_meet_core::RecurrenceEnd::Count(_) => None,
                il_meet_core::RecurrenceEnd::Until(u) => Some(u),
            },
            "rrule": rule.to_rrule_string(),
        })),
        "password_protected": m.password_hash.is_some(),
        "waiting_room": m.waiting_room,
        "locked": m.locked,
        "settings": {
            "mute_on_entry": m.settings.mute_on_entry,
            "recording_mode": match m.settings.recording_mode {
                il_meet_core::RecordingMode::Off => "off",
                il_meet_core::RecordingMode::Manual => "manual",
                il_meet_core::RecordingMode::Auto => "auto",
            },
        },
        "membership_epoch": m.membership_epoch,
        "calendar_sync": m.calendar_sync.as_str(),
        "created_at": m.created_at,
        "caps": {
            "plan": "accountless_host",
            "max_participants": caps.max_participants,
            "max_duration_minutes": caps.max_duration_minutes,
            "max_active_meetings": caps.max_active_meetings,
            "new_links_per_day": caps.new_links_per_day,
        },
    })
}

/// One participant record's shell view: identifiers and lifecycle
/// state only (a token id, never a raw token).
fn participant_value(p: &il_meet_core::Participant) -> Value {
    json!({
        "id": p.id,
        "meeting_id": p.meeting_id,
        "display_name": p.display_name,
        "role": meet_role_name(p.role),
        "is_host": p.is_host,
        "state": match p.state {
            il_meet_core::ParticipantState::Invited => "invited",
            il_meet_core::ParticipantState::JoinRequested => "join_requested",
            il_meet_core::ParticipantState::Admitted => "admitted",
            il_meet_core::ParticipantState::Left => "left",
            il_meet_core::ParticipantState::Denied => "denied",
        },
        "token_id": p.token_id,
        "muted": p.muted,
        "requested_at": p.requested_at,
        "admitted_at": p.admitted_at,
        "left_at": p.left_at,
    })
}

fn meet_role_name(role: il_meet_core::Role) -> &'static str {
    match role {
        il_meet_core::Role::Guest => "guest",
        il_meet_core::Role::Participant => "participant",
        il_meet_core::Role::CoHost => "co_host",
    }
}

/// Parse a role name for `meet.issue_join_token` — the only place a
/// caller names a role, and it lands in a core token record, so the
/// credential (not a later join request) carries the privilege.
fn parse_meet_role(name: &str) -> Result<il_meet_core::Role> {
    match name {
        "guest" => Ok(il_meet_core::Role::Guest),
        "participant" => Ok(il_meet_core::Role::Participant),
        "co_host" => Ok(il_meet_core::Role::CoHost),
        other => Err(FfiError::invalid_request(format!(
            "unknown meet role {other:?} (expected \"guest\", \"participant\" or \"co_host\")"
        ))),
    }
}

fn parse_recording_mode(name: &str) -> Result<il_meet_core::RecordingMode> {
    match name {
        "off" => Ok(il_meet_core::RecordingMode::Off),
        "manual" => Ok(il_meet_core::RecordingMode::Manual),
        "auto" => Ok(il_meet_core::RecordingMode::Auto),
        other => Err(FfiError::invalid_request(format!(
            "unknown recording mode {other:?} (expected \"off\", \"manual\" or \"auto\")"
        ))),
    }
}

/// Admitted participants on the session meeting — the count the
/// core's participant cap is checked against.
fn admitted_count(state: &MeetState) -> usize {
    state
        .participants
        .iter()
        .filter(|p| p.state == il_meet_core::ParticipantState::Admitted)
        .count()
}

/// Resolve a participant id on the session meeting, or the core's
/// typed not-found.
fn participant_index(state: &MeetState, id: &str) -> Result<usize> {
    state
        .participants
        .iter()
        .position(|p| p.id == id)
        .ok_or_else(|| il_meet_core::MeetError::NotFound(format!("participant {id}")).into())
}

/// Non-secret metadata for one authenticator entry. The OTP secret is
/// deliberately absent — listing must never become a secret channel.
fn entry_metadata(item: &AuthenticatorItem) -> Value {
    let (kind, counter) = match item.kind {
        OtpKind::Totp => ("totp", None),
        OtpKind::Hotp { counter } => ("hotp", Some(counter)),
    };
    json!({
        "issuer": item.issuer,
        "label": item.label,
        "algorithm": item.algorithm.otpauth_name(),
        "digits": item.digits,
        "period": item.period,
        "kind": kind,
        "counter": counter,
    })
}

/// One photo's metadata view for the shells. Metadata only — the
/// core stores no image bytes, so nothing here can leak content.
fn photo_metadata(meta: &il_photos_core::MediaMeta) -> Value {
    json!({
        "blob_id": meta.blob_id,
        "filename": meta.filename,
        "mime": meta.mime,
        "width": meta.width,
        "height": meta.height,
        "taken_at": meta.taken_at,
        "imported_at": meta.imported_at,
        "effective_at": meta.effective_at(),
        "content_hash": meta.content_hash,
        "favorite": meta.favorite,
        "archived": meta.archived,
    })
}

/// The tool executor handed to the core's turn driver: no executor
/// is wired in this build, so any execution attempt is a typed
/// failure string the driver feeds back per its error policy. (While
/// the provider is the core's `NotWiredProvider`, a turn ends at the
/// provider step and never reaches this executor.)
struct NoToolsExecutor;

impl il_assistant_core::ToolExecutor for NoToolsExecutor {
    fn execute(&self, name: &str, _args_json: &str) -> std::result::Result<String, String> {
        Err(format!("no tool executor is wired in this build (tool {name} not executed)"))
    }
}

/// Parse a shell-supplied role name for `assistant.add_text_message`.
/// `tool` is refused: tool messages are structured results appended
/// by the core's turn driver, not shell-supplied text.
fn parse_assistant_role(s: &str) -> Result<il_assistant_core::Role> {
    match s {
        "system" => Ok(il_assistant_core::Role::System),
        "user" => Ok(il_assistant_core::Role::User),
        "assistant" => Ok(il_assistant_core::Role::Assistant),
        "tool" => Err(FfiError::invalid_request(
            "role \"tool\" is not accepted here: tool-result messages are appended by the turn driver",
        )),
        other => Err(FfiError::invalid_request(format!(
            "unknown role {other:?} (expected \"system\", \"user\" or \"assistant\")"
        ))),
    }
}

/// One conversation's metadata view: identity, owner, title, session
/// mode and timestamps — message content is served separately by
/// `assistant.list_messages`.
fn conversation_metadata(conversation: &il_assistant_core::Conversation) -> Value {
    let session_mode = match conversation.session_mode {
        il_assistant_core::SessionMode::SignedIn => "signed_in",
        il_assistant_core::SessionMode::Guest => "guest",
    };
    json!({
        "id": conversation.id,
        "owner": conversation.owner,
        "title": conversation.title,
        "session_mode": session_mode,
        "created_at": conversation.created_at,
        "updated_at": conversation.updated_at,
        "message_count": conversation.messages.len(),
    })
}

/// One message's view, in the core's own serialized shape (role +
/// tagged content parts), so the shells see exactly what the core
/// stores — including tool-call/tool-result parts on driver-appended
/// messages.
fn message_metadata(message: &il_assistant_core::Message) -> Value {
    serde_json::to_value(message).unwrap_or_else(|_| json!({ "id": message.id }))
}

/// One tool definition's view.
fn tool_def_metadata(def: &il_assistant_core::ToolDef) -> Value {
    json!({
        "name": def.name,
        "description": def.description,
        "params_schema_json": def.params_schema_json,
    })
}

/// One album's view: identity, name, ordered membership, cover.
fn album_metadata(album: &il_photos_core::Album) -> Value {
    json!({
        "id": album.id,
        "name": album.name,
        "photo_ids": album.photo_ids,
        "cover_photo_id": album.cover_photo_id,
    })
}

/// One asset's registry view for the shells.
fn asset_metadata(asset: &il_wallet_core::Asset) -> Value {
    let kind = match asset.kind {
        il_wallet_core::AssetKind::Crypto => "crypto",
        il_wallet_core::AssetKind::FiatRail => "fiat_rail",
    };
    json!({
        "id": asset.id,
        "rail": asset.rail.to_string(),
        "decimals": asset.decimals,
        "kind": kind,
    })
}

/// One ledger account's view: identity and owner only.
fn account_metadata(account: &il_wallet_core::Account) -> Value {
    json!({ "id": account.id, "owner": account.owner })
}

/// One journal entry's view. Amounts are strings so the core's i128
/// scaled integers survive JSON without precision loss.
fn journal_entry_metadata(entry: &il_wallet_core::JournalEntry) -> Value {
    let postings: Vec<Value> = entry
        .postings
        .iter()
        .map(|p| json!({ "account": p.account, "asset": p.asset, "amount": p.amount.to_string() }))
        .collect();
    json!({
        "id": entry.id,
        "at": entry.at,
        "kind": format!("{:?}", entry.kind),
        "memo": entry.memo,
        "postings": postings,
    })
}

/// Build an `il-vpn-core` `Network` from the FFI spec shape:
///
/// ```json
/// { "id": "...", "owner": "...",
///   "server_private_key": "<base64>", "server_address": "10.8.0.1/24",
///   "listen_port": 51820, "dns": ["10.8.0.1"], "mtu": 1280,
///   "peers": [ { "public_key": "<base64>", "preshared_key": "<base64?>",
///                "endpoint": "host:port?", "allowed_ips": ["10.8.0.2/32"],
///                "persistent_keepalive": 25 } ] }
/// ```
///
/// Optional fields may be omitted. All validation (keys, CIDRs,
/// endpoints, overlap, duplicates) is the core's.
fn network_from_spec(spec: &Value) -> Result<il_vpn_core::Network> {
    let obj = as_object(spec)?;
    let server_address = req_str(obj, "server_address")?;
    let addresses = vec![il_vpn_core::Cidr::from_str(server_address)?];
    let dns = match obj.get("dns") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    FfiError::invalid_request("dns entries must be IP address strings")
                })?;
                out.push(
                    s.trim()
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| FfiError::invalid_request(format!("invalid dns IP {s:?}")))?,
                );
            }
            out
        }
        Some(_) => return Err(FfiError::invalid_request("\"dns\" must be an array of IP strings")),
    };
    let interface = il_vpn_core::Interface {
        name: opt_str(obj, "interface_name")?.unwrap_or_default().to_string(),
        private_key: req_str(obj, "server_private_key")?.to_string(),
        addresses,
        listen_port: opt_u64(obj, "listen_port")?.map(|p| p as u16),
        dns,
        mtu: opt_u64(obj, "mtu")?.map(|m| m as u16),
    };
    let mut peers = Vec::new();
    if let Some(Value::Array(list)) = obj.get("peers") {
        for entry in list {
            let p = as_object(entry)?;
            let mut allowed_ips = Vec::new();
            if let Some(Value::Array(cidrs)) = p.get("allowed_ips") {
                for c in cidrs {
                    let s = c.as_str().ok_or_else(|| {
                        FfiError::invalid_request("allowed_ips entries must be CIDR strings")
                    })?;
                    allowed_ips.push(il_vpn_core::Cidr::from_str(s)?);
                }
            }
            peers.push(il_vpn_core::Peer {
                public_key: req_str(p, "public_key")?.to_string(),
                preshared_key: opt_str(p, "preshared_key")?.map(str::to_string),
                endpoint: opt_str(p, "endpoint")?.map(str::to_string),
                allowed_ips,
                persistent_keepalive: opt_u64(p, "persistent_keepalive")?.map(|k| k as u16),
            });
        }
    }
    let network = il_vpn_core::Network {
        id: opt_str(obj, "id")?.unwrap_or_default().to_string(),
        owner: opt_str(obj, "owner")?.unwrap_or_default().to_string(),
        interface,
        peers,
    };
    network.validate()?;
    Ok(network)
}

// ---------------------------------------------------------------------------
// JSON request field helpers
// ---------------------------------------------------------------------------

fn as_object(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| FfiError::invalid_request("request must be a JSON object"))
}

/// A node in the core's own serialized shape.
fn drive_node_value(node: &il_drive_core::Node) -> Result<Value> {
    serde_json::to_value(node)
        .map_err(|e| FfiError::new("internal", format!("node serialization failed: {e}")))
}

fn drive_node_result(drive: &il_drive_core::Drive, id: &il_drive_core::NodeId) -> Result<Value> {
    let node = drive.get(id).ok_or(il_drive_core::DriveError::NotFound)?;
    Ok(json!({ "node": drive_node_value(node)? }))
}

fn drive_acl_result(drive: &il_drive_core::Drive, id: &il_drive_core::NodeId) -> Result<Value> {
    let entries: Vec<Value> = drive.acl_entries(id).into_iter()
        .map(|e| json!({ "node": e.node.as_str(), "principal": e.principal,
            "role": drive_role_name(e.role) })).collect();
    Ok(json!({ "id": id.as_str(), "acl": entries }))
}

/// A share-link view with the hash material withheld: the core
/// stores only SHA-256 hashes of token and password, and neither
/// hash crosses this boundary — `has_password` states the one fact
/// a shell needs.
fn drive_link_value(link: &il_drive_core::ShareLink) -> Value {
    json!({ "id": link.id.as_str(), "node": link.node.as_str(),
        "role": drive_role_name(link.role), "expires_at": link.expires_at,
        "has_password": link.password_hash.is_some(), "revoked": link.revoked,
        "created_at": link.created_at })
}

fn drive_role_name(role: il_drive_core::Role) -> &'static str {
    match role {
        il_drive_core::Role::Viewer => "viewer",
        il_drive_core::Role::Editor => "editor",
        il_drive_core::Role::Owner => "owner",
    }
}

/// One address book's FFI view: the core's own serialization.
fn contact_book_value(book: &il_contacts_core::AddressBook) -> Value {
    serde_json::to_value(book).expect("AddressBook serialization cannot fail")
}

/// One contact's FFI view: the core's own serialization plus the
/// core-computed `etag` (the value `contacts.delete_contact`'s
/// `if_match` is checked against).
fn contact_value(store: &il_contacts_core::ContactsStore, contact: &il_contacts_core::Contact) -> Value {
    let mut value = serde_json::to_value(contact).expect("Contact serialization cannot fail");
    value["etag"] = json!(store.etag(&contact.id).expect("a stored contact always has an etag"));
    value
}

/// One calendar's FFI view: the core's own serialization.
fn calendar_value(cal: &il_calendar_core::Calendar) -> Value {
    serde_json::to_value(cal).expect("Calendar serialization cannot fail")
}

/// One event's FFI view: the core's own serialization plus the
/// core-computed `etag` (the value `calendar.delete_event`'s
/// `if_match` is checked against).
fn event_value(store: &il_calendar_core::CalendarStore, event: &il_calendar_core::Event) -> Value {
    let mut value = serde_json::to_value(event).expect("Event serialization cannot fail");
    value["etag"] = json!(store.etag(&event.id).expect("a stored event always has an etag"));
    value
}

/// One occurrence's FFI view: the core's own serialization
/// (generated `recurrence_id` and any detached payload included,
/// exactly as the core materialized them).
fn occurrence_value(occ: &il_calendar_core::Occurrence) -> Result<Value> {
    serde_json::to_value(occ)
        .map_err(|e| FfiError::new("internal", format!("occurrence serialization failed: {e}")))
}

/// One cell in the core's own serialized shape.
fn sheets_cell_value(cell: &il_sheets_core::Cell) -> Result<Value> {
    serde_json::to_value(cell)
        .map_err(|e| FfiError::new("internal", format!("cell serialization failed: {e}")))
}

/// One evaluated value in the core's own serialized shape.
fn sheets_value_value(value: &il_sheets_core::Value) -> Result<Value> {
    serde_json::to_value(value)
        .map_err(|e| FfiError::new("internal", format!("value serialization failed: {e}")))
}

/// A recalculation change set as A1-addressed entries, in the
/// core's deterministic (sheet, row, col) set order.
fn sheets_changed_value(changed: &std::collections::BTreeSet<il_sheets_core::CellAddr>) -> Value {
    json!(changed
        .iter()
        .map(|a| json!({ "sheet": a.sheet, "row": a.row, "col": a.col, "a1": a.a1() }))
        .collect::<Vec<_>>())
}

/// Parse an A1 reference field with the core's own parser. The
/// sheet is named by the request's separate `sheet` field, so a
/// sheet-qualified reference is refused (typed, kind `sheets`)
/// rather than silently reinterpreted.
fn sheets_ref(obj: &Map<String, Value>, field: &str) -> Result<(u32, u32)> {
    let parsed = il_sheets_core::parse_a1(req_str(obj, field)?)?;
    if parsed.sheet.is_some() {
        return Err(il_sheets_core::SheetsError::InvalidRef(
            "sheet-qualified reference".to_string(),
        )
        .into());
    }
    Ok((parsed.row, parsed.col))
}

/// Parse the request's `cell` field in the core's own serialized
/// `Cell` shape. A malformed shape is a typed `invalid_request`;
/// the offending shape is never echoed.
fn sheets_cell_from(obj: &Map<String, Value>) -> Result<il_sheets_core::Cell> {
    let raw = obj
        .get("cell")
        .ok_or_else(|| FfiError::invalid_request("missing required field \"cell\""))?;
    serde_json::from_value(raw.clone()).map_err(|_| {
        FfiError::invalid_request("field \"cell\" must be a cell in the core's serialized shape")
    })
}

/// Parse an optional array of integers (an event's `exdates`).
/// A missing/null field yields an empty list; any other shape is
/// a typed `invalid_request`.
fn opt_i64_array(obj: &Map<String, Value>, field: &str) -> Result<Vec<i64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let n = item.as_i64().ok_or_else(|| {
                    FfiError::invalid_request(format!("field \"{field}\" entries must be integers"))
                })?;
                out.push(n);
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request(format!("field \"{field}\" must be an array of integers"))),
    }
}

/// Parse an optional `attendees` array of `{email, status}`
/// objects. A missing status defaults to the core's
/// `NeedsAction`; an unknown status name is a typed
/// `invalid_request`, never a silent default.
fn event_attendees(obj: &Map<String, Value>) -> Result<Vec<il_calendar_core::Attendee>> {
    match obj.get("attendees") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let item = as_object(item)?;
                let status = match opt_str(item, "status")? {
                    None | Some("needs_action") => il_calendar_core::AttendeeStatus::NeedsAction,
                    Some("accepted") => il_calendar_core::AttendeeStatus::Accepted,
                    Some("tentative") => il_calendar_core::AttendeeStatus::Tentative,
                    Some("declined") => il_calendar_core::AttendeeStatus::Declined,
                    Some(other) => {
                        return Err(FfiError::invalid_request(format!(
                            "attendee status \"{other}\" must be \"needs_action\", \"accepted\", \"tentative\" or \"declined\""
                        )))
                    }
                };
                out.push(il_calendar_core::Attendee {
                    email: req_str(item, "email")?.to_string(),
                    status,
                });
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request("field \"attendees\" must be an array of {email, status} objects")),
    }
}

/// Parse an optional `attachments` array of reference objects
/// (`{filename, content_type, reference, size_bytes}` — a
/// reference, never bytes; see the core's `Attachment` docs).
fn event_attachments(obj: &Map<String, Value>) -> Result<Vec<il_calendar_core::Attachment>> {
    match obj.get("attachments") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let item = as_object(item)?;
                out.push(il_calendar_core::Attachment {
                    filename: req_str(item, "filename")?.to_string(),
                    content_type: opt_str(item, "content_type")?.map(str::to_string),
                    reference: req_str(item, "reference")?.to_string(),
                    size_bytes: opt_u64(item, "size_bytes")?,
                });
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request("field \"attachments\" must be an array of attachment objects")),
    }
}

/// Build the core's `EventDraft` from a `calendar.create_event`
/// request object. The draft type is not serializable (the store
/// assigns id + stamps), so fields cross individually and every
/// semantic check stays the core's; this layer only shapes them.
/// The `rrule` string is parsed by the core's own parser — a
/// refusal surfaces as kind `calendar` with the rule payload
/// dropped (see the `CalendarError` mapping).
fn event_draft_from(obj: &Map<String, Value>) -> Result<il_calendar_core::EventDraft> {
    let calendar_id = il_calendar_core::CalendarId(req_str(obj, "calendar_id")?.to_string());
    let mut draft = il_calendar_core::EventDraft::new(
        calendar_id,
        req_str(obj, "title")?,
        req_i64(obj, "start")?,
        req_i64(obj, "end")?,
    );
    draft.all_day = opt_bool(obj, "all_day")?.unwrap_or(false);
    if let Some(tz) = opt_str(obj, "timezone")? {
        draft.timezone = tz.to_string();
    }
    draft.location = opt_str(obj, "location")?.map(str::to_string);
    draft.description = opt_str(obj, "description")?.map(str::to_string);
    if let Some(rrule) = opt_str(obj, "rrule")? {
        draft.recurrence = Some(
            il_calendar_core::Recurrence::parse_rrule(rrule)
                .map_err(il_calendar_core::CalendarError::from)?,
        );
    }
    draft.exdates = opt_i64_array(obj, "exdates")?;
    draft.reminders = opt_i64_array(obj, "reminders")?
        .into_iter()
        .map(|offset_seconds| il_calendar_core::Reminder { offset_seconds })
        .collect();
    draft.attendees = event_attendees(obj)?;
    draft.attachments = event_attachments(obj)?;
    draft.status = match opt_str(obj, "status")? {
        None | Some("confirmed") => il_calendar_core::EventStatus::Confirmed,
        Some("tentative") => il_calendar_core::EventStatus::Tentative,
        Some("cancelled") => il_calendar_core::EventStatus::Cancelled,
        Some(other) => {
            return Err(FfiError::invalid_request(format!(
                "field \"status\" value \"{other}\" must be \"confirmed\", \"tentative\" or \"cancelled\""
            )))
        }
    };
    Ok(draft)
}

/// Parse an optional array of `{kind, value}` objects (a contact's
/// emails or phones). A missing/null field yields an empty list;
/// any other shape is a typed `invalid_request`.
fn typed_values(obj: &Map<String, Value>, field: &str) -> Result<Vec<il_contacts_core::TypedValue>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let item = as_object(item)?;
                out.push(il_contacts_core::TypedValue {
                    kind: opt_str(item, "kind")?.unwrap_or("").to_string(),
                    value: req_str(item, "value")?.to_string(),
                });
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request(format!("field \"{field}\" must be an array of {{kind, value}} objects"))),
    }
}

/// Parse an optional `addresses` array of postal-address objects
/// (vCard ADR components). Missing components default to empty
/// strings, as the core's model allows.
fn postal_addresses(obj: &Map<String, Value>) -> Result<Vec<il_contacts_core::StructuredAddress>> {
    match obj.get("addresses") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let item = as_object(item)?;
                let part = |f: &str| opt_str(item, f).map(|v| v.unwrap_or("").to_string());
                out.push(il_contacts_core::StructuredAddress {
                    kind: part("kind")?,
                    po_box: part("po_box")?,
                    extended: part("extended")?,
                    street: part("street")?,
                    locality: part("locality")?,
                    region: part("region")?,
                    postal_code: part("postal_code")?,
                    country: part("country")?,
                });
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request("field \"addresses\" must be an array of address objects")),
    }
}

fn drive_role_from(obj: &Map<String, Value>) -> Result<il_drive_core::Role> {
    match req_str(obj, "role")? {
        "viewer" => Ok(il_drive_core::Role::Viewer),
        "editor" => Ok(il_drive_core::Role::Editor),
        "owner" => Ok(il_drive_core::Role::Owner),
        _ => Err(FfiError::invalid_request(
            "field \"role\" must be \"viewer\", \"editor\" or \"owner\"")),
    }
}

fn req_str<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str> {
    obj.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| FfiError::invalid_request(format!("missing or non-string field \"{field}\"")))
}

fn opt_str<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<Option<&'a str>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| FfiError::invalid_request(format!("field \"{field}\" must be a string"))),
    }
}

fn req_u64(obj: &Map<String, Value>, field: &str) -> Result<u64> {
    obj.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| FfiError::invalid_request(format!("missing or non-integer field \"{field}\"")))
}

fn opt_u64(obj: &Map<String, Value>, field: &str) -> Result<Option<u64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| FfiError::invalid_request(format!("field \"{field}\" must be an integer"))),
    }
}

fn req_i64(obj: &Map<String, Value>, field: &str) -> Result<i64> {
    obj.get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| FfiError::invalid_request(format!("missing or non-integer field \"{field}\"")))
}

fn opt_i64(obj: &Map<String, Value>, field: &str) -> Result<Option<i64>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| FfiError::invalid_request(format!("field \"{field}\" must be an integer"))),
    }
}

fn opt_u32(obj: &Map<String, Value>, field: &str) -> Result<Option<u32>> {
    match opt_u64(obj, field)? {
        None => Ok(None),
        Some(v) => u32::try_from(v).map(Some).map_err(|_| {
            FfiError::invalid_request(format!("field \"{field}\" is out of range for a dimension"))
        }),
    }
}

fn opt_str_array(obj: &Map<String, Value>, field: &str) -> Result<Vec<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    FfiError::invalid_request(format!("field \"{field}\" entries must be strings"))
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(FfiError::invalid_request(format!("field \"{field}\" must be an array of strings"))),
    }
}

fn opt_bool(obj: &Map<String, Value>, field: &str) -> Result<Option<bool>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| FfiError::invalid_request(format!("field \"{field}\" must be a boolean"))),
    }
}

// ---------------------------------------------------------------------------
// C ABI layer
// ---------------------------------------------------------------------------

/// Opaque session handle. In C: `typedef struct PrismSession PrismSession;`
pub struct PrismSession {
    inner: MobileSession,
}

fn ok_json(result: Value) -> String {
    json!({ "ok": true, "result": result }).to_string()
}

fn err_json(kind: &str, message: &str) -> String {
    json!({ "ok": false, "error": { "kind": kind, "message": message } }).to_string()
}

fn to_c_string(s: String) -> *mut c_char {
    // The JSON we produce never contains NUL; fall back to a static-shape
    // error string rather than panicking if that invariant ever breaks.
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new("{\"ok\":false,\"error\":{\"kind\":\"internal\",\"message\":\"response contained a NUL byte\"}}")
            .expect("static string has no NUL")
            .into_raw(),
    }
}

/// Create a new, empty (locked) session. Never returns null in practice;
/// callers must still check, and must free the handle exactly once with
/// [`prism_session_free`].
///
/// # Safety
/// The returned pointer is owned by the caller until passed to
/// [`prism_session_free`].
#[no_mangle]
pub extern "C" fn prism_session_new() -> *mut PrismSession {
    Box::into_raw(Box::new(PrismSession { inner: MobileSession::new() }))
}

/// Free a session created by [`prism_session_new`]. Passing null is a
/// no-op. After this call the handle is invalid; using it again is
/// undefined behavior on the caller's side.
///
/// # Safety
/// `handle` must be null or a live pointer from [`prism_session_new`]
/// that has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn prism_session_free(handle: *mut PrismSession) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Dispatch one call: `method` and `request_json` are NUL-terminated
/// UTF-8 strings (the request may be `"{}"` for parameterless methods).
/// Always returns a newly allocated JSON string — success and error
/// alike — which the caller frees exactly once with
/// [`prism_string_free`]. A null handle yields kind `unknown_handle`;
/// null/invalid-UTF-8 method or request yields kind `bad_json` /
/// `invalid_request`. This function never unwinds across the boundary.
///
/// # Safety
/// `handle` must be null or a live [`prism_session_new`] handle;
/// `method` and `request_json` must be valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn prism_call(
    handle: *mut PrismSession,
    method: *const c_char,
    request_json: *const c_char,
) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        if handle.is_null() {
            return err_json("unknown_handle", "null session handle");
        }
        if method.is_null() || request_json.is_null() {
            return err_json("bad_json", "method and request_json must be non-null C strings");
        }
        let method = match CStr::from_ptr(method).to_str() {
            Ok(m) => m,
            Err(_) => return err_json("invalid_request", "method is not valid UTF-8"),
        };
        let request_str = match CStr::from_ptr(request_json).to_str() {
            Ok(r) => r,
            Err(_) => return err_json("bad_json", "request is not valid UTF-8"),
        };
        let request: Value = match serde_json::from_str(request_str) {
            Ok(v) => v,
            Err(e) => return err_json("bad_json", &format!("request is not valid JSON: {e}")),
        };
        let session = &mut (*handle).inner;
        match session.call(method, &request) {
            Ok(result) => ok_json(result),
            Err(e) => err_json(e.kind, &e.message),
        }
    });
    match result {
        Ok(s) => to_c_string(s),
        Err(_) => to_c_string(err_json("internal", "internal panic caught at the FFI boundary")),
    }
}

/// Free a string returned by [`prism_call`]. Passing null is a no-op.
///
/// # Safety
/// `ptr` must be null or a live pointer returned by [`prism_call`] that
/// has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn prism_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

// ---------------------------------------------------------------------------
// Tests — every round trip goes through the C ABI itself (prism_call),
// not just the safe API, because the ABI is the surface the shells bind.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// Call the C ABI and return the parsed response, exercising the
    /// full handle/string discipline (freeing both at the end).
    fn abi_call(handle: *mut PrismSession, method: &str, request: &Value) -> Value {
        let m = CString::new(method).unwrap();
        let r = CString::new(request.to_string()).unwrap();
        let out = unsafe { prism_call(handle, m.as_ptr(), r.as_ptr()) };
        assert!(!out.is_null(), "prism_call must always return a string");
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { prism_string_free(out) };
        serde_json::from_str(&text).unwrap()
    }

    fn new_handle() -> *mut PrismSession {
        let h = prism_session_new();
        assert!(!h.is_null());
        h
    }

    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // ASCII "12345678901234567890"

    fn create_and_import(h: *mut PrismSession) -> Value {
        let created = abi_call(
            h,
            "auth.create",
            &json!({ "password": "synthetic shell password", "kdf": "reduced" }),
        );
        assert_eq!(created["ok"], true, "create failed: {created}");
        let imported = abi_call(
            h,
            "auth.import_otpauth",
            &json!({ "uri": format!(
                "otpauth://totp/Synthetic%20Issuer:shell%40example.invalid?secret={RFC_SECRET_B32}&issuer=Synthetic%20Issuer"
            ) }),
        );
        assert_eq!(imported["ok"], true, "import failed: {imported}");
        assert_eq!(imported["result"]["index"], 0);
        assert_eq!(imported["result"]["entry"]["issuer"], "Synthetic Issuer");
        assert_eq!(imported["result"]["entry"]["label"], "shell@example.invalid");
        created
    }

    #[test]
    fn ffi_authenticator_code_matches_core_generation() {
        let h = new_handle();
        create_and_import(h);
        // Fixed time: t=59 -> counter 1 -> RFC 4226 value 287082 (6 digits).
        let via_ffi = abi_call(h, "auth.code", &json!({ "index": 0, "at_unix": 59 }));
        assert_eq!(via_ffi["ok"], true, "code failed: {via_ffi}");
        let expected =
            il_authenticator_core::totp_at_base32(RFC_SECRET_B32, 59, 6, 30, il_authenticator_core::OtpAlgorithm::Sha1)
                .unwrap();
        assert_eq!(expected, "287082");
        assert_eq!(via_ffi["result"]["code"], expected);
        // Listing carries metadata only — the secret must not appear.
        let list = abi_call(h, "auth.list", &json!({}));
        assert_eq!(list["result"]["entries"][0]["kind"], "totp");
        assert!(!list.to_string().contains(RFC_SECRET_B32));
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_authenticator_unlock_round_trip_and_wrong_secret() {
        let h = new_handle();
        let created = create_and_import(h);
        let exported = abi_call(h, "auth.export", &json!({}));
        assert_eq!(exported["ok"], true);
        let enrollment = created["result"]["enrollment"].clone();
        let blob_b64 = exported["result"]["blob_b64"].as_str().unwrap().to_string();
        unsafe { prism_session_free(h) };

        // Fresh session: wrong password is a typed error, and the error
        // output contains neither the password nor the OTP secret.
        let h2 = new_handle();
        let wrong = abi_call(
            h2,
            "auth.unlock",
            &json!({ "password": "definitely wrong password", "enrollment": enrollment, "blob_b64": blob_b64 }),
        );
        assert_eq!(wrong["ok"], false, "wrong password must fail: {wrong}");
        assert_eq!(wrong["error"]["kind"], "authenticator");
        let wrong_text = wrong.to_string();
        assert!(!wrong_text.contains("definitely wrong password"));
        assert!(!wrong_text.contains(RFC_SECRET_B32));

        unsafe { prism_session_free(h2) };

        // Correct-password unlock is exercised end-to-end below on a
        // fresh handle chain (create -> export -> unlock on a second
        // handle), so every value used is owned by a live chain.
        let h3 = new_handle();
        let created3 = {
            // Rebuild the same flow end-to-end on h3 to keep every value
            // owned by a live handle chain.
            let c = abi_call(
                h3,
                "auth.create",
                &json!({ "password": "synthetic shell password", "kdf": "reduced" }),
            );
            assert_eq!(c["ok"], true);
            let i = abi_call(
                h3,
                "auth.import_otpauth",
                &json!({ "uri": format!(
                    "otpauth://totp/Synthetic%20Issuer:shell%40example.invalid?secret={RFC_SECRET_B32}&issuer=Synthetic%20Issuer"
                ) }),
            );
            assert_eq!(i["ok"], true);
            c
        };
        let exported3 = abi_call(h3, "auth.export", &json!({}));
        let h4 = new_handle();
        let unlocked = abi_call(
            h4,
            "auth.unlock",
            &json!({
                "password": "synthetic shell password",
                "enrollment": created3["result"]["enrollment"],
                "blob_b64": exported3["result"]["blob_b64"],
            }),
        );
        assert_eq!(unlocked["ok"], true, "unlock failed: {unlocked}");
        assert_eq!(unlocked["result"]["entries"], 1);
        let code = abi_call(h4, "auth.code", &json!({ "index": 0, "at_unix": 59 }));
        assert_eq!(code["result"]["code"], "287082");
        unsafe { prism_session_free(h3) };
        unsafe { prism_session_free(h4) };
    }

    #[test]
    fn ffi_drive_e2ee_round_trip_byte_equal_and_core_agrees() {
        let h = new_handle();
        let gen = abi_call(h, "drive.generate_key", &json!({}));
        assert_eq!(gen["ok"], true, "generate_key failed: {gen}");
        let drive_key_b64 = gen["result"]["drive_key_b64"].as_str().unwrap().to_string();

        let plaintext: Vec<u8> = (0u8..=255).collect();
        let enc = abi_call(
            h,
            "drive.encrypt",
            &json!({ "plaintext_b64": B64.encode(&plaintext) }),
        );
        assert_eq!(enc["ok"], true, "encrypt failed: {enc}");
        let wrapped_b64 = enc["result"]["wrapped_file_key_b64"].as_str().unwrap().to_string();
        let blob_b64 = enc["result"]["blob_b64"].as_str().unwrap().to_string();
        // Ciphertext must not contain the plaintext (trivially true for
        // AEAD, asserted so a future fake cannot pass).
        assert_ne!(blob_b64, B64.encode(&plaintext));

        let dec = abi_call(
            h,
            "drive.decrypt",
            &json!({ "wrapped_file_key_b64": wrapped_b64, "blob_b64": blob_b64 }),
        );
        assert_eq!(dec["ok"], true, "decrypt failed: {dec}");
        let back = B64.decode(dec["result"]["plaintext_b64"].as_str().unwrap()).unwrap();
        assert_eq!(back, plaintext);

        // The core itself must agree with what the FFI produced: decrypt
        // the FFI pair directly through il-drive-e2ee.
        let key_bytes = B64.decode(&drive_key_b64).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let core_back = il_drive_e2ee::decrypt_file(
            &key,
            &il_drive_e2ee::WrappedFileKey(
                B64.decode(enc["result"]["wrapped_file_key_b64"].as_str().unwrap()).unwrap(),
            ),
            &B64.decode(enc["result"]["blob_b64"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(core_back, plaintext);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_drive_wrong_key_is_typed_error() {
        let h = new_handle();
        assert_eq!(abi_call(h, "drive.generate_key", &json!({}))["ok"], true);
        let enc = abi_call(h, "drive.encrypt", &json!({ "plaintext_b64": B64.encode(b"synthetic payload") }));
        assert_eq!(enc["ok"], true);
        // A different session with a different Drive key cannot decrypt.
        let h2 = new_handle();
        assert_eq!(abi_call(h2, "drive.generate_key", &json!({}))["ok"], true);
        let dec = abi_call(
            h2,
            "drive.decrypt",
            &json!({
                "wrapped_file_key_b64": enc["result"]["wrapped_file_key_b64"],
                "blob_b64": enc["result"]["blob_b64"],
            }),
        );
        assert_eq!(dec["ok"], false);
        assert_eq!(dec["error"]["kind"], "drive_e2ee");
        assert!(!dec.to_string().contains("synthetic payload"));
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }

    fn vpn_spec() -> (Value, String, String) {
        // Deterministic synthetic keypairs via the core's own
        // from-bytes constructor (the pattern its tests use).
        let server = il_vpn_core::keypair_from_private_bytes(&[7u8; 32]);
        let client = il_vpn_core::keypair_from_private_bytes(&[8u8; 32]);
        let spec = json!({
            "id": "synthetic-net",
            "owner": "shell@example.invalid",
            "server_private_key": server.private_key,
            "server_address": "10.8.0.1/24",
            "listen_port": 51820,
            "dns": ["10.8.0.1"],
            "peers": [{
                "public_key": client.public_key,
                "allowed_ips": ["10.8.0.2/32"],
                "persistent_keepalive": 25
            }]
        });
        (spec, server.public_key, client.private_key)
    }

    #[test]
    fn ffi_vpn_config_render_contains_core_material() {
        let h = new_handle();
        let (spec, server_public, client_private) = vpn_spec();
        let built = abi_call(h, "vpn.build_network", &spec);
        assert_eq!(built["ok"], true, "build_network failed: {built}");
        let config = built["result"]["config"].as_str().unwrap();
        assert_eq!(built["result"]["server_public_key"], server_public);
        // The rendered server config carries the peer (client) public
        // key the core validated, and the interface address.
        let client = il_vpn_core::keypair_from_private_bytes(&[8u8; 32]);
        assert!(config.contains(&format!("PublicKey = {}", client.public_key)), "config:\n{config}");
        assert!(config.contains("Address = 10.8.0.1/24"), "config:\n{config}");
        // And it parses back through the core.
        let parsed = il_vpn_core::parse(config).unwrap();
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].public_key, client.public_key);

        // Client config: roles invert — the server's derived public key
        // and the endpoint appear, with full-tunnel AllowedIPs.
        let mut client_spec = spec.clone();
        client_spec["client_public_key"] = json!(client.public_key);
        client_spec["client_private_key"] = json!(client_private);
        client_spec["server_endpoint"] = json!("vpn.example.invalid:51820");
        client_spec["profile"] = json!({ "full_tunnel": true, "dns_via_tunnel": true, "kill_switch": true });
        let rendered = abi_call(h, "vpn.render_client_config", &client_spec);
        assert_eq!(rendered["ok"], true, "render_client_config failed: {rendered}");
        let client_config = rendered["result"]["config"].as_str().unwrap();
        assert!(client_config.contains(&format!("PublicKey = {server_public}")), "client config:\n{client_config}");
        assert!(client_config.contains("Endpoint = vpn.example.invalid:51820"));
        assert!(client_config.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(client_config.contains("Address = 10.8.0.2/32"));
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_photos_library_albums_and_timeline() {
        let h = new_handle();
        // Two photos in different months; taken_at drives the bucket.
        let mar = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-mar", "filename": "Beach Day.jpg", "mime": "image/jpeg",
                      "imported_at": 1711929600_i64, "taken_at": 1709251200_i64, "favorite": true }),
        );
        assert_eq!(mar["ok"], true, "add_photo failed: {mar}");
        assert_eq!(mar["result"]["photo"]["effective_at"], 1709251200_i64);
        assert_eq!(mar["result"]["photo"]["favorite"], true);
        let apr = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-apr", "filename": "mountain.png", "mime": "image/png",
                      "imported_at": 1711929600_i64 }),
        );
        assert_eq!(apr["ok"], true, "add_photo failed: {apr}");

        // Timeline: newest month first; ids inside follow timeline order.
        let timeline = abi_call(h, "photos.timeline", &json!({}));
        assert_eq!(timeline["ok"], true, "timeline failed: {timeline}");
        assert_eq!(timeline["result"]["buckets"][0]["month"], "2024-04");
        assert_eq!(timeline["result"]["buckets"][0]["photo_ids"][0], "blob-apr");
        assert_eq!(timeline["result"]["buckets"][1]["month"], "2024-03");
        assert_eq!(timeline["result"]["buckets"][1]["photo_ids"][0], "blob-mar");
        assert_eq!(timeline["result"]["photos"].as_array().unwrap().len(), 2);

        // Search is case-insensitive filename substring (the core's rule).
        let hits = abi_call(h, "photos.search", &json!({ "query": "BEACH" }));
        assert_eq!(hits["result"]["photo_ids"], json!(["blob-mar"]));
        let none = abi_call(h, "photos.search", &json!({ "query": "zzz" }));
        assert_eq!(none["result"]["photo_ids"], json!([]));

        // Album flow: create, add (re-add is a no-op), list.
        let album = abi_call(
            h,
            "photos.create_album",
            &json!({ "id": "album-1", "name": "Trips" }),
        );
        assert_eq!(album["ok"], true, "create_album failed: {album}");
        let added = abi_call(
            h,
            "photos.album_add_photo",
            &json!({ "album_id": "album-1", "photo_id": "blob-mar" }),
        );
        assert_eq!(added["result"]["album"]["photo_ids"], json!(["blob-mar"]));
        let readded = abi_call(
            h,
            "photos.album_add_photo",
            &json!({ "album_id": "album-1", "photo_id": "blob-mar" }),
        );
        assert_eq!(readded["result"]["album"]["photo_ids"], json!(["blob-mar"]));
        let albums = abi_call(h, "photos.list_albums", &json!({}));
        assert_eq!(albums["result"]["albums"][0]["name"], "Trips");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_photos_errors_are_typed() {
        let h = new_handle();
        let bad_mime = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-x", "filename": "clip.mp4", "mime": "video/mp4",
                      "imported_at": 1711929600_i64 }),
        );
        assert_eq!(bad_mime["ok"], false);
        assert_eq!(bad_mime["error"]["kind"], "photos");

        let ok = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-x", "filename": "still.jpg", "mime": "image/jpeg",
                      "imported_at": 1711929600_i64 }),
        );
        assert_eq!(ok["ok"], true);
        let dup = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-x", "filename": "again.jpg", "mime": "image/jpeg",
                      "imported_at": 1711929600_i64 }),
        );
        assert_eq!(dup["ok"], false);
        assert_eq!(dup["error"]["kind"], "photos");

        let missing_album = abi_call(
            h,
            "photos.album_add_photo",
            &json!({ "album_id": "nope", "photo_id": "blob-x" }),
        );
        assert_eq!(missing_album["ok"], false);
        assert_eq!(missing_album["error"]["kind"], "photos");

        // Zero dimension is refused by the core's validation.
        let zero_dim = abi_call(
            h,
            "photos.add_photo",
            &json!({ "blob_id": "blob-y", "filename": "flat.jpg", "mime": "image/jpeg",
                      "imported_at": 1711929600_i64, "width": 0 }),
        );
        assert_eq!(zero_dim["ok"], false);
        assert_eq!(zero_dim["error"]["kind"], "photos");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_wallet_ledger_deposit_transfer_and_balances() {
        let h = new_handle();
        let assets = abi_call(h, "wallet.list_assets", &json!({}));
        assert_eq!(assets["ok"], true, "list_assets failed: {assets}");
        let usdc = assets["result"]["assets"].as_array().unwrap().iter().find(|a| a["id"] == "USDC").expect("USDC in registry");
        assert_eq!(usdc["decimals"], 6);
        assert_eq!(usdc["kind"], "crypto");
        let a = abi_call(h, "wallet.create_account", &json!({ "id": "acct-a", "owner": "shell@example.invalid" }));
        assert_eq!(a["ok"], true, "create_account failed: {a}");
        assert_eq!(a["result"]["account"]["owner"], "shell@example.invalid");
        let b = abi_call(h, "wallet.create_account", &json!({ "id": "acct-b", "owner": "shell@example.invalid" }));
        assert_eq!(b["ok"], true, "create_account b failed: {b}");
        let dep = abi_call(h, "wallet.deposit", &json!({ "account": "acct-a", "asset": "USDC", "amount": "25.5", "at": 100 }));
        assert_eq!(dep["ok"], true, "deposit failed: {dep}");
        assert_eq!(dep["result"]["entry"]["kind"], "Deposit");
        let tr = abi_call(h, "wallet.transfer", &json!({ "from": "acct-a", "to": "acct-b", "asset": "USDC", "amount": "10", "at": 101 }));
        assert_eq!(tr["ok"], true, "transfer failed: {tr}");
        let bal_a = abi_call(h, "wallet.balance", &json!({ "account": "acct-a", "asset": "USDC" }));
        assert_eq!(bal_a["result"]["scaled"], "15500000");
        assert_eq!(bal_a["result"]["formatted"], "15.500000");
        let bal_b = abi_call(h, "wallet.balance", &json!({ "account": "acct-b", "asset": "USDC" }));
        assert_eq!(bal_b["result"]["formatted"], "10.000000");
        let journal = abi_call(h, "wallet.journal", &json!({}));
        assert_eq!(journal["result"]["entries"].as_array().unwrap().len(), 2);
        let ok_addr = abi_call(h, "wallet.validate_address", &json!({ "asset": "ETH", "address": "0x0000000000000000000000000000000000000000" }));
        assert_eq!(ok_addr["ok"], true, "validate_address failed: {ok_addr}");
        assert_eq!(ok_addr["result"]["valid"], true);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_wallet_errors_are_typed() {
        let h = new_handle();
        let dup = abi_call(h, "wallet.create_account", &json!({ "id": "system:external", "owner": "x" }));
        assert_eq!(dup["ok"], false);
        assert_eq!(dup["error"]["kind"], "wallet");
        let unknown = abi_call(h, "wallet.balance", &json!({ "account": "nope", "asset": "USDC" }));
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["error"]["kind"], "wallet");
        let a = abi_call(h, "wallet.create_account", &json!({ "id": "acct-a", "owner": "o" }));
        assert_eq!(a["ok"], true);
        let over = abi_call(h, "wallet.deposit", &json!({ "account": "acct-a", "asset": "USDC", "amount": "0.0000001" }));
        assert_eq!(over["ok"], false, "over-precision must fail: {over}");
        assert_eq!(over["error"]["kind"], "wallet");
        let b = abi_call(h, "wallet.create_account", &json!({ "id": "acct-b", "owner": "o" }));
        assert_eq!(b["ok"], true);
        let ins = abi_call(h, "wallet.transfer", &json!({ "from": "acct-a", "to": "acct-b", "asset": "USDC", "amount": "1" }));
        assert_eq!(ins["ok"], false);
        assert_eq!(ins["error"]["kind"], "wallet");
        let journal = abi_call(h, "wallet.journal", &json!({}));
        assert_eq!(journal["result"]["entries"].as_array().unwrap().len(), 0);
        let bad_addr = abi_call(h, "wallet.validate_address", &json!({ "asset": "ETH", "address": "0x1234" }));
        assert_eq!(bad_addr["ok"], false);
        assert_eq!(bad_addr["error"]["kind"], "wallet");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_assistant_conversation_prompt_tools_and_turn() {
        let h = new_handle();
        let created = abi_call(
            h,
            "assistant.create_conversation",
            &json!({ "id": "conv-1", "owner": "shell@example.invalid", "now": 100, "session_mode": "guest", "title": "Synthetic" }),
        );
        assert_eq!(created["ok"], true, "create_conversation failed: {created}");
        assert_eq!(created["result"]["conversation"]["session_mode"], "guest");
        assert_eq!(created["result"]["conversation"]["message_count"], 0);

        let sys = abi_call(
            h,
            "assistant.add_text_message",
            &json!({ "id": "m-sys", "role": "system", "text": "You are synthetic.", "now": 101 }),
        );
        assert_eq!(sys["ok"], true, "add system failed: {sys}");
        let user = abi_call(
            h,
            "assistant.add_text_message",
            &json!({ "id": "m-user", "role": "user", "text": "Hello synthetic world", "now": 102 }),
        );
        assert_eq!(user["result"]["message_count"], 2);
        assert_eq!(user["result"]["message"]["content"][0]["kind"], "text");

        let list = abi_call(h, "assistant.list_messages", &json!({}));
        assert_eq!(list["result"]["message_count"], 2);
        assert_eq!(list["result"]["messages"][0]["role"], "system");
        assert_eq!(list["result"]["messages"][1]["role"], "user");

        // Core estimator: "You are synthetic." = 18 chars -> 5 tokens;
        // "Hello synthetic world" = 21 chars -> 6 tokens.
        let est = abi_call(h, "assistant.estimate_tokens", &json!({}));
        assert_eq!(est["result"]["total_tokens"], 11);
        assert_eq!(est["result"]["messages"][0]["tokens"], 5);

        // Budget 6: the system message (5) is never evicted; the user
        // message (6) no longer fits and is evicted as the older suffix.
        let tight = abi_call(h, "assistant.assemble_context", &json!({ "budget_tokens": 6 }));
        assert_eq!(tight["result"]["message_count"], 1);
        assert_eq!(tight["result"]["messages"][0]["id"], "m-sys");
        let roomy = abi_call(h, "assistant.assemble_context", &json!({ "budget_tokens": 100 }));
        assert_eq!(roomy["result"]["message_count"], 2);
        assert_eq!(roomy["result"]["tokens"], 11);

        let prompt = abi_call(
            h,
            "assistant.build_system_prompt",
            &json!({ "persona": "Synthetic persona", "instructions": ["Be terse", "Use examples"], "overrides": ["Prefer lists"] }),
        );
        assert_eq!(prompt["ok"], true, "build_system_prompt failed: {prompt}");
        assert_eq!(
            prompt["result"]["rendered"],
            "[persona]\nSynthetic persona\n[instructions]\n- Be terse\n- Use examples\n[overrides]\n- Prefer lists\n"
        );

        let tool = abi_call(
            h,
            "assistant.register_tool",
            &json!({ "name": "lookup", "description": "Synthetic lookup", "params_schema_json": "{}" }),
        );
        assert_eq!(tool["ok"], true, "register_tool failed: {tool}");
        let tools = abi_call(h, "assistant.list_tools", &json!({}));
        assert_eq!(tools["result"]["tools"][0]["name"], "lookup");

        // The production provider is the core's NotWiredProvider: the
        // turn is a typed provider_failed outcome, not a fabricated
        // answer, and the conversation is left unchanged.
        let turn = abi_call(
            h,
            "assistant.run_turn",
            &json!({ "model_id": "synthetic-model", "temperature": 0.2, "max_tokens": 128, "now": 200 }),
        );
        assert_eq!(turn["ok"], true, "run_turn failed: {turn}");
        assert_eq!(turn["result"]["outcome"], "provider_failed");
        assert_eq!(turn["result"]["steps"], 1);
        assert!(turn["result"]["error"].as_str().unwrap().contains("no model provider is wired"));
        assert_eq!(turn["result"]["message_count"], 2);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_assistant_errors_are_typed() {
        let h = new_handle();
        let no_conv = abi_call(h, "assistant.list_messages", &json!({}));
        assert_eq!(no_conv["ok"], false);
        assert_eq!(no_conv["error"]["kind"], "assistant_no_conversation");

        let created = abi_call(
            h,
            "assistant.create_conversation",
            &json!({ "id": "conv-1", "owner": "shell@example.invalid", "now": 100 }),
        );
        assert_eq!(created["ok"], true);
        assert_eq!(created["result"]["conversation"]["session_mode"], "signed_in");

        let dup_conv = abi_call(
            h,
            "assistant.create_conversation",
            &json!({ "id": "conv-2", "owner": "shell@example.invalid", "now": 101 }),
        );
        assert_eq!(dup_conv["ok"], false);
        assert_eq!(dup_conv["error"]["kind"], "invalid_request");

        let tool_role = abi_call(
            h,
            "assistant.add_text_message",
            &json!({ "id": "m-tool", "role": "tool", "text": "result", "now": 102 }),
        );
        assert_eq!(tool_role["ok"], false);
        assert_eq!(tool_role["error"]["kind"], "invalid_request");

        let bad_role = abi_call(
            h,
            "assistant.add_text_message",
            &json!({ "id": "m-x", "role": "narrator", "text": "hi", "now": 102 }),
        );
        assert_eq!(bad_role["ok"], false);
        assert_eq!(bad_role["error"]["kind"], "invalid_request");

        let tool = abi_call(
            h,
            "assistant.register_tool",
            &json!({ "name": "lookup", "description": "Synthetic lookup", "params_schema_json": "{}" }),
        );
        assert_eq!(tool["ok"], true);
        let dup_tool = abi_call(
            h,
            "assistant.register_tool",
            &json!({ "name": "lookup", "description": "Again", "params_schema_json": "{}" }),
        );
        assert_eq!(dup_tool["ok"], false);
        assert_eq!(dup_tool["error"]["kind"], "assistant");
        // The original definition survives the duplicate attempt.
        let tools = abi_call(h, "assistant.list_tools", &json!({}));
        assert_eq!(tools["result"]["tools"][0]["description"], "Synthetic lookup");
        unsafe { prism_session_free(h) };
    }


    #[test]
    fn ffi_docs_document_flow_through_the_c_abi() {
        let h = new_handle();
        let created = abi_call(
            h,
            "docs.create_document",
            &json!({ "id": "doc-1", "owner": "shell@example.invalid", "title": "Synthetic notes", "now": 100 }),
        );
        assert_eq!(created["ok"], true, "create failed: {created}");
        assert_eq!(created["result"]["version"], 0);
        assert_eq!(created["result"]["document"]["title"], "Synthetic notes");

        // Ops cross in the core's own serialized Op shape.
        let heading = abi_call(
            h,
            "docs.apply_op",
            &json!({ "op": { "op": "insert_block", "index": 0, "block": { "kind": "heading", "level": 1, "runs": [{ "text": "Notes" }] }, "actor": "shell", "lamport": 1 } }),
        );
        assert_eq!(heading["ok"], true, "insert_block failed: {heading}");
        let para = abi_call(
            h,
            "docs.apply_op",
            &json!({ "op": { "op": "insert_block", "index": 1, "block": { "kind": "paragraph", "runs": [{ "text": "Hello" }] }, "actor": "shell", "lamport": 2 } }),
        );
        assert_eq!(para["result"]["version"], 2);
        let typed = abi_call(
            h,
            "docs.apply_op",
            &json!({ "op": { "op": "insert_text", "block": 1, "offset": 5, "text": " world", "actor": "shell", "lamport": 3 } }),
        );
        assert_eq!(typed["result"]["version"], 3);

        let md = abi_call(h, "docs.export_markdown", &json!({}));
        assert_eq!(md["result"]["markdown"], "# Notes\n\nHello world\n");
        let html = abi_call(h, "docs.export_html", &json!({}));
        assert!(html["result"]["html"].as_str().unwrap().contains("Hello world"));
        let docx = abi_call(h, "docs.export_docx", &json!({}));
        assert_eq!(docx["ok"], true);
        let docx_bytes = B64.decode(docx["result"]["docx_b64"].as_str().unwrap()).unwrap();
        assert_eq!(&docx_bytes[..2], b"PK");
        assert_eq!(docx["result"]["bytes"], docx_bytes.len());
        let pdf = abi_call(h, "docs.export_pdf", &json!({}));
        let pdf_bytes = B64.decode(pdf["result"]["pdf_b64"].as_str().unwrap()).unwrap();
        assert_eq!(&pdf_bytes[..4], b"%PDF");
        assert_eq!(pdf["result"]["substituted_characters"], json!([]));

        // History: snapshot before the text insert, the full log, undo.
        let snap = abi_call(h, "docs.snapshot_at", &json!({ "version": 2 }));
        assert_eq!(snap["result"]["document"]["blocks"][1]["runs"][0]["text"], "Hello");
        let log = abi_call(h, "docs.log", &json!({}));
        assert_eq!(log["result"]["ops"].as_array().unwrap().len(), 3);
        let undone = abi_call(h, "docs.undo_last", &json!({ "actor": "shell", "lamport": 4 }));
        assert_eq!(undone["ok"], true, "undo failed: {undone}");
        assert_eq!(undone["result"]["inverse_op"]["op"], "delete_text");
        assert_eq!(undone["result"]["version"], 4);
        let md2 = abi_call(h, "docs.export_markdown", &json!({}));
        assert_eq!(md2["result"]["markdown"], "# Notes\n\nHello\n");

        // Comments: add (doc id is the session's), reply, resolve, list.
        let comment = abi_call(
            h,
            "docs.add_comment",
            &json!({ "id": "c-1", "block": 1, "range": [0, 5], "author": "shell@example.invalid", "text": "Check this", "at": 110 }),
        );
        assert_eq!(comment["ok"], true, "comment failed: {comment}");
        assert_eq!(comment["result"]["comment"]["doc_id"], "doc-1");
        assert_eq!(comment["result"]["comment"]["resolved"], false);
        let replied = abi_call(
            h,
            "docs.reply_comment",
            &json!({ "id": "c-1", "author": "shell@example.invalid", "text": "Done", "at": 111 }),
        );
        assert_eq!(replied["result"]["comment"]["replies"][0]["text"], "Done");
        let resolved = abi_call(h, "docs.resolve_comment", &json!({ "id": "c-1" }));
        assert_eq!(resolved["result"]["comment"]["resolved"], true);
        let comments = abi_call(h, "docs.list_comments", &json!({}));
        assert_eq!(comments["result"]["comments"].as_array().unwrap().len(), 1);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_docs_errors_are_typed() {
        let h = new_handle();
        let no_doc = abi_call(h, "docs.document", &json!({}));
        assert_eq!(no_doc["ok"], false);
        assert_eq!(no_doc["error"]["kind"], "docs_no_document");

        let created = abi_call(
            h,
            "docs.create_document",
            &json!({ "id": "doc-1", "owner": "shell@example.invalid", "title": "Synthetic", "now": 100 }),
        );
        assert_eq!(created["ok"], true);
        let dup = abi_call(
            h,
            "docs.create_document",
            &json!({ "id": "doc-2", "owner": "shell@example.invalid", "title": "Again", "now": 101 }),
        );
        assert_eq!(dup["ok"], false);
        assert_eq!(dup["error"]["kind"], "invalid_request");

        // Not an Op object at all.
        let bad_op = abi_call(h, "docs.apply_op", &json!({ "op": { "op": "explode" } }));
        assert_eq!(bad_op["ok"], false);
        assert_eq!(bad_op["error"]["kind"], "invalid_request");

        // A well-formed op the core rejects: typed docs error, and the
        // document and log are unchanged.
        let out_of_range = abi_call(
            h,
            "docs.apply_op",
            &json!({ "op": { "op": "insert_text", "block": 9, "offset": 0, "text": "x", "actor": "shell", "lamport": 1 } }),
        );
        assert_eq!(out_of_range["ok"], false);
        assert_eq!(out_of_range["error"]["kind"], "docs");
        let doc = abi_call(h, "docs.document", &json!({}));
        assert_eq!(doc["result"]["version"], 0);
        assert_eq!(doc["result"]["document"]["blocks"], json!([]));

        // Undo with an empty log, then undo of a block op: both the
        // core's typed refusals, never silent no-ops.
        let empty_undo = abi_call(h, "docs.undo_last", &json!({ "actor": "shell", "lamport": 2 }));
        assert_eq!(empty_undo["error"]["kind"], "docs");
        let block = abi_call(
            h,
            "docs.apply_op",
            &json!({ "op": { "op": "insert_block", "index": 0, "block": { "kind": "paragraph", "runs": [{ "text": "Hi" }] }, "actor": "shell", "lamport": 3 } }),
        );
        assert_eq!(block["ok"], true);
        let block_undo = abi_call(h, "docs.undo_last", &json!({ "actor": "shell", "lamport": 4 }));
        assert_eq!(block_undo["ok"], false);
        assert_eq!(block_undo["error"]["kind"], "docs");
        let doc2 = abi_call(h, "docs.document", &json!({}));
        assert_eq!(doc2["result"]["version"], 1);

        let future = abi_call(h, "docs.snapshot_at", &json!({ "version": 99 }));
        assert_eq!(future["error"]["kind"], "docs");
        let unknown_comment = abi_call(h, "docs.resolve_comment", &json!({ "id": "nope" }));
        assert_eq!(unknown_comment["error"]["kind"], "docs");
        let bad_range = abi_call(
            h,
            "docs.add_comment",
            &json!({ "id": "c-x", "block": 0, "range": [1], "author": "a", "text": "t" }),
        );
        assert_eq!(bad_range["error"]["kind"], "invalid_request");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_meet_lifecycle_tokens_and_participants() {
        let h = new_handle();
        let created = abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Synthetic sync", "scheduled_start": 100_000,
                "scheduled_end": 101_800, "now": 99_000, "waiting_room": true,
                "mute_on_entry": true, "password": "synthetic meeting password"
            }),
        );
        assert_eq!(created["ok"], true, "create failed: {created}");
        let m = &created["result"]["meeting"];
        assert_eq!(m["state"], "scheduled");
        assert_eq!(m["duration_minutes"], 30);
        assert_eq!(m["password_protected"], true);
        assert_eq!(m["caps"]["plan"], "accountless_host");
        assert_eq!(m["caps"]["max_participants"], 4);
        assert_eq!(m["calendar_sync"], "not_wired_calendar_seam_only");
        // Neither the password nor the core's verifier crosses.
        assert!(!created.to_string().contains("synthetic meeting password"));
        assert!(!created
            .to_string()
            .contains(&il_meet_core::hash_password("synthetic meeting password")));

        let series = abi_call(
            h,
            "meet.set_recurrence",
            &json!({ "frequency": "weekly", "count": 3 }),
        );
        assert_eq!(series["result"]["meeting"]["recurrence"]["rrule"], "FREQ=WEEKLY;COUNT=3");
        let windows = abi_call(h, "meet.occurrences", &json!({}));
        assert_eq!(windows["result"]["occurrences"].as_array().unwrap().len(), 3);
        assert_eq!(windows["result"]["occurrences"][1]["start"], 100_000 + 604_800);

        let settings = abi_call(h, "meet.update_settings", &json!({ "recording_mode": "off" }));
        assert_eq!(settings["result"]["meeting"]["settings"]["recording_mode"], "off");
        assert_eq!(settings["result"]["meeting"]["waiting_room"], true);
        let started = abi_call(h, "meet.start", &json!({ "now": 100_000 }));
        assert_eq!(started["result"]["meeting"]["state"], "active");

        // A guest token: raw value exactly once, at issue.
        let issued = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "role": "guest", "ttl_secs": 3_600, "now": 100_000 }),
        );
        assert_eq!(issued["ok"], true, "issue failed: {issued}");
        let raw = issued["result"]["token"].as_str().unwrap().to_string();
        let valid = abi_call(
            h,
            "meet.validate_join_token",
            &json!({ "token": raw, "now": 100_100 }),
        );
        assert_eq!(valid["result"]["role"], "guest");
        assert!(!valid.to_string().contains(&raw));

        // Caller-asserted privilege is ignored: the token fixes the
        // role, the waiting room holds the guest, mute-on-entry applies.
        let guest = abi_call(
            h,
            "meet.join",
            &json!({
                "display_name": "Guest One", "token": raw, "now": 100_100,
                "role": "co_host", "is_host": true
            }),
        );
        assert_eq!(guest["ok"], true, "join failed: {guest}");
        let g = &guest["result"]["participant"];
        assert_eq!(g["role"], "guest");
        assert_eq!(g["is_host"], false);
        assert_eq!(g["state"], "join_requested");
        assert_eq!(g["muted"], true);
        let guest_id = g["id"].as_str().unwrap().to_string();
        let admitted = abi_call(
            h,
            "meet.admit_participant",
            &json!({ "participant_id": guest_id, "now": 100_200 }),
        );
        assert_eq!(admitted["result"]["participant"]["state"], "admitted");

        // The meeting password admits a participant (still waiting);
        // a co-host token bypasses the waiting room, per the core.
        let by_password = abi_call(
            h,
            "meet.join",
            &json!({
                "display_name": "Pat", "password": "synthetic meeting password",
                "now": 100_300
            }),
        );
        assert_eq!(by_password["result"]["participant"]["role"], "participant");
        assert_eq!(by_password["result"]["participant"]["state"], "join_requested");
        let pat_id = by_password["result"]["participant"]["id"].as_str().unwrap().to_string();
        abi_call(h, "meet.admit_participant", &json!({ "participant_id": pat_id, "now": 100_400 }));
        let co = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "role": "co_host", "ttl_secs": 3_600, "now": 100_000 }),
        );
        let co_join = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Co", "token": co["result"]["token"], "now": 100_500 }),
        );
        assert_eq!(co_join["result"]["participant"]["role"], "co_host");
        assert_eq!(co_join["result"]["participant"]["state"], "admitted");
        let list = abi_call(h, "meet.list_participants", &json!({}));
        assert_eq!(list["result"]["participants"].as_array().unwrap().len(), 3);
        assert!(!list.to_string().contains(&raw));

        // Removal bumps the core's membership epoch; leave and end
        // are the core's transitions.
        let removed = abi_call(
            h,
            "meet.remove_participant",
            &json!({ "participant_id": guest_id, "now": 100_600 }),
        );
        assert_eq!(removed["result"]["participant"]["state"], "left");
        assert_eq!(removed["result"]["membership_epoch"], 1);
        let left = abi_call(
            h,
            "meet.leave_participant",
            &json!({ "participant_id": pat_id, "now": 100_700 }),
        );
        assert_eq!(left["result"]["participant"]["state"], "left");
        let ended = abi_call(h, "meet.end", &json!({ "now": 101_800 }));
        assert_eq!(ended["result"]["meeting"]["state"], "ended");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_meet_errors_are_typed_and_sessions_isolated() {
        let h = new_handle();
        let no_meeting = abi_call(h, "meet.meeting", &json!({}));
        assert_eq!(no_meeting["ok"], false);
        assert_eq!(no_meeting["error"]["kind"], "meet_no_meeting");

        // Over the accountless-host duration cap: the core's refusal,
        // and nothing is stored. An empty password never downgrades.
        let too_long = abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Marathon", "scheduled_start": 0, "scheduled_end": 7_200
            }),
        );
        assert_eq!(too_long["error"]["kind"], "meet");
        assert_eq!(abi_call(h, "meet.meeting", &json!({}))["error"]["kind"], "meet_no_meeting");
        let empty_pw = abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Sync", "scheduled_start": 0, "scheduled_end": 1_800,
                "password": ""
            }),
        );
        assert_eq!(empty_pw["error"]["kind"], "invalid_request");

        let created = abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Sync", "scheduled_start": 0, "scheduled_end": 1_800,
                "password": "synthetic meeting password"
            }),
        );
        assert_eq!(created["ok"], true);
        let dup = abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Again", "scheduled_start": 0, "scheduled_end": 1_800
            }),
        );
        assert_eq!(dup["error"]["kind"], "invalid_request");

        // Missing and wrong passwords, and an unknown token: typed
        // core refusals that echo no credential and store nobody.
        let missing = abi_call(h, "meet.join", &json!({ "display_name": "No Pw", "now": 10 }));
        assert_eq!(missing["error"]["kind"], "meet");
        let wrong = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Wrong", "password": "not-the-password-xyz", "now": 10 }),
        );
        assert_eq!(wrong["error"]["kind"], "meet");
        assert!(!wrong.to_string().contains("not-the-password-xyz"));
        let bad_token = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Bad", "token": "deadbeefcafe", "now": 10 }),
        );
        assert_eq!(bad_token["error"]["kind"], "meet");
        assert!(!bad_token.to_string().contains("deadbeefcafe"));
        let list = abi_call(h, "meet.list_participants", &json!({}));
        assert_eq!(list["result"]["participants"], json!([]));

        // Recurrence shape vs rule validation, lifecycle, unknowns.
        let both = abi_call(
            h,
            "meet.set_recurrence",
            &json!({ "frequency": "daily", "count": 2, "until": 999_999 }),
        );
        assert_eq!(both["error"]["kind"], "invalid_request");
        let zero = abi_call(
            h,
            "meet.set_recurrence",
            &json!({ "frequency": "daily", "interval": 0, "count": 2 }),
        );
        assert_eq!(zero["error"]["kind"], "meet");
        let over_cap = abi_call(
            h,
            "meet.set_recurrence",
            &json!({ "frequency": "daily", "count": 99 }),
        );
        assert_eq!(over_cap["error"]["kind"], "meet");
        assert_eq!(abi_call(h, "meet.start", &json!({ "now": 0 }))["ok"], true);
        assert_eq!(abi_call(h, "meet.start", &json!({ "now": 1 }))["error"]["kind"], "meet");
        let unknown = abi_call(h, "meet.admit_participant", &json!({ "participant_id": "nope" }));
        assert_eq!(unknown["error"]["kind"], "meet");

        // Expiry and revocation are the core's typed token errors.
        let short = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "ttl_secs": 10, "now": 1_000 }),
        );
        let expired = abi_call(
            h,
            "meet.validate_join_token",
            &json!({ "token": short["result"]["token"], "now": 2_000 }),
        );
        assert_eq!(expired["error"]["kind"], "meet");
        let live = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "ttl_secs": 3_600, "now": 1_000 }),
        );
        let raw = live["result"]["token"].as_str().unwrap().to_string();
        let revoked = abi_call(
            h,
            "meet.revoke_join_token",
            &json!({ "token_id": live["result"]["token_id"] }),
        );
        assert_eq!(revoked["result"]["revoked"], true);
        let after = abi_call(
            h,
            "meet.validate_join_token",
            &json!({ "token": raw, "now": 1_100 }),
        );
        assert_eq!(after["error"]["kind"], "meet");

        // A second session shares nothing: no meeting, and the first
        // session's token means nothing to its own meeting.
        let h2 = new_handle();
        assert_eq!(abi_call(h2, "meet.meeting", &json!({}))["error"]["kind"], "meet_no_meeting");
        abi_call(
            h2,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "other@example.invalid",
                "title": "Other", "scheduled_start": 0, "scheduled_end": 1_800
            }),
        );
        let foreign = abi_call(
            h2,
            "meet.validate_join_token",
            &json!({ "token": raw, "now": 1_100 }),
        );
        assert_eq!(foreign["error"]["kind"], "meet");
        assert_eq!(
            abi_call(h2, "meet.list_participants", &json!({}))["result"]["participants"],
            json!([])
        );
        unsafe { prism_session_free(h2) };
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_meet_lock_deny_and_participant_cap() {
        let h = new_handle();
        abi_call(
            h,
            "meet.create_meeting",
            &json!({
                "tenant": "synthetic", "organizer": "shell@example.invalid",
                "title": "Open room", "scheduled_start": 0, "scheduled_end": 1_800,
                "waiting_room": true
            }),
        );
        // Locked: a passwordless guest is refused; a co-host token
        // holder still enters, exactly the service's rule.
        abi_call(h, "meet.set_locked", &json!({ "locked": true }));
        let locked_out = abi_call(h, "meet.join", &json!({ "display_name": "Late", "now": 10 }));
        assert_eq!(locked_out["error"]["kind"], "meet");
        let co = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "role": "co_host", "ttl_secs": 3_600, "now": 0 }),
        );
        let co_join = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Co", "token": co["result"]["token"], "now": 10 }),
        );
        assert_eq!(co_join["result"]["participant"]["state"], "admitted");
        abi_call(h, "meet.set_locked", &json!({ "locked": false }));

        // Deny revokes the presented token: the same credential can
        // neither validate nor re-request.
        let guest_token = abi_call(
            h,
            "meet.issue_join_token",
            &json!({ "ttl_secs": 3_600, "now": 0 }),
        );
        let raw = guest_token["result"]["token"].as_str().unwrap().to_string();
        let waiter = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Waiter", "token": raw, "now": 20 }),
        );
        let waiter_id = waiter["result"]["participant"]["id"].as_str().unwrap().to_string();
        let denied = abi_call(h, "meet.deny_participant", &json!({ "participant_id": waiter_id }));
        assert_eq!(denied["result"]["participant"]["state"], "denied");
        let rejoin = abi_call(
            h,
            "meet.join",
            &json!({ "display_name": "Waiter", "token": raw, "now": 30 }),
        );
        assert_eq!(rejoin["error"]["kind"], "meet");

        // The accountless cap is 4 admitted: the co-host plus three
        // admissions fill it, and the fourth waiter stays waiting.
        let mut waiter_ids = Vec::new();
        for n in 0..4 {
            let joined = abi_call(
                h,
                "meet.join",
                &json!({ "display_name": format!("Guest {n}"), "now": 40 + n }),
            );
            assert_eq!(joined["result"]["participant"]["state"], "join_requested");
            waiter_ids.push(joined["result"]["participant"]["id"].as_str().unwrap().to_string());
        }
        for id in &waiter_ids[..3] {
            let ok = abi_call(
                h,
                "meet.admit_participant",
                &json!({ "participant_id": id, "now": 100 }),
            );
            assert_eq!(ok["result"]["participant"]["state"], "admitted");
        }
        let over = abi_call(
            h,
            "meet.admit_participant",
            &json!({ "participant_id": waiter_ids[3], "now": 100 }),
        );
        assert_eq!(over["ok"], false);
        assert_eq!(over["error"]["kind"], "meet");
        let list = abi_call(h, "meet.list_participants", &json!({}));
        let still = list["result"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == waiter_ids[3].as_str())
            .unwrap()
            .clone();
        assert_eq!(still["state"], "join_requested");
        unsafe { prism_session_free(h) };
    }


    /// One synthetic message in the core's serialized shape.
    fn mail_fixture(id: &str, folder: &str, subject: &str, body: &str, date: i64) -> Value {
        json!({
            "id": id, "folder_id": folder, "label_ids": [],
            "from": "ada@example.invalid", "to": ["shell@example.invalid"],
            "cc": [], "bcc": [], "subject": subject, "date": date,
            "message_id_header": format!("<{id}@example.invalid>"),
            "in_reply_to": null, "references": [],
            "flags": { "read": false, "starred": false, "answered": false },
            "body_text": body, "body_html": null, "attachments": [],
            "size_bytes": 0, "send_status": "regular",
            "created_at": date, "updated_at": date
        })
    }

    fn mail_session(h: *mut PrismSession) {
        let created = abi_call(h, "mail.create_mailbox", &json!({ "owner": "shell@example.invalid" }));
        assert_eq!(created["ok"], true, "create mailbox failed: {created}");
        assert_eq!(created["result"]["folders"].as_array().unwrap().len(), 7);
    }

    #[test]
    fn ffi_mail_mailbox_lifecycle_and_send_queue_states() {
        let h = new_handle();
        mail_session(h);
        // Custom folder + label, rename through the core.
        let folder = abi_call(h, "mail.create_folder", &json!({ "name": "Projects" }));
        assert_eq!(folder["ok"], true, "{folder}");
        let fid = folder["result"]["folder"]["id"].as_str().unwrap().to_string();
        let renamed = abi_call(h, "mail.rename_folder", &json!({ "id": fid, "name": "Work" }));
        assert_eq!(renamed["result"]["folder"]["name"], "Work");
        let label = abi_call(h, "mail.create_label", &json!({ "name": "Important" }));
        let lid = label["result"]["label"]["id"].as_str().unwrap().to_string();

        // Store, label (never moves), flag partially, then move.
        let added = abi_call(h, "mail.add_message", &json!({ "message":
            mail_fixture("m-1", "inbox", "Quarterly plan", "the plan body", 100) }));
        assert_eq!(added["ok"], true, "{added}");
        assert_eq!(added["result"]["message"]["size_bytes"], 13); // core computed size
        let labelled = abi_call(h, "mail.apply_label", &json!({ "id": "m-1", "label_id": lid }));
        assert_eq!(labelled["result"]["message"]["folder_id"], "inbox");
        assert_eq!(labelled["result"]["message"]["label_ids"][0], lid.as_str());
        let flagged = abi_call(h, "mail.set_flags", &json!({ "id": "m-1", "read": true, "starred": true }));
        assert_eq!(flagged["result"]["message"]["flags"], json!({ "read": true, "starred": true, "answered": false }));
        let moved = abi_call(h, "mail.move_message", &json!({ "id": "m-1", "folder_id": fid }));
        assert_eq!(moved["result"]["message"]["folder_id"], fid.as_str());
        assert_eq!(abi_call(h, "mail.list_messages", &json!({ "folder_id": "inbox" }))["result"]["messages"].as_array().unwrap().len(), 0);
        let sizes = abi_call(h, "mail.sizes", &json!({}));
        assert_eq!(sizes["result"]["total_bytes"], 13);
        assert!(sizes["result"]["folders"].as_array().unwrap().iter()
            .any(|f| f["folder_id"] == fid.as_str() && f["bytes"] == 13));

        // Draft forces Drafts/Draft, then the core queue states:
        // queued -> failed (stays Outbox) -> queued -> sent (Sent).
        // State only — this layer transmits nothing.
        let draft = abi_call(h, "mail.create_draft", &json!({ "message":
            mail_fixture("m-2", "inbox", "Hello", "draft body", 200) }));
        assert_eq!(draft["result"]["message"]["folder_id"], "drafts");
        assert_eq!(draft["result"]["message"]["send_status"], "draft");
        let queued = abi_call(h, "mail.queue_send", &json!({ "id": "m-2", "now": 300 }));
        assert_eq!(queued["result"]["message"]["folder_id"], "outbox");
        assert_eq!(queued["result"]["message"]["send_status"], "queued");
        let failed = abi_call(h, "mail.mark_failed", &json!({ "id": "m-2", "now": 310 }));
        assert_eq!(failed["result"]["message"]["folder_id"], "outbox");
        assert_eq!(failed["result"]["message"]["send_status"], "failed");
        assert_eq!(abi_call(h, "mail.queue_send", &json!({ "id": "m-2", "now": 320 }))["ok"], true);
        let sent = abi_call(h, "mail.mark_sent", &json!({ "id": "m-2", "now": 330 }));
        assert_eq!(sent["result"]["message"]["folder_id"], "sent");
        assert_eq!(sent["result"]["message"]["send_status"], "sent");
        assert_eq!(sent["result"]["message"]["updated_at"], 330);

        // Label deletion strips it from messages; empty custom folder deletes.
        assert_eq!(abi_call(h, "mail.delete_label", &json!({ "id": lid }))["ok"], true);
        assert_eq!(abi_call(h, "mail.get_message", &json!({ "id": "m-1" }))["result"]["message"]["label_ids"].as_array().unwrap().len(), 0);
        let temp = abi_call(h, "mail.create_folder", &json!({ "name": "Temp", "parent_id": fid }));
        let tid = temp["result"]["folder"]["id"].as_str().unwrap().to_string();
        let to_root = abi_call(h, "mail.move_folder", &json!({ "id": tid }));
        assert_eq!(to_root["result"]["folder"]["parent_id"], Value::Null);
        assert_eq!(abi_call(h, "mail.delete_folder", &json!({ "id": tid }))["ok"], true);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_mail_search_threads_labels_and_phishing() {
        let h = new_handle();
        mail_session(h);
        let label = abi_call(h, "mail.create_label", &json!({ "name": "Receipts" }));
        let lid = label["result"]["label"]["id"].as_str().unwrap().to_string();
        assert_eq!(abi_call(h, "mail.add_message", &json!({ "message":
            mail_fixture("m-1", "inbox", "Invoice April", "total due soon", 100) }))["ok"], true);
        let mut reply = mail_fixture("m-2", "inbox", "Re: Invoice April", "paid in full", 200);
        reply["in_reply_to"] = json!("<m-1@example.invalid>");
        reply["references"] = json!(["<m-1@example.invalid>"]);
        reply["flags"]["read"] = json!(true);
        assert_eq!(abi_call(h, "mail.add_message", &json!({ "message": reply }))["ok"], true);
        let mut phish = mail_fixture("m-3", "inbox", "Verify now", "verify", 300);
        phish["body_html"] = json!("<a href=\"https://evil.example.invalid/login\">https://bank.example.invalid/login</a>");
        assert_eq!(abi_call(h, "mail.add_message", &json!({ "message": phish }))["ok"], true);
        abi_call(h, "mail.apply_label", &json!({ "id": "m-1", "label_id": lid }));

        // Core search: AND terms, unread filter, label filter, order.
        let hits = abi_call(h, "mail.search", &json!({ "text": "invoice" }));
        let ids: Vec<&str> = hits["result"]["messages"].as_array().unwrap().iter()
            .map(|m| m["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["m-2", "m-1"]); // date descending
        let unread = abi_call(h, "mail.search", &json!({ "text": "invoice", "unread_only": true }));
        assert_eq!(unread["result"]["messages"].as_array().unwrap().len(), 1);
        assert_eq!(unread["result"]["messages"][0]["id"], "m-1");
        let by_label = abi_call(h, "mail.search", &json!({ "label_id": lid }));
        assert_eq!(by_label["result"]["messages"][0]["id"], "m-1");
        assert_eq!(abi_call(h, "mail.search", &json!({ "text": "invoice nonexistent" }))["result"]["messages"].as_array().unwrap().len(), 0);
        // Removing the label is visible to the same query.
        abi_call(h, "mail.remove_label", &json!({ "id": "m-1", "label_id": lid }));
        assert_eq!(abi_call(h, "mail.search", &json!({ "label_id": lid }))["result"]["messages"].as_array().unwrap().len(), 0);

        // Header-graph thread joins m-1+m-2; the phish stands alone.
        let threads = abi_call(h, "mail.threads", &json!({}));
        let list = threads["result"]["threads"].as_array().unwrap();
        assert_eq!(list.len(), 2, "{threads}");
        let invoice = list.iter().find(|t| t["summary"]["count"] == 2).unwrap();
        assert_eq!(invoice["message_ids"], json!(["m-1", "m-2"]));
        assert_eq!(invoice["summary"]["unread_count"], 1);

        // Deterministic phishing: link text host != href host is high risk.
        let report = abi_call(h, "mail.analyze_phishing", &json!({ "id": "m-3" }));
        assert_eq!(report["result"]["report"]["verdict"], "high_risk", "{report}");
        assert!(report["result"]["report"]["warnings"].as_array().unwrap().iter()
            .any(|w| w["kind"] == "link_text_mismatch"));
        let clean = abi_call(h, "mail.analyze_phishing", &json!({ "id": "m-1" }));
        assert_eq!(clean["result"]["report"]["verdict"], "clean");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_mail_errors_are_typed_and_sessions_isolated() {
        let h = new_handle();
        assert_eq!(abi_call(h, "mail.list_folders", &json!({}))["error"]["kind"], "mail_no_mailbox");
        mail_session(h);
        assert_eq!(abi_call(h, "mail.create_mailbox", &json!({ "owner": "x@example.invalid" }))["error"]["kind"], "invalid_request");
        assert_eq!(abi_call(h, "mail.get_message", &json!({ "id": "nope" }))["error"]["kind"], "mail");
        assert_eq!(abi_call(h, "mail.rename_folder", &json!({ "id": "inbox", "name": "X" }))["error"]["kind"], "mail");
        assert_eq!(abi_call(h, "mail.list_messages", &json!({ "folder_id": "nope" }))["error"]["kind"], "mail");

        // A malformed Message is invalid_request and echoes no body.
        let bad = abi_call(h, "mail.add_message", &json!({ "message":
            { "id": "m-x", "body_text": "SECRET-BODY-DO-NOT-ECHO", "send_status": "explode" } }));
        assert_eq!(bad["error"]["kind"], "invalid_request");
        assert!(!bad.to_string().contains("SECRET-BODY-DO-NOT-ECHO"));

        assert_eq!(abi_call(h, "mail.add_message", &json!({ "message":
            mail_fixture("m-1", "inbox", "One", "body", 100) }))["ok"], true);
        // Duplicate id refused; a regular message cannot be queued;
        // a recipient-less draft fails the core send validation.
        assert_eq!(abi_call(h, "mail.add_message", &json!({ "message":
            mail_fixture("m-1", "inbox", "Again", "body", 101) }))["error"]["kind"], "invalid_request");
        assert_eq!(abi_call(h, "mail.queue_send", &json!({ "id": "m-1", "now": 1 }))["error"]["kind"], "mail");
        let mut no_rcpt = mail_fixture("m-2", "drafts", "Nobody", "body", 102);
        no_rcpt["to"] = json!([]);
        assert_eq!(abi_call(h, "mail.create_draft", &json!({ "message": no_rcpt }))["ok"], true);
        assert_eq!(abi_call(h, "mail.queue_send", &json!({ "id": "m-2", "now": 2 }))["error"]["kind"], "mail");
        assert_eq!(abi_call(h, "mail.get_message", &json!({ "id": "m-2" }))["result"]["message"]["folder_id"], "drafts");

        // Isolation: a fresh session has no mailbox, then its own empty one.
        let h2 = new_handle();
        assert_eq!(abi_call(h2, "mail.get_message", &json!({ "id": "m-1" }))["error"]["kind"], "mail_no_mailbox");
        mail_session(h2);
        assert_eq!(abi_call(h2, "mail.list_messages", &json!({}))["result"]["messages"].as_array().unwrap().len(), 0);
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }

    #[test]
    fn ffi_drive_tree_trash_and_usage_lifecycle() {
        let h = new_handle();
        let folder = abi_call(h, "drive.create_folder", &json!({
            "owner_id": "owner-1", "name": "Docs", "now": 100 }));
        assert_eq!(folder["ok"], true, "{folder}");
        let fid = folder["result"]["node"]["id"].as_str().unwrap().to_string();
        let file = abi_call(h, "drive.create_file", &json!({
            "owner_id": "owner-1", "parent_id": fid, "name": "a.bin",
            "size_bytes": 400, "blob_ref": "blob-a", "now": 101 }));
        let aid = file["result"]["node"]["id"].as_str().unwrap().to_string();
        assert_eq!(file["result"]["node"]["kind"]["type"], "file");
        // Case-insensitive sibling conflict is the core's typed error.
        assert_eq!(abi_call(h, "drive.create_file", &json!({
            "owner_id": "owner-1", "parent_id": fid, "name": "A.BIN",
            "size_bytes": 1, "blob_ref": "blob-x", "now": 102 }))["error"]["kind"], "drive");
        // Cross-owner placement refused; a second owner's tree pools.
        assert_eq!(abi_call(h, "drive.create_file", &json!({
            "owner_id": "owner-2", "parent_id": fid, "name": "intruder.bin",
            "size_bytes": 1, "blob_ref": "blob-x", "now": 102 }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.create_file", &json!({
            "owner_id": "owner-2", "name": "theirs.bin",
            "size_bytes": 1000, "blob_ref": "blob-c", "now": 103 }))["ok"], true);
        let usage = abi_call(h, "drive.usage", &json!({ "owner_id": "owner-1" }));
        assert_eq!(usage["result"]["pooled_bytes"], 1400);
        assert_eq!(usage["result"]["owner"]["usage_bytes"], 400);
        assert_eq!(abi_call(h, "drive.subtree_bytes", &json!({ "id": fid }))["result"]["subtree_bytes"], 400);

        // Rename, move to root, cycle refusal.
        assert_eq!(abi_call(h, "drive.rename_node", &json!({
            "id": aid, "name": "renamed.bin", "now": 110 }))["result"]["node"]["name"], "renamed.bin");
        let sub = abi_call(h, "drive.create_folder", &json!({
            "owner_id": "owner-1", "parent_id": fid, "name": "Sub", "now": 111 }));
        let sid = sub["result"]["node"]["id"].as_str().unwrap().to_string();
        assert_eq!(abi_call(h, "drive.move_node", &json!({
            "id": fid, "parent_id": sid, "now": 112 }))["error"]["kind"], "drive");

        // Trash group, restore, then permanent delete frees bytes.
        assert_eq!(abi_call(h, "drive.delete_node", &json!({ "id": aid }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.trash_node", &json!({ "id": fid, "now": 200 }))["result"]["node"]["trashed"], true);
        assert_eq!(abi_call(h, "drive.usage", &json!({ "owner_id": "owner-1" }))["result"]["owner"]["trashed_bytes"], 400);
        // A subtree member cannot be restored on its own.
        assert_eq!(abi_call(h, "drive.restore_node", &json!({ "id": aid, "now": 201 }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.restore_node", &json!({ "id": fid, "now": 202 }))["result"]["node"]["trashed"], false);
        assert_eq!(abi_call(h, "drive.trash_node", &json!({ "id": fid, "now": 203 }))["ok"], true);
        let deleted = abi_call(h, "drive.delete_node", &json!({ "id": fid }));
        assert_eq!(deleted["result"]["freed_bytes"], 400);
        assert_eq!(abi_call(h, "drive.get_node", &json!({ "id": aid }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.usage", &json!({}))["result"]["pooled_bytes"], 1000);
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_drive_acl_and_share_links_never_echo_secrets() {
        let h = new_handle();
        let folder = abi_call(h, "drive.create_folder", &json!({
            "owner_id": "owner-1", "name": "Docs", "now": 100 }));
        let fid = folder["result"]["node"]["id"].as_str().unwrap().to_string();
        let file = abi_call(h, "drive.create_file", &json!({
            "owner_id": "owner-1", "parent_id": fid, "name": "a.bin",
            "size_bytes": 10, "blob_ref": "blob-a", "now": 100 }));
        let aid = file["result"]["node"]["id"].as_str().unwrap().to_string();

        // Inheritance, highest wins, owner-grant rule, revocation.
        assert_eq!(abi_call(h, "drive.effective_role", &json!({
            "id": aid, "user": "alice" }))["result"]["role"], Value::Null);
        assert_eq!(abi_call(h, "drive.grant", &json!({
            "id": fid, "actor": "owner-1", "principal": "alice", "role": "viewer" }))["ok"], true);
        assert_eq!(abi_call(h, "drive.effective_role", &json!({
            "id": aid, "user": "alice" }))["result"]["role"], "viewer");
        assert_eq!(abi_call(h, "drive.grant", &json!({
            "id": fid, "actor": "alice", "principal": "bob", "role": "owner" }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.acl_entries", &json!({ "id": fid }))["result"]["acl"].as_array().unwrap().len(), 1);
        assert_eq!(abi_call(h, "drive.revoke", &json!({
            "id": fid, "actor": "owner-1", "principal": "alice" }))["result"]["acl"].as_array().unwrap().len(), 0);

        // Password link: token once at creation, hashes never, the
        // password itself never echoed anywhere.
        let created = abi_call(h, "drive.create_share_link", &json!({
            "id": aid, "actor": "owner-1", "role": "editor",
            "expires_at": 1000, "password": "LINK-PW-DO-NOT-ECHO", "now": 500 }));
        assert_eq!(created["ok"], true, "{created}");
        let token = created["result"]["token"].as_str().unwrap().to_string();
        let lid = created["result"]["link"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["result"]["link"]["has_password"], true);
        assert!(!created.to_string().contains("LINK-PW-DO-NOT-ECHO"));
        assert!(!created.to_string().contains("token_hash"));
        assert!(!created.to_string().contains("password_hash"));
        let fetched = abi_call(h, "drive.get_share_link", &json!({ "id": lid }));
        assert!(!fetched.to_string().contains(&token), "token must cross exactly once");
        assert!(!fetched.to_string().contains("hash"));

        // Core validation decisions: password gate, expiry, success.
        assert_eq!(abi_call(h, "drive.validate_share_link", &json!({
            "token": token, "now": 600 }))["error"]["kind"], "drive");
        let wrong = abi_call(h, "drive.validate_share_link", &json!({
            "token": token, "now": 600, "password": "WRONG-PW-DO-NOT-ECHO" }));
        assert_eq!(wrong["error"]["kind"], "drive");
        assert!(!wrong.to_string().contains("WRONG-PW-DO-NOT-ECHO"));
        let ok = abi_call(h, "drive.validate_share_link", &json!({
            "token": token, "now": 600, "password": "LINK-PW-DO-NOT-ECHO" }));
        assert_eq!(ok["result"]["node_id"], aid.as_str());
        assert_eq!(ok["result"]["role"], "editor");
        assert_eq!(abi_call(h, "drive.validate_share_link", &json!({
            "token": token, "now": 1000, "password": "LINK-PW-DO-NOT-ECHO" }))["error"]["kind"], "drive");
        // Links never confer Owner; revocation kills the link.
        assert_eq!(abi_call(h, "drive.create_share_link", &json!({
            "id": aid, "actor": "owner-1", "role": "owner", "now": 500 }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h, "drive.revoke_share_link", &json!({
            "id": lid, "actor": "owner-1" }))["result"]["link"]["revoked"], true);
        assert_eq!(abi_call(h, "drive.validate_share_link", &json!({
            "token": token, "now": 600, "password": "LINK-PW-DO-NOT-ECHO" }))["error"]["kind"], "drive");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn ffi_drive_errors_are_typed_and_sessions_isolated() {
        let h = new_handle();
        // Unknown ids are the core's NotFound, never empty pretences.
        for (method, req) in [
            ("drive.get_node", json!({ "id": "nope" })),
            ("drive.list_children", json!({ "parent_id": "nope" })),
            ("drive.subtree_bytes", json!({ "id": "nope" })),
            ("drive.effective_role", json!({ "id": "nope", "user": "alice" })),
            ("drive.acl_entries", json!({ "id": "nope" })),
            ("drive.get_share_link", json!({ "id": "nope" })),
            ("drive.validate_share_link", json!({ "token": "not-a-token", "now": 1 })),
        ] {
            assert_eq!(abi_call(h, method, &req)["error"]["kind"], "drive", "{method}");
        }
        // The service-only hashed-record import is not a shell method.
        assert_eq!(abi_call(h, "drive.import_share_link", &json!({}))["error"]["kind"], "unknown_method");
        // A bad role is invalid_request and echoes nothing supplied.
        let folder = abi_call(h, "drive.create_folder", &json!({
            "owner_id": "owner-1", "name": "Docs", "now": 100 }));
        let fid = folder["result"]["node"]["id"].as_str().unwrap().to_string();
        let bad = abi_call(h, "drive.grant", &json!({
            "id": fid, "actor": "owner-1", "principal": "alice", "role": "superuser" }));
        assert_eq!(bad["error"]["kind"], "invalid_request");
        assert!(!bad.to_string().contains("superuser"));

        // Isolation: a fresh session holds its own empty model.
        let h2 = new_handle();
        assert_eq!(abi_call(h2, "drive.get_node", &json!({ "id": fid }))["error"]["kind"], "drive");
        assert_eq!(abi_call(h2, "drive.list_children", &json!({}))["result"]["nodes"].as_array().unwrap().len(), 0);
        assert_eq!(abi_call(h, "drive.list_children", &json!({}))["result"]["nodes"].as_array().unwrap().len(), 1);
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }

    #[test]
    fn ffi_error_paths_are_typed() {
        // Unknown handle (null).
        let m = CString::new("auth.list").unwrap();
        let r = CString::new("{}").unwrap();
        let out = unsafe { prism_call(std::ptr::null_mut(), m.as_ptr(), r.as_ptr()) };
        assert!(!out.is_null());
        let text = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { prism_string_free(out) };
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["kind"], "unknown_handle");

        let h = new_handle();
        // Bad JSON.
        let m2 = CString::new("auth.list").unwrap();
        let bad = CString::new("{not json").unwrap();
        let out2 = unsafe { prism_call(h, m2.as_ptr(), bad.as_ptr()) };
        let text2 = unsafe { CStr::from_ptr(out2) }.to_str().unwrap().to_string();
        unsafe { prism_string_free(out2) };
        let v2: Value = serde_json::from_str(&text2).unwrap();
        assert_eq!(v2["ok"], false);
        assert_eq!(v2["error"]["kind"], "bad_json");

        // Unknown method.
        let unknown = abi_call(h, "auth.explode", &json!({}));
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["error"]["kind"], "unknown_method");

        // Locked authenticator.
        let locked = abi_call(h, "auth.code", &json!({ "index": 0, "at_unix": 59 }));
        assert_eq!(locked["ok"], false);
        assert_eq!(locked["error"]["kind"], "auth_locked");

        // Malformed otpauth URI carrying a secret-shaped string: the
        // error must be typed and must not echo the secret.
        assert_eq!(
            abi_call(h, "auth.create", &json!({ "password": "pw", "kdf": "reduced" }))["ok"],
            true
        );
        let bad_import = abi_call(
            h,
            "auth.import_otpauth",
            &json!({ "uri": "otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP&algorithm=SHA999" }),
        );
        assert_eq!(bad_import["ok"], false);
        assert_eq!(bad_import["error"]["kind"], "authenticator");
        assert!(!bad_import.to_string().contains("JBSWY3DPEHPK3PXP"));
        unsafe { prism_session_free(h) };
    }
    #[test]
    fn contacts_books_and_contacts_round_trip_over_the_abi() {
        let h = new_handle();
        // A fresh session lists no books for anyone.
        let empty = abi_call(h, "contacts.list_books", &json!({ "owner": "owner-a" }));
        assert_eq!(empty["ok"], true);
        assert_eq!(empty["result"]["books"], json!([]));

        let book = abi_call(h, "contacts.create_book", &json!({ "owner": "owner-a", "name": "Friends", "now": 100 }));
        assert_eq!(book["ok"], true, "{book}");
        let book_id = book["result"]["book"]["id"].as_str().unwrap().to_string();
        assert_eq!(book["result"]["book"]["owner"], "owner-a");
        assert_eq!(book["result"]["book"]["name"], "Friends");

        // Owner scoping: owner-b sees none of owner-a's books.
        let other = abi_call(h, "contacts.list_books", &json!({ "owner": "owner-b" }));
        assert_eq!(other["result"]["books"], json!([]));
        let mine = abi_call(h, "contacts.list_books", &json!({ "owner": "owner-a" }));
        assert_eq!(mine["result"]["books"].as_array().unwrap().len(), 1);

        let ada = abi_call(h, "contacts.create_contact", &json!({
            "book_id": book_id, "fn_name": "Ada Example", "given": "Ada", "family": "Example",
            "emails": [{ "kind": "home", "value": "ada@example.invalid" }],
            "phones": [{ "kind": "cell", "value": "+1 555 0100" }],
            "groups": ["friends"], "birthday": "1815-12-10", "now": 110
        }));
        assert_eq!(ada["ok"], true, "{ada}");
        let ada_id = ada["result"]["contact"]["id"].as_str().unwrap().to_string();
        let ada_etag = ada["result"]["contact"]["etag"].as_str().unwrap().to_string();
        assert_eq!(ada["result"]["contact"]["fn_name"], "Ada Example");
        assert_eq!(ada["result"]["contact"]["emails"][0]["value"], "ada@example.invalid");

        // A second contact sharing Ada's email (case differs — the
        // core normalizes) forms exactly one duplicate group.
        let clone = abi_call(h, "contacts.create_contact", &json!({
            "book_id": book_id, "fn_name": "Ada Clone",
            "emails": [{ "kind": "work", "value": "ADA@example.invalid" }], "now": 120
        }));
        assert_eq!(clone["ok"], true, "{clone}");
        let dups = abi_call(h, "contacts.find_duplicates", &json!({ "book_id": book_id }));
        assert_eq!(dups["ok"], true, "{dups}");
        let groups = dups["result"]["duplicates"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["kind"], "email");
        assert_eq!(groups[0]["key"], "ada@example.invalid");
        assert_eq!(groups[0]["contact_ids"].as_array().unwrap().len(), 2);

        // Search: substring over email, and the group filter.
        let found = abi_call(h, "contacts.search", &json!({ "book_id": book_id, "query": "example.invalid" }));
        assert_eq!(found["result"]["contacts"].as_array().unwrap().len(), 2);
        let grouped = abi_call(h, "contacts.search", &json!({ "book_id": book_id, "query": "", "group": "friends" }));
        assert_eq!(grouped["result"]["contacts"].as_array().unwrap().len(), 1);
        assert_eq!(grouped["result"]["contacts"][0]["id"], ada_id);

        // vCard export is the core's canonical card.
        let card = abi_call(h, "contacts.export_vcard", &json!({ "contact_id": ada_id }));
        assert_eq!(card["ok"], true, "{card}");
        let vcard = card["result"]["vcard"].as_str().unwrap();
        assert!(vcard.starts_with("BEGIN:VCARD\r\n"), "{vcard}");
        assert!(vcard.contains("FN:Ada Example"));
        assert!(vcard.contains("EMAIL;TYPE=home:ada@example.invalid"));
        let stream = abi_call(h, "contacts.export_book_vcf", &json!({ "book_id": book_id }));
        assert_eq!(stream["result"]["vcf"].as_str().unwrap().matches("BEGIN:VCARD").count(), 2);

        // ETag discipline: a stale if_match refuses and deletes
        // nothing; the current etag deletes.
        let stale = abi_call(h, "contacts.delete_contact", &json!({ "contact_id": ada_id, "if_match": "stale-etag", "now": 130 }));
        assert_eq!(stale["ok"], false);
        assert_eq!(stale["error"]["kind"], "contacts");
        assert_eq!(abi_call(h, "contacts.get_contact", &json!({ "contact_id": ada_id }))["ok"], true);
        let gone = abi_call(h, "contacts.delete_contact", &json!({ "contact_id": ada_id, "if_match": ada_etag, "now": 131 }));
        assert_eq!(gone["ok"], true, "{gone}");
        let missing = abi_call(h, "contacts.get_contact", &json!({ "contact_id": ada_id }));
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"]["kind"], "contacts");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn contacts_typed_refusals_and_session_isolation() {
        let h = new_handle();
        // Unknown book: typed contacts refusal, never an empty list.
        let no_book = abi_call(h, "contacts.list_contacts", &json!({ "book_id": "no-such-book" }));
        assert_eq!(no_book["ok"], false);
        assert_eq!(no_book["error"]["kind"], "contacts");
        // Bad birthday: the core's validation refuses the create.
        let book = abi_call(h, "contacts.create_book", &json!({ "owner": "o", "name": "B", "now": 1 }));
        let book_id = book["result"]["book"]["id"].as_str().unwrap().to_string();
        let bad = abi_call(h, "contacts.create_contact", &json!({ "book_id": book_id, "fn_name": "X", "birthday": "Dec 10", "now": 2 }));
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["kind"], "contacts");
        // Malformed typed values: invalid_request, nothing stored.
        let malformed = abi_call(h, "contacts.create_contact", &json!({ "book_id": book_id, "fn_name": "X", "emails": "ada@example.invalid", "now": 2 }));
        assert_eq!(malformed["ok"], false);
        assert_eq!(malformed["error"]["kind"], "invalid_request");
        let list = abi_call(h, "contacts.list_contacts", &json!({ "book_id": book_id }));
        assert_eq!(list["result"]["contacts"], json!([]));
        // A second session holds its own store: the book is invisible.
        let h2 = new_handle();
        let foreign = abi_call(h2, "contacts.get_book", &json!({ "book_id": book_id }));
        assert_eq!(foreign["ok"], false);
        assert_eq!(foreign["error"]["kind"], "contacts");
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }

    #[test]
    fn calendar_calendars_and_events_round_trip_over_the_abi() {
        let h = new_handle();
        // A fresh session lists no calendars for anyone.
        let empty = abi_call(h, "calendar.list_calendars", &json!({ "owner": "owner-a" }));
        assert_eq!(empty["ok"], true);
        assert_eq!(empty["result"]["calendars"], json!([]));

        let cal = abi_call(h, "calendar.create_calendar", &json!({ "owner": "owner-a", "name": "Work", "timezone": "UTC", "now": 100 }));
        assert_eq!(cal["ok"], true, "{cal}");
        let cal_id = cal["result"]["calendar"]["id"].as_str().unwrap().to_string();
        assert_eq!(cal["result"]["calendar"]["owner"], "owner-a");
        assert_eq!(cal["result"]["calendar"]["name"], "Work");

        // Owner scoping: owner-b sees none of owner-a's calendars.
        let other = abi_call(h, "calendar.list_calendars", &json!({ "owner": "owner-b" }));
        assert_eq!(other["result"]["calendars"], json!([]));
        let mine = abi_call(h, "calendar.list_calendars", &json!({ "owner": "owner-a" }));
        assert_eq!(mine["result"]["calendars"].as_array().unwrap().len(), 1);

        // A plain event: one occurrence in its window, none after.
        let ev = abi_call(h, "calendar.create_event", &json!({
            "calendar_id": cal_id, "title": "Standup", "start": 1000, "end": 2000,
            "location": "Room 1", "reminders": [-900],
            "attendees": [{ "email": "ada@example.invalid", "status": "accepted" }],
            "attachments": [{ "filename": "agenda.txt", "reference": "drive-node-1" }],
            "now": 110
        }));
        assert_eq!(ev["ok"], true, "{ev}");
        let ev_id = ev["result"]["event"]["id"].as_str().unwrap().to_string();
        let ev_etag = ev["result"]["event"]["etag"].as_str().unwrap().to_string();
        assert_eq!(ev["result"]["event"]["title"], "Standup");
        assert_eq!(ev["result"]["event"]["attendees"][0]["status"], "accepted");
        let occ = abi_call(h, "calendar.occurrences", &json!({ "event_id": ev_id, "window_start": 0, "window_end": 3000 }));
        assert_eq!(occ["result"]["occurrences"].as_array().unwrap().len(), 1);
        assert_eq!(occ["result"]["occurrences"][0]["start"], 1000);
        let none = abi_call(h, "calendar.occurrences", &json!({ "event_id": ev_id, "window_start": 3000, "window_end": 4000 }));
        assert_eq!(none["result"]["occurrences"], json!([]));

        // A weekly series (RRULE parsed by the core): COUNT=3 from
        // t=10000 steps 7 days; the EXDATEd second occurrence is
        // removed but still consumed COUNT, leaving exactly two.
        let series = abi_call(h, "calendar.create_event", &json!({
            "calendar_id": cal_id, "title": "Weekly", "start": 10000, "end": 11000,
            "rrule": "FREQ=WEEKLY;COUNT=3", "exdates": [614800], "now": 120
        }));
        assert_eq!(series["ok"], true, "{series}");
        let series_id = series["result"]["event"]["id"].as_str().unwrap().to_string();
        let occ = abi_call(h, "calendar.occurrences", &json!({ "event_id": series_id, "window_start": 0, "window_end": 2000000 }));
        let starts: Vec<i64> = occ["result"]["occurrences"].as_array().unwrap().iter().map(|o| o["start"].as_i64().unwrap()).collect();
        assert_eq!(starts, vec![10000, 1219600]);

        // The calendar lists both events in (start, id) order and
        // the core's ICS export names them.
        let list = abi_call(h, "calendar.list_events", &json!({ "calendar_id": cal_id }));
        assert_eq!(list["result"]["events"].as_array().unwrap().len(), 2);
        assert_eq!(list["result"]["events"][0]["id"], ev_id);
        let ics = abi_call(h, "calendar.export_ics", &json!({ "calendar_id": cal_id }));
        assert_eq!(ics["ok"], true, "{ics}");
        assert!(ics["result"]["ics"].as_str().unwrap().contains("SUMMARY:Standup"));
        assert!(ics["result"]["ics"].as_str().unwrap().contains("SUMMARY:Weekly"));

        // ETag discipline: a stale if_match refuses and deletes
        // nothing; the current etag deletes.
        let stale = abi_call(h, "calendar.delete_event", &json!({ "event_id": ev_id, "if_match": "stale-etag", "now": 130 }));
        assert_eq!(stale["ok"], false);
        assert_eq!(stale["error"]["kind"], "calendar");
        assert_eq!(abi_call(h, "calendar.get_event", &json!({ "event_id": ev_id }))["ok"], true);
        let gone = abi_call(h, "calendar.delete_event", &json!({ "event_id": ev_id, "if_match": ev_etag, "now": 131 }));
        assert_eq!(gone["ok"], true, "{gone}");
        let missing = abi_call(h, "calendar.get_event", &json!({ "event_id": ev_id }));
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"]["kind"], "calendar");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn sheets_workbook_formulas_and_exports_round_trip_over_the_abi() {
        let h = new_handle();
        // A fresh session holds the core's default Sheet1, empty.
        let list = abi_call(h, "sheets.list_sheets", &json!({}));
        assert_eq!(list["ok"], true, "{list}");
        assert_eq!(list["result"]["sheets"], json!([{ "name": "Sheet1", "cells": 0, "formats": 0 }]));

        // Numbers + a formula: the core recalculates on write and
        // the changed set names the formula cell too.
        let a1 = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A1", "cell": { "Number": 2.0 } }));
        assert_eq!(a1["ok"], true, "{a1}");
        let a2 = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A2", "cell": { "Number": 3.0 } }));
        assert_eq!(a2["ok"], true, "{a2}");
        let a3 = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A3", "cell": { "Formula": ["=SUM(A1:A2)", null] } }));
        assert_eq!(a3["ok"], true, "{a3}");
        let got = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A3" }));
        assert_eq!(got["result"]["value"], json!({ "Number": 5.0 }), "{got}");
        assert_eq!(got["result"]["display"], "5");

        // Editing a precedent recalcs the dependent formula.
        let edit = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A1", "cell": { "Number": 10.0 } }));
        let changed_a1: Vec<&str> = edit["result"]["changed"].as_array().unwrap().iter().map(|c| c["a1"].as_str().unwrap()).collect();
        assert!(changed_a1.contains(&"Sheet1!A1") && changed_a1.contains(&"Sheet1!A3"), "{edit}");
        let got = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A3" }));
        assert_eq!(got["result"]["value"], json!({ "Number": 13.0 }));

        // Copy adjusts the formula by displacement; fill repeats it.
        let copy = abi_call(h, "sheets.copy_cell", &json!({ "sheet": "Sheet1", "from_ref": "A3", "to_ref": "B3" }));
        assert_eq!(copy["ok"], true, "{copy}");
        let b3 = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "B3" }));
        assert_eq!(b3["result"]["cell"]["Formula"][0], "=SUM(B1:B2)", "{b3}");
        assert_eq!(b3["result"]["value"], json!({ "Number": 0.0 }), "{b3}");

        // Standalone evaluation runs against the workbook, storing nothing.
        let ev = abi_call(h, "sheets.evaluate", &json!({ "sheet": "Sheet1", "formula": "=A1+A2*2" }));
        assert_eq!(ev["result"]["value"], json!({ "Number": 16.0 }), "{ev}");

        // CSV: import replaces by name, export renders cached values.
        let imp = abi_call(h, "sheets.import_csv", &json!({ "name": "Data", "csv": "1,hello\r\n2,world\r\n" }));
        assert_eq!(imp["ok"], true, "{imp}");
        let csv = abi_call(h, "sheets.export_csv", &json!({ "sheet": "Data" }));
        assert_eq!(csv["result"]["csv"], "1,hello\r\n2,world\r\n", "{csv}");
        let csv1 = abi_call(h, "sheets.export_csv", &json!({ "sheet": "Sheet1" }));
        assert!(csv1["result"]["csv"].as_str().unwrap().starts_with("10,\r\n3,\r\n13,0\r\n"), "{csv1}");

        // Number format is a display layer only: value unchanged.
        let fmt = abi_call(h, "sheets.set_format", &json!({ "sheet": "Sheet1", "ref": "A1", "format": "0.00" }));
        assert_eq!(fmt["ok"], true, "{fmt}");
        let got = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A1" }));
        assert_eq!(got["result"]["display"], "10.00", "{got}");
        assert_eq!(got["result"]["value"], json!({ "Number": 10.0 }));

        // XLSX: the core's emitter + importer round-trip the workbook.
        let xlsx = abi_call(h, "sheets.export_xlsx", &json!({}));
        assert_eq!(xlsx["ok"], true, "{xlsx}");
        let b64 = xlsx["result"]["xlsx_b64"].as_str().unwrap().to_string();
        let fresh = abi_call(h, "sheets.new_workbook", &json!({}));
        assert_eq!(fresh["result"]["sheets"], json!([{ "name": "Sheet1", "cells": 0, "formats": 0 }]));
        let back = abi_call(h, "sheets.import_xlsx", &json!({ "xlsx_b64": b64 }));
        assert_eq!(back["ok"], true, "{back}");
        let got = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A3" }));
        assert_eq!(got["result"]["value"], json!({ "Number": 13.0 }), "{got}");
        unsafe { prism_session_free(h) };
    }

    #[test]
    fn sheets_typed_refusals_payload_non_leak_and_session_isolation() {
        let h = new_handle();
        // Unknown sheet: typed sheets refusal, never an empty view.
        let no_sheet = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Nope", "ref": "A1" }));
        assert_eq!(no_sheet["ok"], false);
        assert_eq!(no_sheet["error"]["kind"], "sheets");
        // A malformed A1 reference is refused typed and its text
        // never echoes back across the boundary.
        let bad_ref = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "ZZSECRET9x" }));
        assert_eq!(bad_ref["ok"], false);
        assert_eq!(bad_ref["error"]["kind"], "sheets");
        assert!(!bad_ref.to_string().contains("ZZSECRET9x"), "{bad_ref}");
        // A sheet-qualified reference is refused (sheet is separate).
        let qualified = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "Sheet1!A1" }));
        assert_eq!(qualified["ok"], false);
        assert_eq!(qualified["error"]["kind"], "sheets");
        // An unsupported function is refused typed; the formula
        // source never echoes.
        let bad_fn = abi_call(h, "sheets.evaluate", &json!({ "sheet": "Sheet1", "formula": "=FROBNICATE(1,\"sekrit\")" }));
        assert_eq!(bad_fn["ok"], false);
        assert_eq!(bad_fn["error"]["kind"], "sheets");
        assert!(!bad_fn.to_string().contains("sekrit"), "{bad_fn}");
        assert!(!bad_fn.to_string().contains("FROBNICATE"), "{bad_fn}");
        // A malformed cell shape is invalid_request, nothing stored.
        let bad_cell = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A1", "cell": { "Nope": 1 } }));
        assert_eq!(bad_cell["ok"], false);
        assert_eq!(bad_cell["error"]["kind"], "invalid_request");
        let got = abi_call(h, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A1" }));
        assert_eq!(got["result"]["cell"], "Empty");
        // A non-XLSX package is a typed sheets_xlsx refusal and the
        // workbook is untouched.
        let bad_xlsx = abi_call(h, "sheets.import_xlsx", &json!({ "xlsx_b64": "bm90IGEgemlw" }));
        assert_eq!(bad_xlsx["ok"], false);
        assert_eq!(bad_xlsx["error"]["kind"], "sheets_xlsx");
        // A second session holds its own workbook.
        let h2 = new_handle();
        let set = abi_call(h, "sheets.set_cell", &json!({ "sheet": "Sheet1", "ref": "A1", "cell": { "Number": 7.0 } }));
        assert_eq!(set["ok"], true);
        let foreign = abi_call(h2, "sheets.get_cell", &json!({ "sheet": "Sheet1", "ref": "A1" }));
        assert_eq!(foreign["result"]["cell"], "Empty");
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }

    #[test]
    fn calendar_typed_refusals_and_session_isolation() {
        let h = new_handle();
        // Unknown calendar: typed calendar refusal, never an
        // empty event list or an empty ICS document.
        let no_cal = abi_call(h, "calendar.list_events", &json!({ "calendar_id": "no-such-calendar" }));
        assert_eq!(no_cal["ok"], false);
        assert_eq!(no_cal["error"]["kind"], "calendar");
        let no_ics = abi_call(h, "calendar.export_ics", &json!({ "calendar_id": "no-such-calendar" }));
        assert_eq!(no_ics["ok"], false);
        assert_eq!(no_ics["error"]["kind"], "calendar");
        // Bad time range: the core's validation refuses the create.
        let cal = abi_call(h, "calendar.create_calendar", &json!({ "owner": "o", "name": "C", "timezone": "UTC", "now": 1 }));
        let cal_id = cal["result"]["calendar"]["id"].as_str().unwrap().to_string();
        let bad = abi_call(h, "calendar.create_event", &json!({ "calendar_id": cal_id, "title": "X", "start": 2000, "end": 1000, "now": 2 }));
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["kind"], "calendar");
        // A malformed RRULE is refused typed and its payload never
        // echoes back across the boundary.
        let bad_rule = abi_call(h, "calendar.create_event", &json!({ "calendar_id": cal_id, "title": "X", "start": 1000, "end": 2000, "rrule": "FREQ=WHENEVER;XSECRET=1", "now": 2 }));
        assert_eq!(bad_rule["ok"], false);
        assert_eq!(bad_rule["error"]["kind"], "calendar");
        assert!(!bad_rule.to_string().contains("WHENEVER"));
        assert!(!bad_rule.to_string().contains("XSECRET"));
        // Malformed field shapes: invalid_request, nothing stored.
        let malformed = abi_call(h, "calendar.create_event", &json!({ "calendar_id": cal_id, "title": "X", "start": "soon", "end": 2000, "now": 2 }));
        assert_eq!(malformed["ok"], false);
        assert_eq!(malformed["error"]["kind"], "invalid_request");
        let list = abi_call(h, "calendar.list_events", &json!({ "calendar_id": cal_id }));
        assert_eq!(list["result"]["events"], json!([]));
        // A second session holds its own store: the calendar is
        // invisible there.
        let h2 = new_handle();
        let foreign = abi_call(h2, "calendar.get_calendar", &json!({ "calendar_id": cal_id }));
        assert_eq!(foreign["ok"], false);
        assert_eq!(foreign["error"]["kind"], "calendar");
        unsafe { prism_session_free(h) };
        unsafe { prism_session_free(h2) };
    }
}
