//! `il-mail-core` — the Interstitium Mail model (spec §2.1,
//! rows M-1..M-25; see the per-row accounting in the lane report):
//! mailbox, folders + labels, messages, threading, a deliberate
//! RFC 5322 / MIME round-trip subset, an in-core search query model,
//! the draft/send-queue state machine, and storage accounting.
//!
//! Implemented (Prism acceleration lane L-11, 2026-11-17):
//!
//! - **Folders AND labels (M-10, quirk Q-5)** — a message lives in
//!   exactly ONE folder and carries MANY labels; "move to folder" and
//!   "apply label" are different operations here, exactly as in the
//!   spec. System folders (Inbox, Sent, Drafts, Spam, Trash, Archive,
//!   plus Outbox for the send queue) are immutable: they cannot be
//!   renamed, moved, or deleted. Custom folders can.
//! - **Message model (M-12 flags class)** — [`Message`]: internal id,
//!   folder, labels, from/to/cc/bcc, subject, date (unix seconds,
//!   caller-supplied — the house convention), `Message-ID` /
//!   `In-Reply-To` / `References` header values (stored WITH angle
//!   brackets, exactly as on the wire), read/starred/answered flags,
//!   text + optional HTML body, attachments (name, MIME type, size,
//!   opaque `blob_ref` into blob storage, plus optional inline bytes
//!   used only by the MIME import/export path), and `size_bytes`.
//! - **Threading (M-11)** — see [`Mailbox::threads`] for the exact
//!   rules: References/In-Reply-To graph first, subject-normalization
//!   fallback ONLY for messages carrying no threading headers.
//! - **MIME subset (M-27 .eml class, core level)** —
//!   [`serialize_message`] / [`parse_message`] round-trip the subset
//!   documented on those functions. This is a DELIBERATE subset.
//! - **Search (M-16, core query model)** — [`Mailbox::search`]:
//!   AND-ed terms over subject/from/to/cc/body plus folder, label,
//!   attachment, unread, and date-range filters. Production full-text
//!   indexing (incl. attachment text) is a SERVICE concern; this is
//!   the query model a service index answers.
//! - **Drafts / send queue (M-12 drafts; M-13/M-14 class at core
//!   level)** — a Draft is a [`Message`] in Drafts;
//!   [`Mailbox::queue_send`] runs the typed state machine
//!   Draft → Queued → Sent / Failed (Failed → Queued is a retry).
//!   No SMTP lives here: submission, scheduled delivery, and the
//!   undo-send delay window are service concerns built on this state
//!   machine. Validation IS core: a recipient is required, a sender
//!   is required, and quirk **Q-3** caps a message at 100 recipients
//!   across To+Cc+Bcc combined.
//! - **PhishGuard warnings (M-17, client class)** —
//!   [`analyze_phishing`] / [`analyze_message_phishing`]: pure,
//!   deterministic display-name-spoof, reply-to-mismatch, and
//!   link-warning analysis (link-text/href host mismatch,
//!   credentials-in-URL, IP-literal and punycode hosts), plus a
//!   hand-rolled `<a>` extractor over the HTML body. This is the
//!   PhishGuard-class WARNING layer only: server-side spam
//!   filtering (Bayesian/rule/DNSBL) is the MTA's job (Stalwart
//!   substrate) and is NOT built or claimed here.
//! - **Remote content + read receipts (M-29, core level)** —
//!   [`sanitize_remote_content`]: remote images blocked by
//!   default, per-sender / per-domain allowances, one-message
//!   load choice, tracking-pixel heuristic; blocked URLs leave
//!   the document and are named in the report. Read receipts are
//!   never automatic ([`decide_read_receipt`]: consent or refuse).
//!   The web client's rendering wiring is W6 work.
//! - **Sending quota (M-30, core level; quirks Q-1 + Q-4)** —
//!   [`SendingQuota`]: the quota counts RECIPIENTS, not messages
//!   (one message to 10 people costs 10, Q-1), over sliding
//!   one-hour / one-day windows. Same-account internal recipients
//!   cost nothing (Q-4, via [`external_recipient_count`]). A
//!   refused send records NOTHING, so a blocked attempt never
//!   burns quota. The policy limits are deployment values: the
//!   reference product's published free values (50/hour,
//!   150/day) are available as [`SendingQuotaPolicy::reference_free`];
//!   a self-hosted deployment sets its own generous values, but
//!   the recipient-counting semantics never change. The MTA's
//!   outbound queue, throttling enforcement, and bounce/DSN
//!   handling remain the Stalwart substrate's job — not built
//!   or claimed here.
//! - **Attachment limits (M-26, core level; quirk Q-2)** —
//!   [`check_attachments`] / [`check_message_attachments`]: the
//!   attachment SET of one message is validated against an
//!   [`AttachmentLimits`] policy — a per-message file-count cap
//!   and a total-bytes cap, with the outbound and inbound totals
//!   kept separate because the reference product's are (Q-2:
//!   25 MB total across up to 100 files outgoing, ~50 MB
//!   accepted inbound; [`AttachmentLimits::reference_proton`]
//!   carries those values as data, MB = 1,000,000 bytes).
//!   Inline images are attachments in this model and count
//!   toward the same totals. The MTA's message-size enforcement
//!   (Stalwart substrate config) and the web client's attachment
//!   preview remain unbuilt and are NOT claimed here.
//! - **Signatures + display names (M-25, core level)** —
//!   [`Signature`] records are per-identity: [`select_signature`]
//!   resolves an explicitly requested signature or the identity's
//!   default and NEVER returns another identity's signature;
//!   [`apply_signature_plain`] appends under the standard `-- `
//!   delimiter and is idempotent, [`strip_signature_plain`]
//!   removes an applied signature so an identity switch replaces
//!   rather than stacks, and [`apply_signature_html`] inserts
//!   the rich form before `</body>`. [`format_sender`] renders
//!   the per-address display name as a quoted `From` header value
//!   and refuses CR/LF header injection typed. The Stalwart
//!   identities record is the substrate's; the web client's
//!   signature store UI and composer wiring remain unbuilt
//!   (W6) and are NOT claimed here.
//! - **Vacation responder (M-9, core level)** —
//!   [`VacationConfig`] is account-GLOBAL (the spec's parity
//!   note: the reference product's responder is account-global,
//!   per-address responders are not parity);
//!   [`decide_vacation`] is the pure reply/skip decision with
//!   the loop-prevention guards the Sieve `vacation` semantics
//!   require: never to the account's own addresses, never to
//!   automated senders (`Auto-Submitted` other than `no`,
//!   bulk/junk/list precedence, `List-Id` present), and at most
//!   one reply per sender per configured interval (7 days by
//!   default, carried as data). [`vacation_reply_subject`]
//!   renders the configured subject or a `Re:` form that never
//!   doubles. The Sieve script generation and the Stalwart
//!   vacation execution stay the substrate's named remainder
//!   and are NOT claimed here.
//! - **Contact groups + autocomplete (M-24, core level)** —
//!   [`expand_recipients`] resolves a recipient list in which a
//!   token naming a [`ContactGroup`] expands to that group's
//!   member addresses (nested groups expand recursively, cycles
//!   are refused typed, an unknown bare token is an unknown
//!   group — never silently dropped — and an unparseable
//!   address is refused typed); expansion de-duplicates under
//!   case-insensitive address equivalence, preserving first
//!   occurrence order. [`autocomplete_contacts`] ranks
//!   [`ContactEntry`] and group suggestions for a query
//!   (name-prefix, then address-prefix, then substring) and an
//!   empty query yields nothing — the address book is never
//!   dumped unqueried. The Stalwart contacts store (JMAP /
//!   CardDAV) is the substrate's; the web client's composer
//!   wiring remains unbuilt (W6) and is NOT claimed here.
//! - **Filters / rules (M-8, core level)** —
//!   [`FilterRule`] records with typed validation
//!   ([`validate_filter_rule`]); [`filter_matches`] tests a
//!   message against sender / recipient / subject / body /
//!   attachment conditions combined All (AND) or Any (OR);
//!   [`evaluate_filters`] applies matching rules in order —
//!   move-to-folder (last move wins), apply-label, mark
//!   read/starred, forward-to (validated, de-duplicated),
//!   delete — honouring `stop_processing`. This is the pure
//!   rule engine only: Sieve / ManageSieve generation and
//!   Stalwart execution stay the substrate's named remainder
//!   and are NOT claimed here.
//! - **Sender authentication policy (M-18, core level)** —
//!   [`parse_dmarc_record`] parses a DMARC record with typed
//!   refusals; [`domains_aligned`] implements relaxed (the
//!   default) and strict SPF/DKIM identifier alignment over a
//!   deliberately simplified registrable domain (last two
//!   labels — no public-suffix list, stated in code);
//!   [`evaluate_dmarc`] decides Pass/Fail from an aligned SPF
//!   pass OR any aligned DKIM pass and maps a failure to the
//!   record's disposition (`p=`, or `sp=` for subdomains),
//!   with `pct` sampling driven by a caller-supplied roll so
//!   the decision stays deterministic. This is the POLICY
//!   layer only: DNS lookups, SPF evaluation against DNS,
//!   DKIM signature cryptography, ARC, MTA-STS, DANE and
//!   TLS-RPT are the Stalwart substrate's job — not built or
//!   claimed here.
//! - **Storage accounting (pooled-quota story)** — per-folder and
//!   total `size_bytes` sums. Quirk **Q-4** (same-account internal
//!   mail counting toward neither storage nor sending quota) is a
//!   routing/quota SERVICE rule: the core reports raw sums and the
//!   service applies Q-4 when billing them.
//!
//! Encryption posture (M-19/M-20, spec quirks): the core stores
//! message fields as plain model data and invents NO encryption
//! layer. There is no S/MIME and no PGP/MIME in the MIME subset.
//! End-to-end encryption, when used, lives ABOVE the core (the web
//! client's OpenPGP layer per M-19/M-20), and at-rest protection is
//! the deployment's disk/TLS layer — stated honestly, not rounded up.
//! DKIM signing/verification cryptography (M-18) is likewise a
//! service (MTA) concern; the core carries only the DMARC
//! policy/alignment decision built on the MTA's results.
//!
//! Time model: all timestamps are unix seconds supplied by the
//! caller (`now` where a mutation needs one), keeping the model
//! deterministic and unit-testable (the il-drive-core /
//! il-calendar-core convention).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

/// An identity id — a mailbox owner (opaque to this core).
pub type UserId = String;

/// Opaque identifier of a [`Folder`]. System folders carry stable,
/// well-known ids (`"inbox"`, `"sent"`, …) so clients and tests can
/// address them without a lookup; custom folders get UUIDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FolderId(pub String);

impl FolderId {
    fn fresh() -> FolderId {
        FolderId(Uuid::new_v4().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque identifier of a [`Label`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabelId(pub String);

impl LabelId {
    fn fresh() -> LabelId {
        LabelId(Uuid::new_v4().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque internal identifier of a [`Message`] (distinct from the
/// RFC 5322 `Message-ID` header, which is `message_id_header`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageId(pub String);

impl MessageId {
    fn fresh() -> MessageId {
        MessageId(Uuid::new_v4().to_string())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    #[error("folder not found")]
    FolderNotFound,
    #[error("label not found")]
    LabelNotFound,
    #[error("message not found")]
    MessageNotFound,
    #[error("invalid folder or label name")]
    InvalidName,
    #[error("a sibling folder or a label already has that name (case-insensitive)")]
    NameConflict,
    #[error("system folders are immutable: they cannot be renamed, moved, or deleted")]
    SystemFolderImmutable,
    #[error("folder still holds messages or sub-folders")]
    FolderNotEmpty,
    #[error("move would create a cycle in the folder tree")]
    FolderCycle,
    #[error("message must carry a non-empty Message-ID header value to be stored")]
    InvalidMessageId,
    #[error("send validation failed: at least one recipient (to/cc/bcc) is required")]
    NoRecipient,
    #[error("send validation failed: a non-empty from address is required")]
    MissingFrom,
    #[error("send validation failed: more than 100 recipients across to+cc+bcc (quirk Q-3)")]
    TooManyRecipients,
    #[error("illegal send-state transition from {0:?}")]
    InvalidSendTransition(SendStatus),
    #[error("only a draft (in Drafts) or a failed message can be queued for sending")]
    NotQueueable,
    #[error(transparent)]
    Mime(#[from] MimeError),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum MimeError {
    #[error("empty MIME input")]
    EmptyInput,
    #[error("malformed header block: {0}")]
    MalformedHeader(String),
    #[error("invalid base64 payload")]
    InvalidBase64,
    #[error("invalid quoted-printable payload")]
    InvalidQuotedPrintable,
    #[error("malformed encoded-word: {0}")]
    MalformedEncodedWord(String),
    #[error("unsupported charset in MIME subset: {0}")]
    UnsupportedCharset(String),
    #[error("unsupported content-transfer-encoding: {0}")]
    UnsupportedEncoding(String),
    #[error("malformed multipart body: {0}")]
    MalformedMultipart(String),
    #[error("malformed RFC 5322 date: {0}")]
    MalformedDate(String),
    #[error("header value is not header-safe and cannot be encoded in this subset")]
    UnsafeHeaderValue,
}

pub type Result<T> = std::result::Result<T, MailError>;
pub type MimeResult<T> = std::result::Result<T, MimeError>;

// ---------------------------------------------------------------------------
// Civil-date math (UTC). Howard Hinnant's algorithms, as in
// il-calendar-core; 1970-01-01 was a Thursday.
// ---------------------------------------------------------------------------

const SECS_PER_DAY: i64 = 86_400;

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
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

fn days_in_month(y: i64, m: u32) -> u32 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (days_from_civil(ny, nm, 1) - days_from_civil(y, m, 1)) as u32
}

/// Weekday of a day number, Monday = 0 .. Sunday = 6.
fn weekday_mon0(days: i64) -> i64 {
    (days + 3).rem_euclid(7)
}

// ---------------------------------------------------------------------------
// base64 (RFC 4648, standard alphabet) — implemented in-core so the
// crate keeps the workspace's existing dependency set only.
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(input: &str) -> MimeResult<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err(MimeError::InvalidBase64);
    }
    let mut rev = [255u8; 256];
    for (i, c) in B64.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 || rev[*c as usize] == 255 {
                    return Err(MimeError::InvalidBase64);
                }
                vals[i] = rev[*c as usize];
            }
        }
        if pad > 2 {
            return Err(MimeError::InvalidBase64);
        }
        let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6) | vals[3] as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Wrap a base64 string at 76 columns with CRLF (RFC 2045 §6.8).
fn b64_wrap(data: &[u8]) -> String {
    let enc = b64_encode(data);
    let mut out = String::new();
    for (i, chunk) in enc.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn qp_decode(input: &[u8]) -> MimeResult<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'=' => {
                // Soft line break: =\r\n or =\n.
                if input.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else if input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n') {
                    i += 3;
                } else {
                    let hi = input.get(i + 1).and_then(|c| hex_val(*c));
                    let lo = input.get(i + 2).and_then(|c| hex_val(*c));
                    match (hi, lo) {
                        (Some(h), Some(l)) => {
                            out.push(h * 16 + l);
                            i += 3;
                        }
                        _ => return Err(MimeError::InvalidQuotedPrintable),
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Folder + Label model (M-10, Q-5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemFolder {
    Inbox,
    Sent,
    Drafts,
    Spam,
    Trash,
    Archive,
    /// Send-queue folder: `queue_send` moves a draft here while it is
    /// Queued/Failed. (An addition to the spec's named system set —
    /// the queue needs a home; Sent is its exit.)
    Outbox,
}

impl SystemFolder {
    fn stable_id(&self) -> &'static str {
        match self {
            SystemFolder::Inbox => "inbox",
            SystemFolder::Sent => "sent",
            SystemFolder::Drafts => "drafts",
            SystemFolder::Spam => "spam",
            SystemFolder::Trash => "trash",
            SystemFolder::Archive => "archive",
            SystemFolder::Outbox => "outbox",
        }
    }
    fn display_name(&self) -> &'static str {
        match self {
            SystemFolder::Inbox => "Inbox",
            SystemFolder::Sent => "Sent",
            SystemFolder::Drafts => "Drafts",
            SystemFolder::Spam => "Spam",
            SystemFolder::Trash => "Trash",
            SystemFolder::Archive => "Archive",
            SystemFolder::Outbox => "Outbox",
        }
    }
}

/// One folder. A message lives in exactly one folder (Q-5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    /// `Some` for system folders (immutable), `None` for custom ones.
    pub system: Option<SystemFolder>,
    pub parent_id: Option<FolderId>,
}

/// One label. A message carries many labels; labels are NOT folders
/// (Q-5) — applying one never moves the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub id: LabelId,
    pub name: String,
}

// ---------------------------------------------------------------------------
// Message model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageFlags {
    pub read: bool,
    pub starred: bool,
    pub answered: bool,
}

/// One attachment descriptor. The bytes live in blob storage under
/// `blob_ref`; `content` carries inline bytes ONLY on the MIME
/// import/export path (a parsed part, or a part about to be
/// serialized) and is `None` for ordinary stored messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub blob_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Vec<u8>>,
}

/// Send-queue state (see the crate docs). `Regular` = an ordinary
/// stored/received message that is not in the send pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendStatus {
    Regular,
    Draft,
    Queued,
    Sent,
    Failed,
}

/// One message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub folder_id: FolderId,
    /// Labels applied to this message (many-to-many, Q-5).
    pub label_ids: Vec<LabelId>,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    /// Message date, unix seconds (caller-supplied).
    pub date: i64,
    /// The RFC 5322 `Message-ID` header value, WITH angle brackets.
    pub message_id_header: String,
    pub in_reply_to: Option<String>,
    /// `References` header values, root first, each WITH brackets.
    pub references: Vec<String>,
    pub flags: MessageFlags,
    pub body_text: String,
    pub body_html: Option<String>,
    pub attachments: Vec<Attachment>,
    /// Stored size used by the accounting sums. On `add_message`, a
    /// caller-supplied non-zero value is kept verbatim; zero is
    /// replaced by [`Message::computed_size`].
    pub size_bytes: u64,
    pub send_status: SendStatus,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Message {
    /// Deterministic size formula used when no explicit size is
    /// stored: body bytes + HTML bytes + attachment sizes.
    pub fn computed_size(&self) -> u64 {
        self.body_text.len() as u64
            + self.body_html.as_ref().map_or(0, |h| h.len() as u64)
            + self.attachments.iter().map(|a| a.size).sum::<u64>()
    }

    /// Canonical serialization: fields in a fixed order with
    /// length-prefixed strings, so the bytes are a pure function of
    /// the message's content fields (the calendar-core ETag pattern).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, s: &str) {
            out.extend_from_slice(s.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(s.as_bytes());
            out.push(b'\n');
        }
        let mut out = Vec::new();
        put(&mut out, self.folder_id.as_str());
        put(&mut out, &self.from);
        for a in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            put(&mut out, a);
        }
        put(&mut out, &self.subject);
        out.extend_from_slice(self.date.to_string().as_bytes());
        out.push(b'\n');
        put(&mut out, &self.message_id_header);
        put(&mut out, self.in_reply_to.as_deref().unwrap_or(""));
        for r in &self.references {
            put(&mut out, r);
        }
        for l in &self.label_ids {
            put(&mut out, l.as_str());
        }
        out.extend_from_slice(
            format!("{},{},{}", self.flags.read, self.flags.starred, self.flags.answered).as_bytes(),
        );
        out.push(b'\n');
        put(&mut out, &self.body_text);
        put(&mut out, self.body_html.as_deref().unwrap_or(""));
        for a in &self.attachments {
            put(&mut out, &a.name);
            put(&mut out, &a.mime);
            out.extend_from_slice(a.size.to_string().as_bytes());
            out.push(b'\n');
            put(&mut out, &a.blob_ref);
        }
        out
    }

    /// Stable ETag: SHA-256 hex of [`Message::canonical_bytes`].
    pub fn etag(&self) -> String {
        let digest = Sha256::digest(self.canonical_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Total recipients across To+Cc+Bcc (the Q-3 count).
    pub fn recipient_count(&self) -> usize {
        self.to.len() + self.cc.len() + self.bcc.len()
    }
}

// ---------------------------------------------------------------------------
// Threading (M-11)
// ---------------------------------------------------------------------------

/// Normalize a subject for the fallback grouping: strip any run of
/// leading `Re:` / `Fw:` / `Fwd:` prefixes (case-insensitive), trim,
/// collapse internal whitespace, and lowercase.
pub fn normalize_subject(subject: &str) -> String {
    let mut s = subject.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        let mut stripped = false;
        for p in ["re:", "fw:", "fwd:"] {
            if lower.starts_with(p) {
                s = s[p.len()..].trim_start();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// A thread summary (the thread-view header data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummary {
    /// Participants (from + to + cc), deduplicated and sorted.
    pub participants: Vec<String>,
    pub count: usize,
    pub unread_count: usize,
    /// Subject of the earliest message in the thread.
    pub subject: String,
    /// First 80 chars of the latest message's text body.
    pub latest_snippet: String,
    pub latest_date: i64,
}

/// One thread: its id, its messages in date order, and its summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    /// Thread id: the root `Message-ID` header value where the
    /// header graph provides one, otherwise `subject:<normalized>`
    /// for a subject-fallback thread (see [`Mailbox::threads`]).
    pub id: String,
    /// Internal message ids, date ascending, id tiebreak.
    pub message_ids: Vec<MessageId>,
    pub summary: ThreadSummary,
}

// ---------------------------------------------------------------------------
// Search (M-16 core query model)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    /// Free text: split on whitespace into terms; EVERY term must
    /// match (AND) as a case-insensitive substring of the subject,
    /// from, any to/cc address, or the text body (per term, any one
    /// field suffices). Empty text matches everything.
    pub text: String,
    pub folder_id: Option<FolderId>,
    pub label_id: Option<LabelId>,
    pub has_attachment: Option<bool>,
    pub unread_only: bool,
    /// Inclusive lower bound on `date`.
    pub date_from: Option<i64>,
    /// Inclusive upper bound on `date`.
    pub date_to: Option<i64>,
}

// ---------------------------------------------------------------------------
// Mailbox
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailbox {
    pub owner: UserId,
    pub folders: Vec<Folder>,
    pub labels: Vec<Label>,
    pub messages: Vec<Message>,
}

impl Mailbox {
    /// A mailbox with the seven system folders and nothing else.
    pub fn new(owner: UserId) -> Mailbox {
        let mut mb = Mailbox { owner, folders: Vec::new(), labels: Vec::new(), messages: Vec::new() };
        for kind in [
            SystemFolder::Inbox,
            SystemFolder::Sent,
            SystemFolder::Drafts,
            SystemFolder::Spam,
            SystemFolder::Trash,
            SystemFolder::Archive,
            SystemFolder::Outbox,
        ] {
            mb.folders.push(Folder {
                id: FolderId(kind.stable_id().to_string()),
                name: kind.display_name().to_string(),
                system: Some(kind),
                parent_id: None,
            });
        }
        mb
    }

    pub fn system_folder(&self, kind: SystemFolder) -> FolderId {
        FolderId(kind.stable_id().to_string())
    }

    pub fn folder(&self, id: &FolderId) -> Option<&Folder> {
        self.folders.iter().find(|f| &f.id == id)
    }

    pub fn label(&self, id: &LabelId) -> Option<&Label> {
        self.labels.iter().find(|l| &l.id == id)
    }

    pub fn message(&self, id: &MessageId) -> Option<&Message> {
        self.messages.iter().find(|m| &m.id == id)
    }

    fn message_mut(&mut self, id: &MessageId) -> Result<&mut Message> {
        self.messages.iter_mut().find(|m| &m.id == id).ok_or(MailError::MessageNotFound)
    }

    // -- Folders ------------------------------------------------------

    pub fn create_folder(&mut self, name: &str, parent_id: Option<FolderId>) -> Result<FolderId> {
        let name = name.trim();
        if name.is_empty() {
            return Err(MailError::InvalidName);
        }
        if let Some(p) = &parent_id {
            if self.folder(p).is_none() {
                return Err(MailError::FolderNotFound);
            }
        }
        if self
            .folders
            .iter()
            .any(|f| f.parent_id == parent_id && f.name.eq_ignore_ascii_case(name))
        {
            return Err(MailError::NameConflict);
        }
        let id = FolderId::fresh();
        self.folders.push(Folder { id: id.clone(), name: name.to_string(), system: None, parent_id });
        Ok(id)
    }

    pub fn rename_folder(&mut self, id: &FolderId, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(MailError::InvalidName);
        }
        let parent_id = {
            let folder = self.folder(id).ok_or(MailError::FolderNotFound)?;
            if folder.system.is_some() {
                return Err(MailError::SystemFolderImmutable);
            }
            folder.parent_id.clone()
        };
        if self
            .folders
            .iter()
            .any(|f| &f.id != id && f.parent_id == parent_id && f.name.eq_ignore_ascii_case(name))
        {
            return Err(MailError::NameConflict);
        }
        let folder = self.folders.iter_mut().find(|f| &f.id == id).ok_or(MailError::FolderNotFound)?;
        folder.name = name.to_string();
        Ok(())
    }

    /// Move a custom folder under a new parent (`None` = root).
    pub fn move_folder(&mut self, id: &FolderId, new_parent: Option<FolderId>) -> Result<()> {
        {
            let folder = self.folder(id).ok_or(MailError::FolderNotFound)?;
            if folder.system.is_some() {
                return Err(MailError::SystemFolderImmutable);
            }
        }
        if let Some(p) = &new_parent {
            if self.folder(p).is_none() {
                return Err(MailError::FolderNotFound);
            }
            // Cycle check: the new parent must not be the folder
            // itself or one of its descendants.
            let mut cur = Some(p.clone());
            while let Some(c) = cur {
                if &c == id {
                    return Err(MailError::FolderCycle);
                }
                cur = self.folder(&c).and_then(|f| f.parent_id.clone());
            }
        }
        let folder = self.folders.iter_mut().find(|f| &f.id == id).ok_or(MailError::FolderNotFound)?;
        folder.parent_id = new_parent;
        Ok(())
    }

    pub fn delete_folder(&mut self, id: &FolderId) -> Result<()> {
        let folder = self.folder(id).ok_or(MailError::FolderNotFound)?;
        if folder.system.is_some() {
            return Err(MailError::SystemFolderImmutable);
        }
        if self.messages.iter().any(|m| &m.folder_id == id)
            || self.folders.iter().any(|f| f.parent_id.as_ref() == Some(id))
        {
            return Err(MailError::FolderNotEmpty);
        }
        self.folders.retain(|f| &f.id != id);
        Ok(())
    }

    // -- Labels -------------------------------------------------------

    pub fn create_label(&mut self, name: &str) -> Result<LabelId> {
        let name = name.trim();
        if name.is_empty() {
            return Err(MailError::InvalidName);
        }
        if self.labels.iter().any(|l| l.name.eq_ignore_ascii_case(name)) {
            return Err(MailError::NameConflict);
        }
        let id = LabelId::fresh();
        self.labels.push(Label { id: id.clone(), name: name.to_string() });
        Ok(id)
    }

    pub fn delete_label(&mut self, id: &LabelId) -> Result<()> {
        if self.label(id).is_none() {
            return Err(MailError::LabelNotFound);
        }
        self.labels.retain(|l| &l.id != id);
        for m in self.messages.iter_mut() {
            m.label_ids.retain(|l| l != id);
        }
        Ok(())
    }

    /// Apply a label (never moves the message — Q-5). Idempotent.
    pub fn apply_label(&mut self, message_id: &MessageId, label_id: &LabelId) -> Result<()> {
        if self.label(label_id).is_none() {
            return Err(MailError::LabelNotFound);
        }
        let m = self.message_mut(message_id)?;
        if !m.label_ids.contains(label_id) {
            m.label_ids.push(label_id.clone());
        }
        Ok(())
    }

    pub fn remove_label(&mut self, message_id: &MessageId, label_id: &LabelId) -> Result<()> {
        let m = self.message_mut(message_id)?;
        m.label_ids.retain(|l| l != label_id);
        Ok(())
    }

    // -- Messages -----------------------------------------------------

    /// Store a message. Validates the folder and every label exist
    /// and the Message-ID header is non-empty; fills `size_bytes`
    /// from [`Message::computed_size`] when the caller stored zero.
    pub fn add_message(&mut self, mut message: Message) -> Result<MessageId> {
        if self.folder(&message.folder_id).is_none() {
            return Err(MailError::FolderNotFound);
        }
        for l in &message.label_ids {
            if self.label(l).is_none() {
                return Err(MailError::LabelNotFound);
            }
        }
        if message.message_id_header.trim().is_empty() {
            return Err(MailError::InvalidMessageId);
        }
        // Deduplicate labels, preserving first-seen order.
        let mut seen = BTreeSet::new();
        message.label_ids.retain(|l| seen.insert(l.clone()));
        if message.size_bytes == 0 {
            message.size_bytes = message.computed_size();
        }
        let id = message.id.clone();
        self.messages.push(message);
        Ok(id)
    }

    /// Move a message to another folder (its one folder changes;
    /// labels are untouched — Q-5).
    pub fn move_message(&mut self, id: &MessageId, folder_id: &FolderId) -> Result<()> {
        if self.folder(folder_id).is_none() {
            return Err(MailError::FolderNotFound);
        }
        let m = self.message_mut(id)?;
        m.folder_id = folder_id.clone();
        Ok(())
    }

    pub fn set_flags(&mut self, id: &MessageId, flags: MessageFlags) -> Result<()> {
        let m = self.message_mut(id)?;
        m.flags = flags;
        Ok(())
    }

    // -- Threading ----------------------------------------------------

    /// Build all threads. Rules, in order:
    ///
    /// 1. **Header graph.** Messages are unioned when one names
    ///    another's `Message-ID` in `References` or `In-Reply-To`.
    ///    The thread id is the root: the `References[0]` of the
    ///    earliest message in the component that carries a
    ///    `References` chain (that value is the chain root whether or
    ///    not the root message itself is in this mailbox); failing
    ///    that, the earliest `In-Reply-To`; failing that, the
    ///    earliest message's own `Message-ID`.
    /// 2. **Subject fallback — ONLY for messages with no threading
    ///    headers at all** (empty `References` AND no `In-Reply-To`):
    ///    such messages sharing a [`normalize_subject`] value are
    ///    unioned. A fallback component with no usable Message-ID
    ///    root gets the id `subject:<normalized>`. A message WITH
    ///    threading headers NEVER joins a thread by subject.
    ///
    /// Threads are returned ordered by latest message date
    /// descending, thread id ascending as tiebreak; messages inside
    /// a thread are date ascending, internal id ascending tiebreak.
    pub fn threads(&self) -> Vec<Thread> {
        // Union-find over message indices.
        let n = self.messages.len();
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        fn union(parent: &mut [usize], a: usize, b: usize) {
            let (ra, rb) = (find(parent, a), find(parent, b));
            if ra != rb {
                parent[rb] = ra;
            }
        }

        let mut by_header: HashMap<&str, usize> = HashMap::new();
        for (i, m) in self.messages.iter().enumerate() {
            by_header.insert(m.message_id_header.as_str(), i);
        }
        // Rule 1: header graph.
        for (i, m) in self.messages.iter().enumerate() {
            for r in m.references.iter().chain(m.in_reply_to.iter()) {
                if let Some(&j) = by_header.get(r.as_str()) {
                    union(&mut parent, i, j);
                }
            }
        }
        // Rule 2: subject fallback for header-less messages only.
        let mut by_subject: HashMap<String, usize> = HashMap::new();
        for (i, m) in self.messages.iter().enumerate() {
            if m.references.is_empty() && m.in_reply_to.is_none() {
                let norm = normalize_subject(&m.subject);
                if norm.is_empty() {
                    continue;
                }
                match by_subject.get(&norm) {
                    Some(&j) => union(&mut parent, i, j),
                    None => {
                        by_subject.insert(norm, i);
                    }
                }
            }
        }

        let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in 0..n {
            let root = find(&mut parent, i);
            components.entry(root).or_default().push(i);
        }

        let mut threads: Vec<Thread> = Vec::new();
        for (_root, mut idxs) in components {
            idxs.sort_by(|&a, &b| {
                self.messages[a]
                    .date
                    .cmp(&self.messages[b].date)
                    .then_with(|| self.messages[a].id.as_str().cmp(self.messages[b].id.as_str()))
            });
            // Thread id, per rule 1's precedence.
            let thread_id = idxs
                .iter()
                .find(|&&i| !self.messages[i].references.is_empty())
                .map(|&i| self.messages[i].references[0].clone())
                .or_else(|| {
                    idxs.iter()
                        .find(|&&i| self.messages[i].in_reply_to.is_some())
                        .map(|&i| self.messages[i].in_reply_to.clone().unwrap_or_default())
                })
                .unwrap_or_else(|| {
                    let first = &self.messages[idxs[0]];
                    if idxs.len() > 1 || first.message_id_header.is_empty() {
                        // Multi-message components without a header
                        // root only arise from the subject fallback.
                        if idxs.len() > 1 {
                            format!("subject:{}", normalize_subject(&first.subject))
                        } else {
                            first.message_id_header.clone()
                        }
                    } else {
                        first.message_id_header.clone()
                    }
                });

            let mut participants = BTreeSet::new();
            let mut unread_count = 0usize;
            for &i in &idxs {
                let m = &self.messages[i];
                participants.insert(m.from.clone());
                for a in m.to.iter().chain(&m.cc) {
                    participants.insert(a.clone());
                }
                if !m.flags.read {
                    unread_count += 1;
                }
            }
            let latest = &self.messages[*idxs.last().unwrap_or(&0)];
            let summary = ThreadSummary {
                participants: participants.into_iter().collect(),
                count: idxs.len(),
                unread_count,
                subject: self.messages[idxs[0]].subject.clone(),
                latest_snippet: latest.body_text.chars().take(80).collect(),
                latest_date: latest.date,
            };
            threads.push(Thread {
                id: thread_id,
                message_ids: idxs.iter().map(|&i| self.messages[i].id.clone()).collect(),
                summary,
            });
        }
        threads.sort_by(|a, b| {
            b.summary
                .latest_date
                .cmp(&a.summary.latest_date)
                .then_with(|| a.id.cmp(&b.id))
        });
        threads
    }

    // -- Search -------------------------------------------------------

    /// Run a [`SearchQuery`] (see its docs for the semantics).
    /// Ordering is deterministic: date descending, internal id
    /// ascending as tiebreak.
    pub fn search(&self, query: &SearchQuery) -> Vec<Message> {
        let terms: Vec<String> = query.text.split_whitespace().map(|t| t.to_lowercase()).collect();
        let mut hits: Vec<Message> = self
            .messages
            .iter()
            .filter(|m| {
                if let Some(f) = &query.folder_id {
                    if &m.folder_id != f {
                        return false;
                    }
                }
                if let Some(l) = &query.label_id {
                    if !m.label_ids.contains(l) {
                        return false;
                    }
                }
                if let Some(want) = query.has_attachment {
                    if (!m.attachments.is_empty()) != want {
                        return false;
                    }
                }
                if query.unread_only && m.flags.read {
                    return false;
                }
                if let Some(from) = query.date_from {
                    if m.date < from {
                        return false;
                    }
                }
                if let Some(to) = query.date_to {
                    if m.date > to {
                        return false;
                    }
                }
                // AND across terms; per term, any field may satisfy.
                let fields: Vec<String> = {
                    let mut v = vec![
                        m.subject.to_lowercase(),
                        m.from.to_lowercase(),
                        m.body_text.to_lowercase(),
                    ];
                    for a in m.to.iter().chain(&m.cc) {
                        v.push(a.to_lowercase());
                    }
                    v
                };
                terms.iter().all(|t| fields.iter().any(|f| f.contains(t.as_str())))
            })
            .cloned()
            .collect();
        hits.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| a.id.as_str().cmp(b.id.as_str())));
        hits
    }

    // -- Drafts / send queue ------------------------------------------

    /// Create a draft: forces the folder to Drafts and the status to
    /// Draft, then stores via [`Mailbox::add_message`].
    pub fn create_draft(&mut self, mut message: Message) -> Result<MessageId> {
        message.folder_id = self.system_folder(SystemFolder::Drafts);
        message.send_status = SendStatus::Draft;
        self.add_message(message)
    }

    /// Draft → Queued (or Failed → Queued, a retry). Validates the
    /// send preconditions (recipient, sender, Q-3 cap) and moves the
    /// message to Outbox. `now` is stamped into `updated_at`.
    pub fn queue_send(&mut self, id: &MessageId, now: i64) -> Result<()> {
        let (folder_drafts, folder_outbox) = (
            self.system_folder(SystemFolder::Drafts),
            self.system_folder(SystemFolder::Outbox),
        );
        let m = self.message_mut(id)?;
        match m.send_status {
            SendStatus::Draft => {
                if m.folder_id != folder_drafts {
                    return Err(MailError::NotQueueable);
                }
            }
            SendStatus::Failed => {
                if m.folder_id != folder_outbox {
                    return Err(MailError::NotQueueable);
                }
            }
            other => return Err(MailError::InvalidSendTransition(other)),
        }
        if m.recipient_count() == 0 {
            return Err(MailError::NoRecipient);
        }
        if m.from.trim().is_empty() {
            return Err(MailError::MissingFrom);
        }
        if m.recipient_count() > 100 {
            return Err(MailError::TooManyRecipients);
        }
        m.folder_id = folder_outbox;
        m.send_status = SendStatus::Queued;
        m.updated_at = now;
        Ok(())
    }

    /// Queued → Sent: moves the message to Sent.
    pub fn mark_sent(&mut self, id: &MessageId, now: i64) -> Result<()> {
        let folder_sent = self.system_folder(SystemFolder::Sent);
        let m = self.message_mut(id)?;
        if m.send_status != SendStatus::Queued {
            return Err(MailError::InvalidSendTransition(m.send_status));
        }
        m.folder_id = folder_sent;
        m.send_status = SendStatus::Sent;
        m.updated_at = now;
        Ok(())
    }

    /// Queued → Failed: the message stays in Outbox for a retry.
    pub fn mark_failed(&mut self, id: &MessageId, now: i64) -> Result<()> {
        let m = self.message_mut(id)?;
        if m.send_status != SendStatus::Queued {
            return Err(MailError::InvalidSendTransition(m.send_status));
        }
        m.send_status = SendStatus::Failed;
        m.updated_at = now;
        Ok(())
    }

    // -- Storage accounting --------------------------------------------

    /// Sum of `size_bytes` over one folder (0 for an unknown folder).
    pub fn folder_size(&self, folder_id: &FolderId) -> u64 {
        self.messages.iter().filter(|m| &m.folder_id == folder_id).map(|m| m.size_bytes).sum()
    }

    /// Per-folder sums for every folder, ordered by folder id —
    /// including zero for empty folders (the pooled-quota input).
    pub fn size_by_folder(&self) -> Vec<(FolderId, u64)> {
        let mut folders: Vec<&Folder> = self.folders.iter().collect();
        folders.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        folders.iter().map(|f| (f.id.clone(), self.folder_size(&f.id))).collect()
    }

    /// Total stored bytes across all folders.
    pub fn total_size(&self) -> u64 {
        self.messages.iter().map(|m| m.size_bytes).sum()
    }
}

// ---------------------------------------------------------------------------
// MIME subset (RFC 5322 + MIME): serialize / parse
//
// THE SUBSET, exactly:
//   Headers: From, To, Cc, Bcc, Subject, Date, Message-ID,
//   In-Reply-To, References, MIME-Version, Content-Type,
//   Content-Transfer-Encoding, Content-Disposition. Header folding
//   on serialize (at spaces, <= 78 cols where a space allows) and
//   unfolding on parse. Non-ASCII header text (subjects, display
//   names, filenames) is carried as RFC 2047 encoded-words,
//   UTF-8 charset, `B` or `Q` encoding — both decoded on parse;
//   any other charset is a typed error.
//   Bodies: a single text/plain part; text/plain + text/html as
//   multipart/alternative; attachments added as multipart/mixed
//   wrapping the (alternative or plain) body structure. Text parts
//   are emitted raw when pure-ASCII (CTE 8bit) and base64 otherwise;
//   parse accepts base64, quoted-printable, 7bit/8bit/binary.
//   Attachments are base64 parts with name/filename parameters.
//   Dates are RFC 5322 dates in +0000 on serialize; parse accepts
//   numeric zones and GMT/UT/UTC.
// NOT in the subset (by design): S/MIME, PGP/MIME, DKIM, message/
// rfc822 nesting, non-UTF-8 charsets, encoded-word charsets other
// than UTF-8, RFC 2231 parameter continuations. Malformed input in
// or out of the subset produces typed `MimeError`s, never a panic.
// ---------------------------------------------------------------------------

const CRLF: &str = "\r\n";

fn is_ascii_safe_header(s: &str) -> bool {
    s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Encode a header value: raw when printable ASCII, otherwise one
/// or more UTF-8/base64 encoded-words (split on char boundaries so
/// each word stays short), joined by folded whitespace.
fn encode_header_value(value: &str) -> String {
    if is_ascii_safe_header(value) && !value.contains("=?") {
        return value.to_string();
    }
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in value.chars() {
        if b64_encode(cur.as_bytes()).len() > 48 && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() || words.is_empty() {
        words.push(cur);
    }
    words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", b64_encode(w.as_bytes())))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// Decode every RFC 2047 encoded-word in a header value. Whitespace
/// between two adjacent encoded-words is dropped (RFC 2047 §6.2).
fn decode_header_value(value: &str) -> MimeResult<String> {
    let mut out = String::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    let mut last_was_word = false;
    while i < bytes.len() {
        if bytes[i] == b'=' && bytes.get(i + 1) == Some(&b'?') {
            // Find the closing "?=".
            let rest = &value[i..];
            let end = rest[2..]
                .find("?=")
                .map(|e| e + 2)
                .ok_or_else(|| MimeError::MalformedEncodedWord(value.to_string()))?;
            let word = &rest[..end + 2];
            let inner = &word[2..word.len() - 2];
            let mut parts = inner.splitn(3, '?');
            let charset = parts.next().unwrap_or("");
            let encoding = parts.next().unwrap_or("");
            let text = parts.next().ok_or_else(|| MimeError::MalformedEncodedWord(word.to_string()))?;
            if !charset.eq_ignore_ascii_case("utf-8") {
                return Err(MimeError::UnsupportedCharset(charset.to_string()));
            }
            let decoded_bytes = match encoding.to_ascii_uppercase().as_str() {
                "B" => b64_decode(text)?,
                "Q" => {
                    // Q-encoding: '_' is space, rest is QP over bytes.
                    let replaced: Vec<u8> =
                        text.bytes().map(|b| if b == b'_' { b' ' } else { b }).collect();
                    qp_decode(&replaced)?
                }
                _ => return Err(MimeError::MalformedEncodedWord(word.to_string())),
            };
            let decoded = String::from_utf8(decoded_bytes)
                .map_err(|_| MimeError::MalformedEncodedWord(word.to_string()))?;
            out.push_str(&decoded);
            i += word.len();
            last_was_word = true;
        } else if (bytes[i] == b' ' || bytes[i] == b'\t') && last_was_word {
            // Look ahead: whitespace before another encoded-word is
            // dropped; otherwise it is real.
            let mut j = i;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'=') && bytes.get(j + 1) == Some(&b'?') {
                i = j;
            } else {
                out.push_str(&value[i..j]);
                i = j;
                last_was_word = false;
            }
        } else {
            // Push one UTF-8 char.
            let ch_len = value[i..].chars().next().map_or(1, |c| c.len_utf8());
            out.push_str(&value[i..i + ch_len]);
            i += ch_len;
            last_was_word = false;
        }
    }
    Ok(out)
}

/// Fold a header line at spaces so lines stay <= 78 columns where a
/// space allows (a single over-long token is left whole).
fn fold_header(name: &str, value: &str) -> String {
    let mut line = format!("{name}: {value}");
    // Encoded-word joins already contain folds; respect them by
    // folding each physical segment independently below.
    let mut out_lines: Vec<String> = Vec::new();
    for segment in line.split("\r\n") {
        let mut cur = segment.to_string();
        while cur.len() > 78 {
            // Find the last space at or before column 78 (not the
            // leading space of a continuation).
            let cut = cur[..78].rfind(' ');
            match cut {
                Some(0) | None => break,
                Some(pos) => {
                    out_lines.push(cur[..pos].to_string());
                    cur = format!(" {}", &cur[pos + 1..]);
                }
            }
        }
        out_lines.push(cur);
    }
    line = out_lines.join(CRLF);
    line
}

fn format_rfc5322_date(ts: i64) -> String {
    let days = ts.div_euclid(SECS_PER_DAY);
    let secs = ts.rem_euclid(SECS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    let weekday = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][weekday_mon0(days) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        [(m - 1) as usize];
    format!(
        "{weekday}, {d:02} {month} {y} {:02}:{:02}:{:02} +0000",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn parse_rfc5322_date(value: &str) -> MimeResult<i64> {
    let bad = || MimeError::MalformedDate(value.to_string());
    let cleaned = value.replace(',', " ");
    let toks: Vec<&str> = cleaned.split_whitespace().collect();
    // [weekday?] day month year hh:mm:ss zone — after the comma
    // removal above, that is 6 tokens with a weekday, 5 without.
    let idx = if toks.len() == 6
        && ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(&toks[0])
    {
        1 // skip weekday name
    } else if toks.len() == 5 {
        0
    } else {
        return Err(bad());
    };
    let day: u32 = toks[idx].parse().map_err(|_| bad())?;
    let month = match toks[idx + 1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return Err(bad()),
    };
    let year: i64 = toks[idx + 2].parse().map_err(|_| bad())?;
    let mut hms = toks[idx + 3].split(':');
    let hh: i64 = hms.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let mm: i64 = hms.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let ss: i64 = hms.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if day == 0 || day > days_in_month(year, month) || !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return Err(bad());
    }
    let zone = toks[idx + 4];
    let offset: i64 = match zone {
        "GMT" | "UT" | "UTC" | "Z" => 0,
        z if (z.len() == 5 && (z.starts_with('+') || z.starts_with('-'))) => {
            let zh: i64 = z[1..3].parse().map_err(|_| bad())?;
            let zm: i64 = z[3..5].parse().map_err(|_| bad())?;
            let v = zh * 3600 + zm * 60;
            if z.starts_with('-') {
                -v
            } else {
                v
            }
        }
        _ => return Err(bad()),
    };
    Ok(days_from_civil(year, month, day) * SECS_PER_DAY + hh * 3600 + mm * 60 + ss - offset)
}

/// Deterministic MIME boundary derived from the message id + kind.
fn boundary_for(message: &Message, kind: &str) -> String {
    let digest = Sha256::digest(format!("{}:{kind}", message.id.as_str()).as_bytes());
    let hex: String = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
    format!("----=_il_{kind}_{hex}")
}

fn text_part(content_type: &str, body: &str) -> String {
    if body.is_ascii() {
        format!("Content-Type: {content_type}; charset=utf-8{CRLF}Content-Transfer-Encoding: 8bit{CRLF}{CRLF}{body}")
    } else {
        format!(
            "Content-Type: {content_type}; charset=utf-8{CRLF}Content-Transfer-Encoding: base64{CRLF}{CRLF}{}",
            b64_wrap(body.as_bytes())
        )
    }
}

/// The body structure WITHOUT the top-level headers: returns
/// (content-type header value + extra headers, body) for the entity
/// that carries the text (and, when there are no attachments, the
/// whole message body).
fn body_entity(message: &Message) -> (String, String) {
    match &message.body_html {
        None => ("text/plain; charset=utf-8".to_string(), text_body_only(message)),
        Some(html) => {
            let b = boundary_for(message, "alt");
            let mut body = String::new();
            body.push_str(&format!("--{b}{CRLF}"));
            body.push_str(&text_part("text/plain", &message.body_text));
            body.push_str(CRLF);
            body.push_str(&format!("--{b}{CRLF}"));
            body.push_str(&text_part("text/html", html));
            body.push_str(CRLF);
            body.push_str(&format!("--{b}--"));
            (format!("multipart/alternative; boundary=\"{b}\""), body)
        }
    }
}

/// For the single-part case the entity headers come from text_part;
/// this helper produces just the raw body for the no-HTML path when
/// wrapped inside multipart/mixed (where text_part is used whole).
fn text_body_only(message: &Message) -> String {
    // Not used as a bare body: serialize_message routes the no-HTML,
    // no-attachment case through text_part directly. This function
    // exists so body_entity's contract stays uniform; for a plain
    // message the "body" is the full text part entity.
    let _ = message;
    String::new()
}

/// Serialize a message to the MIME subset (see the section docs).
/// Attachments without inline `content` serialize as EMPTY parts —
/// a service exporting a stored message resolves its `blob_ref` into
/// `content` first.
pub fn serialize_message(message: &Message) -> MimeResult<String> {
    let mut out = String::new();
    let mut push_header = |name: &str, value: &str| {
        out.push_str(&fold_header(name, &encode_header_value(value)));
        out.push_str(CRLF);
    };
    push_header("From", &message.from);
    if !message.to.is_empty() {
        push_header("To", &message.to.join(", "));
    }
    if !message.cc.is_empty() {
        push_header("Cc", &message.cc.join(", "));
    }
    if !message.bcc.is_empty() {
        push_header("Bcc", &message.bcc.join(", "));
    }
    push_header("Subject", &message.subject);
    push_header("Date", &format_rfc5322_date(message.date));
    push_header("Message-ID", &message.message_id_header);
    if let Some(irt) = &message.in_reply_to {
        push_header("In-Reply-To", irt);
    }
    if !message.references.is_empty() {
        push_header("References", &message.references.join(" "));
    }
    out.push_str(&format!("MIME-Version: 1.0{CRLF}"));

    if message.attachments.is_empty() {
        match &message.body_html {
            None => {
                // Single-part text/plain: headers from text_part.
                let part = text_part("text/plain", &message.body_text);
                let (headers, body) = part
                    .split_once(&format!("{CRLF}{CRLF}"))
                    .unwrap_or((&part, ""));
                out.push_str(headers);
                out.push_str(CRLF);
                out.push_str(CRLF);
                out.push_str(body);
            }
            Some(_) => {
                let (ct, body) = body_entity(message);
                out.push_str(&format!("Content-Type: {ct}{CRLF}"));
                out.push_str(CRLF);
                out.push_str(&body);
            }
        }
        return Ok(out);
    }

    // multipart/mixed: first part is the body entity, then attachments.
    let mixed = boundary_for(message, "mixed");
    out.push_str(&format!("Content-Type: multipart/mixed; boundary=\"{mixed}\"{CRLF}"));
    out.push_str(CRLF);
    // Body entity as a nested part.
    match &message.body_html {
        None => {
            out.push_str(&format!("--{mixed}{CRLF}"));
            out.push_str(&text_part("text/plain", &message.body_text));
            out.push_str(CRLF);
        }
        Some(_) => {
            let (ct, body) = body_entity(message);
            out.push_str(&format!("--{mixed}{CRLF}"));
            out.push_str(&format!("Content-Type: {ct}{CRLF}"));
            out.push_str(CRLF);
            out.push_str(&body);
            out.push_str(CRLF);
        }
    }
    for att in &message.attachments {
        if att.name.contains('"') || att.name.contains('\r') || att.name.contains('\n') {
            return Err(MimeError::UnsafeHeaderValue);
        }
        let content = att.content.as_deref().unwrap_or(&[]);
        out.push_str(&format!("--{mixed}{CRLF}"));
        out.push_str(&format!(
            "Content-Type: {}; name=\"{}\"{}",
            att.mime,
            encode_header_value(&att.name),
            CRLF
        ));
        out.push_str("Content-Transfer-Encoding: base64");
        out.push_str(CRLF);
        out.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{}\"{}",
            encode_header_value(&att.name),
            CRLF
        ));
        out.push_str(CRLF);
        out.push_str(&b64_wrap(content));
        out.push_str(CRLF);
    }
    out.push_str(&format!("--{mixed}--"));
    Ok(out)
}

// -- Parsing ---------------------------------------------------------------

/// Split a raw message/part into (headers, body) at the first blank
/// line; headers are unfolded into (name, value) pairs.
fn split_headers(raw: &str) -> MimeResult<(Vec<(String, String)>, &str)> {
    let normalized;
    let raw = if raw.contains("\r\n") {
        raw
    } else {
        normalized = raw.replace('\n', "\r\n");
        // Leak is avoided by returning owned handling below; simpler:
        // re-run on the normalized string via a thread-local is over-
        // engineering — callers pass serialize output (CRLF) or
        // typical CRLF mail. For LF-only input we handle it in
        // parse_message by normalizing BEFORE calling here.
        let _ = &normalized;
        raw
    };
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| MimeError::MalformedHeader("no header/body separator".to_string()))?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            // Continuation of the previous header.
            match headers.last_mut() {
                Some((_, v)) => {
                    v.push(' ');
                    v.push_str(line.trim());
                }
                None => return Err(MimeError::MalformedHeader("continuation without header".into())),
            }
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| MimeError::MalformedHeader(format!("header line without colon: {line}")))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok((headers, body))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse `type/subtype; k=v; k2="v2"` into (type, params).
fn parse_content_type(value: &str) -> (String, HashMap<String, String>) {
    let mut parts = value.split(';');
    let ty = parts.next().unwrap_or("text/plain").trim().to_lowercase();
    let mut params = HashMap::new();
    for p in parts {
        if let Some((k, v)) = p.split_once('=') {
            let v = v.trim().trim_matches('"').to_string();
            params.insert(k.trim().to_lowercase(), v);
        }
    }
    (ty, params)
}

/// Split an address list on top-level commas (commas inside quotes
/// or angle brackets do not split).
fn split_address_list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut depth = 0i32;
    for ch in value.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                cur.push(ch);
            }
            '<' if !in_quote => {
                depth += 1;
                cur.push(ch);
            }
            '>' if !in_quote => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if !in_quote && depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur = String::new();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn decode_transfer(body: &str, encoding: Option<&str>) -> MimeResult<Vec<u8>> {
    match encoding.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        None | Some("7bit") | Some("8bit") | Some("binary") => Ok(body.as_bytes().to_vec()),
        Some("base64") => b64_decode(body),
        Some("quoted-printable") => qp_decode(body.as_bytes()),
        Some(other) => Err(MimeError::UnsupportedEncoding(other.to_string())),
    }
}

fn decode_text_part(body: &str, encoding: Option<&str>, charset: Option<&str>) -> MimeResult<String> {
    if let Some(cs) = charset {
        if !cs.eq_ignore_ascii_case("utf-8") && !cs.eq_ignore_ascii_case("us-ascii") {
            return Err(MimeError::UnsupportedCharset(cs.to_string()));
        }
    }
    let bytes = decode_transfer(body, encoding)?;
    String::from_utf8(bytes).map_err(|_| MimeError::MalformedHeader("text part is not valid UTF-8".into()))
}

/// Strip exactly one trailing line break (the one preceding a
/// multipart boundary delimiter).
fn strip_one_crlf(s: &str) -> &str {
    if let Some(t) = s.strip_suffix("\r\n") {
        t
    } else if let Some(t) = s.strip_suffix('\n') {
        t
    } else {
        s
    }
}

struct ParsedBody {
    body_text: Option<String>,
    body_html: Option<String>,
    attachments: Vec<Attachment>,
}

/// Walk one MIME entity (headers + body) into text/html/attachments.
fn walk_entity(headers: &[(String, String)], body: &str, out: &mut ParsedBody) -> MimeResult<()> {
    let (ct, params) = match header(headers, "Content-Type") {
        Some(v) => parse_content_type(&decode_header_value(v)?),
        None => ("text/plain".to_string(), HashMap::new()),
    };
    let encoding = header(headers, "Content-Transfer-Encoding");
    let disposition = header(headers, "Content-Disposition").unwrap_or("").to_lowercase();

    if let Some(boundary) = params.get("boundary") {
        if !ct.starts_with("multipart/") {
            return Err(MimeError::MalformedMultipart(format!("boundary on non-multipart type {ct}")));
        }
        let delim = format!("--{boundary}");
        let segments: Vec<&str> = body.split(&delim).collect();
        // segments[0] = preamble; a closing delimiter produces a
        // final segment starting with "--".
        let mut saw_close = false;
        for seg in segments.iter().skip(1) {
            if seg.starts_with("--") {
                saw_close = true;
                break;
            }
            let seg = seg.strip_prefix("\r\n").unwrap_or(seg);
            let seg = strip_one_crlf(seg);
            if seg.trim().is_empty() {
                continue;
            }
            let (pheaders, pbody) = split_headers(seg)?;
            walk_entity(&pheaders, pbody, out)?;
        }
        if !saw_close {
            return Err(MimeError::MalformedMultipart("missing closing boundary".into()));
        }
        return Ok(());
    }

    if ct == "text/plain" && !disposition.starts_with("attachment") {
        let text = decode_text_part(body, encoding, params.get("charset").map(|s| s.as_str()))?;
        if out.body_text.is_none() {
            out.body_text = Some(text);
        }
        return Ok(());
    }
    if ct == "text/html" && !disposition.starts_with("attachment") {
        let text = decode_text_part(body, encoding, params.get("charset").map(|s| s.as_str()))?;
        if out.body_html.is_none() {
            out.body_html = Some(text);
        }
        return Ok(());
    }
    // Anything else is an attachment part.
    let bytes = decode_transfer(body, encoding)?;
    let name = header(headers, "Content-Disposition")
        .and_then(|d| parse_content_type(&format!("x; {d}")).1.get("filename").cloned())
        .or_else(|| params.get("name").cloned())
        .map(|n| decode_header_value(&n))
        .transpose()?
        .unwrap_or_else(|| "unnamed".to_string());
    let size = bytes.len() as u64;
    out.attachments.push(Attachment {
        name,
        mime: ct,
        size,
        blob_ref: format!("mime-part:{size}"),
        content: Some(bytes),
    });
    Ok(())
}

/// Parse a message in the MIME subset (see the section docs) into a
/// [`Message`] placed in `folder_id`. The internal id is fresh; the
/// caller stores the result via [`Mailbox::add_message`].
/// `now` stamps created/updated.
pub fn parse_message(raw: &str, folder_id: FolderId, now: i64) -> MimeResult<Message> {
    if raw.trim().is_empty() {
        return Err(MimeError::EmptyInput);
    }
    // Normalize LF-only input to CRLF for the splitter.
    let normalized;
    let raw = if raw.contains("\r\n") {
        raw
    } else {
        normalized = raw.replace('\n', "\r\n");
        normalized.as_str()
    };
    let (headers, body) = split_headers(raw)?;

    let get_decoded = |name: &str| -> MimeResult<Option<String>> {
        match header(&headers, name) {
            Some(v) => Ok(Some(decode_header_value(v)?)),
            None => Ok(None),
        }
    };
    let from = get_decoded("From")?.unwrap_or_default();
    let to = split_address_list(&get_decoded("To")?.unwrap_or_default());
    let cc = split_address_list(&get_decoded("Cc")?.unwrap_or_default());
    let bcc = split_address_list(&get_decoded("Bcc")?.unwrap_or_default());
    let subject = get_decoded("Subject")?.unwrap_or_default();
    let date = match header(&headers, "Date") {
        Some(v) => parse_rfc5322_date(v)?,
        None => 0,
    };
    let message_id_header = get_decoded("Message-ID")?.unwrap_or_default();
    let in_reply_to = get_decoded("In-Reply-To")?;
    let references: Vec<String> = get_decoded("References")?
        .map(|r| r.split_whitespace().map(|s| s.to_string()).collect())
        .unwrap_or_default();

    let mut parsed = ParsedBody { body_text: None, body_html: None, attachments: Vec::new() };
    walk_entity(&headers, body, &mut parsed)?;

    let mut msg = Message {
        id: MessageId::fresh(),
        folder_id,
        label_ids: Vec::new(),
        from,
        to,
        cc,
        bcc,
        subject,
        date,
        message_id_header,
        in_reply_to,
        references,
        flags: MessageFlags::default(),
        body_text: parsed.body_text.unwrap_or_default(),
        body_html: parsed.body_html,
        attachments: parsed.attachments,
        size_bytes: 0,
        send_status: SendStatus::Regular,
        created_at: now,
        updated_at: now,
    };
    msg.size_bytes = msg.computed_size();
    Ok(msg)
}

// ---------------------------------------------------------------------------
// PhishGuard-class warnings (M-17)
// ---------------------------------------------------------------------------

/// One rendered link, as a client would show it: the visible anchor
/// `text` and the `href` it actually points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailLink {
    pub text: String,
    pub href: String,
}

/// Severity of a single [`PhishWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhishSeverity {
    Caution,
    High,
}

/// One deterministic phishing warning. Every variant names the exact
/// values that tripped it — no opaque score, no hidden model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum PhishWarning {
    /// The display name itself carries an address/domain that is not
    /// the sender's domain (the classic `"support@paypal.com"
    /// <x@evil.example>` shape).
    DisplayNameSpoof { claimed_domain: String, actual_domain: String },
    /// `Reply-To` points at a different domain than `From`.
    ReplyToDomainMismatch { from_domain: String, reply_to_domain: String },
    /// The visible link text names one host; the href goes to
    /// another, unrelated host.
    LinkTextMismatch { text_host: String, href_host: String },
    /// The href embeds credentials (`https://bank.example@evil…/`),
    /// so the host a reader sees first is not the real host.
    LinkCredentialsInUrl { href_host: String },
    /// The href host is a raw IP literal.
    LinkIpLiteralHost { href_host: String },
    /// The href host carries a punycode (`xn--`) label — a classic
    /// homograph vehicle.
    LinkPunycodeHost { href_host: String },
}

impl PhishWarning {
    pub fn severity(&self) -> PhishSeverity {
        match self {
            PhishWarning::DisplayNameSpoof { .. }
            | PhishWarning::LinkTextMismatch { .. }
            | PhishWarning::LinkCredentialsInUrl { .. } => PhishSeverity::High,
            PhishWarning::ReplyToDomainMismatch { .. }
            | PhishWarning::LinkIpLiteralHost { .. }
            | PhishWarning::LinkPunycodeHost { .. } => PhishSeverity::Caution,
        }
    }
}

/// Aggregate verdict for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhishVerdict {
    Clean,
    Caution,
    HighRisk,
}

/// The full warning report for one message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishReport {
    pub warnings: Vec<PhishWarning>,
    pub verdict: PhishVerdict,
}

/// Split an address header value into (display name, address).
/// Handles `Name <a@b>`, `"Quoted Name" <a@b>`, and a bare `a@b`.
fn split_address_header(value: &str) -> (Option<String>, String) {
    let value = value.trim();
    if let Some(open) = value.rfind('<') {
        if let Some(close) = value[open..].find('>') {
            let addr = value[open + 1..open + close].trim().to_string();
            let name = value[..open].trim().trim_matches('"').trim().to_string();
            return (if name.is_empty() { None } else { Some(name) }, addr);
        }
    }
    (None, value.to_string())
}

/// The domain part of an email address (after the LAST `@`),
/// lowercased; `None` when the address carries no domain.
fn address_domain(address: &str) -> Option<String> {
    let (_, domain) = address.rsplit_once('@')?;
    let domain = domain.trim().trim_matches(|c| c == '<' || c == '>').to_ascii_lowercase();
    if domain.is_empty() { None } else { Some(domain) }
}

/// Find the first domain-shaped token in free text: an
/// `something.tld` word, or the domain of an embedded email
/// address / URL. Deliberately small — used only to detect a
/// display name that CLAIMS a domain.
fn claimed_domain_in(text: &str) -> Option<String> {
    for token in text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>') {
        let token = token.trim_matches(|c| c == '(' || c == ')' || c == ',' || c == ';');
        if token.is_empty() {
            continue;
        }
        if let Some(domain) = address_domain(token) {
            return Some(domain);
        }
        let host = token
            .split("://")
            .nth(1)
            .unwrap_or(token)
            .split('/')
            .next()
            .unwrap_or("")
            .split('@')
            .last()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        // A bare token counts as a claimed domain only when it has a
        // dot and a plausible alphabetic TLD — display names like
        // "Dr. Smith" must not trip the rule on the first token.
        if let Some((_, tld)) = host.rsplit_once('.') {
            if host.contains('.') && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
                return Some(host);
            }
        }
    }
    None
}

/// Parse a URL into (host, has_userinfo). `None` when there is no
/// `://` authority or the host is empty. The host is lowercased and
/// any port is stripped (IPv6 literals keep their brackets off —
/// the bare address is returned).
fn url_host(url: &str) -> Option<(String, bool)> {
    let after_scheme = url.trim().split("://").nth(1)?;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, rest)) => (!user.is_empty(), rest),
        None => (false, authority),
    };
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        hostport.split(':').next().unwrap_or("").to_string()
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() { None } else { Some((host, userinfo)) }
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Host relatedness: equal, or one is a subdomain of the other,
/// after stripping a single leading `www.`.
fn hosts_related(a: &str, b: &str) -> bool {
    let norm = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
    let (a, b) = (norm(a), norm(b));
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// Run the M-17 warning analysis over one message's headers and
/// rendered links. Pure and deterministic: the same input always
/// yields the same report, and a message is never blocked or
/// rewritten — warnings are a display-layer signal, exactly the
/// PhishGuard posture in the spec.
pub fn analyze_phishing(from_header: &str, reply_to: Option<&str>, links: &[MailLink]) -> PhishReport {
    let mut warnings = Vec::new();
    let (display_name, from_address) = split_address_header(from_header);
    let from_domain = address_domain(&from_address);

    if let (Some(name), Some(actual)) = (&display_name, &from_domain) {
        if let Some(claimed) = claimed_domain_in(name) {
            if !hosts_related(&claimed, actual) {
                warnings.push(PhishWarning::DisplayNameSpoof {
                    claimed_domain: claimed,
                    actual_domain: actual.clone(),
                });
            }
        }
    }

    if let (Some(reply), Some(actual)) = (reply_to, &from_domain) {
        let (_, reply_address) = split_address_header(reply);
        if let Some(reply_domain) = address_domain(&reply_address) {
            if !hosts_related(&reply_domain, actual) {
                warnings.push(PhishWarning::ReplyToDomainMismatch {
                    from_domain: actual.clone(),
                    reply_to_domain: reply_domain,
                });
            }
        }
    }

    for link in links {
        let Some((href_host, has_userinfo)) = url_host(&link.href) else {
            continue;
        };
        if has_userinfo {
            warnings.push(PhishWarning::LinkCredentialsInUrl { href_host: href_host.clone() });
        }
        if is_ip_literal(&href_host) {
            warnings.push(PhishWarning::LinkIpLiteralHost { href_host: href_host.clone() });
        } else if href_host.split('.').any(|label| label.starts_with("xn--")) {
            warnings.push(PhishWarning::LinkPunycodeHost { href_host: href_host.clone() });
        }
        if let Some(text_host) = claimed_domain_in(&link.text) {
            if let Some((text_host_parsed, _)) = url_host(&format!("https://{text_host}")) {
                if !hosts_related(&text_host_parsed, &href_host) {
                    warnings.push(PhishWarning::LinkTextMismatch {
                        text_host: text_host_parsed,
                        href_host: href_host.clone(),
                    });
                }
            }
        }
    }

    let verdict = if warnings.iter().any(|w| w.severity() == PhishSeverity::High) {
        PhishVerdict::HighRisk
    } else if warnings.is_empty() {
        PhishVerdict::Clean
    } else {
        PhishVerdict::Caution
    };
    PhishReport { warnings, verdict }
}

/// Extract rendered links from an HTML body: a hand-rolled scan for
/// `<a … href="…">text</a>` (single- or double-quoted href, inner
/// tags stripped from the text, the five predefined entities
/// decoded). Malformed anchors are skipped, never guessed.
pub fn extract_html_links(html: &str) -> Vec<MailLink> {
    fn decode_entities(s: &str) -> String {
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&")
    }
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut links = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<a") {
        let tag_start = pos + rel;
        // Require a tag boundary after "<a" (space, tab, newline, >).
        let after = tag_start + 2;
        if after >= bytes.len() || !(bytes[after] as char).is_whitespace() && bytes[after] != b'>' {
            pos = tag_start + 2;
            continue;
        }
        let Some(tag_end_rel) = lower[tag_start..].find('>') else { break };
        let tag_end = tag_start + tag_end_rel;
        let tag = &html[tag_start..tag_end];
        let tag_lower = tag.to_ascii_lowercase();
        let href = ["href=\"", "href='"].iter().find_map(|needle| {
            let start = tag_lower.find(needle)? + needle.len();
            let quote = needle.chars().last().unwrap();
            let end = tag[start..].find(quote)? + start;
            Some(decode_entities(&tag[start..end]))
        });
        let Some(href) = href else {
            pos = tag_end + 1;
            continue;
        };
        let Some(close_rel) = lower[tag_end..].find("</a>") else {
            pos = tag_end + 1;
            continue;
        };
        let inner = &html[tag_end + 1..tag_end + close_rel];
        // Strip any inner tags from the visible text.
        let mut text = String::new();
        let mut in_tag = false;
        for ch in inner.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => text.push(ch),
                _ => {}
            }
        }
        let text = decode_entities(text.trim());
        links.push(MailLink { text, href });
        pos = tag_end + close_rel + 4;
    }
    links
}

/// Message-level convenience: analyze a stored [`Message`], taking
/// its links from the HTML body (a text-only message has no rendered
/// links to check). The model carries no Reply-To field, so that
/// rule runs only through [`analyze_phishing`] directly.
pub fn analyze_message_phishing(message: &Message) -> PhishReport {
    let links = message.body_html.as_deref().map(extract_html_links).unwrap_or_default();
    analyze_phishing(&message.from, None, &links)
}


// ---------------------------------------------------------------------------
// Remote content + read receipts (M-29)
// ---------------------------------------------------------------------------

/// One remote image reference found in an HTML body: the `src` URL
/// and its host. Only `http://`, `https://`, and protocol-relative
/// (`//host/…`) sources are remote; `cid:`, `data:`, and relative
/// sources are inline/local and never appear here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteImage {
    pub url: String,
    pub host: String,
    /// Tracking-pixel heuristic: the image declares a rendered size
    /// of at most 1×1 px (width/height attributes of 0 or 1, or a
    /// `display:none` / 1px style). A heuristic, stated as such —
    /// it flags the classic 1×1 beacon shape, nothing more.
    pub tracking_pixel: bool,
}

/// The remote-content policy (M-29): remote images are BLOCKED by
/// default (the Proton posture); a sender earns loading only by an
/// explicit per-sender or per-domain allowance, or a one-message
/// "load remote content" choice at render time. There is no global
/// allow by default and no silent fetching.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteContentPolicy {
    /// Normalized (lowercased) sender addresses always allowed.
    pub allowed_senders: BTreeSet<String>,
    /// Normalized (lowercased) sender domains always allowed.
    pub allowed_domains: BTreeSet<String>,
}

impl RemoteContentPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_sender(&mut self, address: &str) {
        let (_, addr) = split_address_header(address);
        let addr = addr.trim().to_ascii_lowercase();
        if !addr.is_empty() {
            self.allowed_senders.insert(addr);
        }
    }

    pub fn allow_domain(&mut self, domain: &str) {
        let domain = domain.trim().trim_matches(|c| c == '<' || c == '>').to_ascii_lowercase();
        if !domain.is_empty() {
            self.allowed_domains.insert(domain);
        }
    }

    /// Whether remote content from this `From` header value may load
    /// under the standing policy (exact address match, else exact
    /// domain match — subdomains do NOT inherit a domain allowance).
    pub fn allows_sender(&self, from_header: &str) -> bool {
        let (_, addr) = split_address_header(from_header);
        let addr = addr.trim().to_ascii_lowercase();
        if self.allowed_senders.contains(&addr) {
            return true;
        }
        match address_domain(&addr) {
            Some(domain) => self.allowed_domains.contains(&domain),
            None => false,
        }
    }
}

/// What a sanitize pass did, in full: every remote URL found, split
/// into the ones left loadable and the ones blocked, and how many of
/// the blocked/allowed set look like tracking pixels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteContentReport {
    pub blocked_urls: Vec<String>,
    pub allowed_urls: Vec<String>,
    pub tracking_pixels_blocked: usize,
    pub tracking_pixels_allowed: usize,
}

fn is_remote_src(src: &str) -> bool {
    let s = src.trim().to_ascii_lowercase();
    s.starts_with("http://") || s.starts_with("https://") || s.starts_with("//")
}

fn remote_host(src: &str) -> String {
    let s = src.trim();
    let after_scheme = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s.trim_start_matches('/'),
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    // Strip any userinfo; keep the host (port dropped for reporting).
    let host_port = authority.rsplit('@').next().unwrap_or("");
    host_port.split(':').next().unwrap_or("").to_ascii_lowercase()
}

/// Locate every `<img …>` tag in `html`, returning (tag_start,
/// tag_end_exclusive, src_value, src_value_start, src_value_end,
/// tracking_pixel) for each tag that carries a `src` attribute.
/// Hand-rolled like the `<a>` extractor: quoted (single/double) and
/// bare attribute values are understood; malformed tags are skipped.
fn scan_img_tags(html: &str) -> Vec<(usize, usize, String, usize, usize, bool)> {
    let bytes = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(rel) = lower[i..].find("<img") {
        let start = i + rel;
        // `<img` must be followed by whitespace, `/`, or `>`.
        let after = start + 4;
        if after < bytes.len() && !(bytes[after].is_ascii_whitespace() || bytes[after] == b'/' || bytes[after] == b'>') {
            i = after;
            continue;
        }
        let Some(gt_rel) = html[after..].find('>') else { break };
        let tag_end = after + gt_rel + 1;
        let tag = &html[start..tag_end];
        let tag_lower = &lower[start..tag_end];
        // Find `src` as a whole attribute name inside the tag.
        let mut src: Option<(String, usize, usize)> = None;
        let mut pos = 4usize; // just past "<img"
        while pos < tag.len() {
            // Skip whitespace and stray slashes between attributes.
            while pos < tag.len() && (tag.as_bytes()[pos].is_ascii_whitespace() || tag.as_bytes()[pos] == b'/') {
                pos += 1;
            }
            if pos >= tag.len() || tag.as_bytes()[pos] == b'>' {
                break;
            }
            let name_start = pos;
            while pos < tag.len() && !tag.as_bytes()[pos].is_ascii_whitespace() && tag.as_bytes()[pos] != b'=' && tag.as_bytes()[pos] != b'>' {
                pos += 1;
            }
            let name = &tag_lower[name_start..pos];
            while pos < tag.len() && tag.as_bytes()[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < tag.len() && tag.as_bytes()[pos] == b'=' {
                pos += 1;
                while pos < tag.len() && tag.as_bytes()[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                let (value, vstart, vend);
                if pos < tag.len() && (tag.as_bytes()[pos] == b'"' || tag.as_bytes()[pos] == b'\'') {
                    let quote = tag.as_bytes()[pos];
                    let vs = pos + 1;
                    let mut ve = vs;
                    while ve < tag.len() && tag.as_bytes()[ve] != quote {
                        ve += 1;
                    }
                    value = tag[vs..ve].to_string();
                    vstart = start + vs;
                    vend = start + ve;
                    pos = ve + 1;
                } else {
                    let vs = pos;
                    let mut ve = vs;
                    while ve < tag.len() && !tag.as_bytes()[ve].is_ascii_whitespace() && tag.as_bytes()[ve] != b'>' {
                        ve += 1;
                    }
                    value = tag[vs..ve].to_string();
                    vstart = start + vs;
                    vend = start + ve;
                    pos = ve;
                }
                if name == "src" && src.is_none() {
                    src = Some((value, vstart, vend));
                }
            }
        }
        if let Some((value, vstart, vend)) = src {
            // Tracking-pixel heuristic over the whole tag text.
            let tl = tag_lower;
            let tiny_attr = ["width=\"0\"", "width=\"1\"", "height=\"0\"", "height=\"1\"", "width='0'", "width='1'", "height='0'", "height='1'", "width=0", "width=1", "height=0", "height=1"]
                .iter()
                .filter(|p| tl.contains(**p))
                .count();
            let tiny_style = tl.contains("display:none") || tl.contains("display: none") || tl.contains("width:1px") || tl.contains("width: 1px") || tl.contains("height:1px") || tl.contains("height: 1px");
            let tracking_pixel = tiny_style || tiny_attr >= 2;
            out.push((start, tag_end, value, vstart, vend, tracking_pixel));
        }
        i = tag_end;
    }
    out
}

/// Every remote image in an HTML body, in document order.
pub fn extract_remote_images(html: &str) -> Vec<RemoteImage> {
    scan_img_tags(html)
        .into_iter()
        .filter(|(_, _, src, _, _, _)| is_remote_src(src))
        .map(|(_, _, src, _, _, pixel)| RemoteImage { host: remote_host(&src), url: src, tracking_pixel: pixel })
        .collect()
}

/// Sanitize an HTML body for display under the M-29 policy.
///
/// When the sender is not allowed (standing policy) and the reader
/// has not chosen to load remote content for this one message, every
/// remote `<img>` `src` is emptied (the tag and its alt text stay, so
/// the layout and the reader's awareness of the image survive; the
/// URL itself leaves the document, so nothing can fetch it). When
/// loading is allowed, the HTML is returned byte-identical. The
/// report names every remote URL either way — blocking is never
/// silent.
pub fn sanitize_remote_content(html: &str, policy: &RemoteContentPolicy, from_header: &str, load_for_this_message: bool) -> (String, RemoteContentReport) {
    let allowed = load_for_this_message || policy.allows_sender(from_header);
    let tags: Vec<(usize, usize, String, usize, usize, bool)> = scan_img_tags(html)
        .into_iter()
        .filter(|(_, _, src, _, _, _)| is_remote_src(src))
        .collect();
    let mut report = RemoteContentReport::default();
    if allowed {
        for (_, _, src, _, _, pixel) in &tags {
            report.allowed_urls.push(src.clone());
            if *pixel {
                report.tracking_pixels_allowed += 1;
            }
        }
        return (html.to_string(), report);
    }
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    for (_, _, src, vstart, vend, pixel) in &tags {
        report.blocked_urls.push(src.clone());
        if *pixel {
            report.tracking_pixels_blocked += 1;
        }
        out.push_str(&html[cursor..*vstart]);
        cursor = *vend;
    }
    out.push_str(&html[cursor..]);
    (out, report)
}

/// Sanitize a message's HTML body (a message without an HTML body
/// yields the input unchanged shape: empty string + empty report).
pub fn sanitize_message_remote_content(message: &Message, policy: &RemoteContentPolicy, load_for_this_message: bool) -> (String, RemoteContentReport) {
    match message.body_html.as_deref() {
        Some(html) => sanitize_remote_content(html, policy, &message.from, load_for_this_message),
        None => (String::new(), RemoteContentReport::default()),
    }
}

/// Read-receipt decision (M-29's receipt half). A receipt is NEVER
/// sent automatically: the core recognizes exactly three outcomes,
/// and the only path to sending is the reader's explicit per-message
/// consent, executed by the client — this core sends nothing itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadReceiptDecision {
    /// The sender did not request a receipt.
    NotRequested,
    /// Requested, but no explicit reader consent — refused. This is
    /// the default for every requested receipt.
    RefusedNoConsent,
    /// Requested AND the reader explicitly consented for this
    /// message; the client may now send exactly one receipt.
    AllowedByReaderConsent,
}

pub fn decide_read_receipt(requested: bool, reader_consented: bool) -> ReadReceiptDecision {
    match (requested, reader_consented) {
        (false, _) => ReadReceiptDecision::NotRequested,
        (true, false) => ReadReceiptDecision::RefusedNoConsent,
        (true, true) => ReadReceiptDecision::AllowedByReaderConsent,
    }
}


// ---------------------------------------------------------------------------
// Sending quota (M-30, core level; quirks Q-1 + Q-4)
// ---------------------------------------------------------------------------

/// Sending-quota limits, in RECIPIENTS per window (quirk Q-1: the
/// quota counts recipients, not messages — one email to 10 people
/// costs 10 sends). `None` disables that window's limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendingQuotaPolicy {
    pub hourly_recipient_limit: Option<usize>,
    pub daily_recipient_limit: Option<usize>,
}

impl SendingQuotaPolicy {
    /// The reference product's published free-tier values
    /// (spec §9 Q-1: 50/hour and 150/day). Recorded for parity
    /// accounting; a self-hosted deployment is expected to set
    /// its own generous values via the struct fields — the
    /// recipient-counting semantics are the parity requirement,
    /// not these numbers.
    pub fn reference_free() -> Self {
        SendingQuotaPolicy { hourly_recipient_limit: Some(50), daily_recipient_limit: Some(150) }
    }
}

/// Why a send was refused by the quota, when it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaRefusal {
    /// Accepting this send would exceed the hourly recipient limit.
    HourlyLimitReached,
    /// Accepting this send would exceed the daily recipient limit.
    DailyLimitReached,
}

/// The quota's verdict on one prospective send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDecision {
    Allowed,
    Refused(QuotaRefusal),
}

/// Count a message's EXTERNAL recipients across To+Cc+Bcc: every
/// recipient whose address domain is not one of `own_domains`
/// (compared case-insensitively, exact domain only — a subdomain
/// is external). Quirk Q-4: same-account internal mail counts
/// toward neither storage nor sending quota, so internal
/// recipients cost nothing here. A recipient string carrying a
/// display name (`"Bob <bob@x>"`) is read at its bracketed
/// address; a string with no `@` is counted external (it cannot
/// be proven internal).
pub fn external_recipient_count(message: &Message, own_domains: &[String]) -> usize {
    let own: Vec<String> = own_domains.iter().map(|d| d.trim().to_lowercase()).collect();
    message
        .to
        .iter()
        .chain(message.cc.iter())
        .chain(message.bcc.iter())
        .filter(|r| {
            let addr = match (r.rfind('<'), r.rfind('>')) {
                (Some(a), Some(b)) if b > a => &r[a + 1..b],
                _ => r.trim(),
            };
            match addr.rsplit_once('@') {
                Some((_, domain)) => !own.contains(&domain.trim().to_lowercase()),
                None => true,
            }
        })
        .count()
}

/// A sliding-window sending-quota tracker. Each recorded unit is
/// ONE external recipient of ONE accepted send, stamped with the
/// send time (unix seconds, caller-supplied — the house
/// convention). Windows are half-open: an event counts toward
/// the hourly window while `now - 3600 < t <= now`, and toward
/// the daily window while `now - 86400 < t <= now`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SendingQuota {
    events: Vec<i64>,
}

impl SendingQuota {
    pub fn new() -> Self {
        SendingQuota { events: Vec::new() }
    }

    /// (hourly, daily) recipient counts as of `now`.
    pub fn usage(&self, now: i64) -> (usize, usize) {
        let hourly = self.events.iter().filter(|&&t| t > now - 3_600 && t <= now).count();
        let daily = self.events.iter().filter(|&&t| t > now - 86_400 && t <= now).count();
        (hourly, daily)
    }

    /// The verdict on a prospective send of `external_recipients`
    /// recipients at `now`, without recording anything. A send
    /// is allowed only if accepting it keeps BOTH windows at or
    /// under their limits; the hourly refusal is reported first
    /// when both would trip.
    pub fn check(&self, policy: &SendingQuotaPolicy, external_recipients: usize, now: i64) -> QuotaDecision {
        let (hourly, daily) = self.usage(now);
        if let Some(limit) = policy.hourly_recipient_limit {
            if hourly + external_recipients > limit {
                return QuotaDecision::Refused(QuotaRefusal::HourlyLimitReached);
            }
        }
        if let Some(limit) = policy.daily_recipient_limit {
            if daily + external_recipients > limit {
                return QuotaDecision::Refused(QuotaRefusal::DailyLimitReached);
            }
        }
        QuotaDecision::Allowed
    }

    /// Check and, only if allowed, record a send of
    /// `external_recipients` recipients at `now`. A refused send
    /// records NOTHING — a blocked attempt never burns quota.
    /// Events older than the daily window are pruned on record.
    pub fn record_send(&mut self, policy: &SendingQuotaPolicy, external_recipients: usize, now: i64) -> QuotaDecision {
        let decision = self.check(policy, external_recipients, now);
        if decision == QuotaDecision::Allowed && external_recipients > 0 {
            self.events.retain(|&t| t > now - 86_400);
            self.events.extend(std::iter::repeat(now).take(external_recipients));
        }
        decision
    }

    /// Convenience over [`external_recipient_count`]: check +
    /// record a whole message against the sender's own domains.
    pub fn record_message(&mut self, policy: &SendingQuotaPolicy, message: &Message, own_domains: &[String], now: i64) -> QuotaDecision {
        let cost = external_recipient_count(message, own_domains);
        self.record_send(policy, cost, now)
    }
}

// ---------------------------------------------------------------------------
// Attachment limits (M-26, core level; quirk Q-2)
// ---------------------------------------------------------------------------

/// Attachment-size limits for ONE message, as policy data.
/// `None` disables that limit. The file-count cap applies to
/// OUTBOUND messages only: quirk Q-2 states the reference
/// product's 100-file figure for outgoing mail, while inbound
/// acceptance is stated as a total size (~50 MB) with no file
/// count. Totals are the sum of the attachments' declared
/// `size` fields — the same accounting [`Message::computed_size`]
/// uses — never the inline `content` bytes (which exist only on
/// the MIME import/export path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentLimits {
    pub outbound_max_files: Option<usize>,
    pub outbound_max_total_bytes: Option<u64>,
    pub inbound_max_total_bytes: Option<u64>,
}

impl AttachmentLimits {
    /// The reference product's published values (spec §9 Q-2:
    /// 25 MB total attachments per outgoing message across up
    /// to 100 files; ~50 MB accepted inbound). Recorded for
    /// parity accounting with MB = 1,000,000 bytes; the inbound
    /// figure is approximate in the source ("~50 MB") and is
    /// carried here as exactly 50,000,000 — a deployment sets
    /// its own values via the struct fields; the per-message,
    /// total-across-all-files semantics are the parity
    /// requirement, not these numbers.
    pub fn reference_proton() -> Self {
        AttachmentLimits {
            outbound_max_files: Some(100),
            outbound_max_total_bytes: Some(25_000_000),
            inbound_max_total_bytes: Some(50_000_000),
        }
    }
}

/// Which way a message is travelling, for limit selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentDirection {
    Outbound,
    Inbound,
}

/// Why an attachment set was refused, when it was. Every variant
/// carries the measured value and the limit it crossed, so a
/// client can state the refusal exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentRefusal {
    /// The message carries more files than the outbound cap.
    TooManyFiles { count: usize, limit: usize },
    /// The attachments' total size exceeds the cap for this
    /// direction.
    TotalTooLarge { direction: AttachmentDirection, total_bytes: u64, limit_bytes: u64 },
}

/// The limit verdict on one message's attachment set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentDecision {
    Accepted,
    Refused(AttachmentRefusal),
}

/// Total declared size of an attachment set (saturating sum of
/// the `size` fields).
pub fn attachment_total_bytes(attachments: &[Attachment]) -> u64 {
    attachments.iter().fold(0u64, |acc, a| acc.saturating_add(a.size))
}

/// Whether an attachment is an inline image: an `image/*` MIME
/// type. Inline images are attachments in this model and count
/// toward the same M-26 totals as file attachments — there is
/// no separate inline allowance.
pub fn is_inline_image(attachment: &Attachment) -> bool {
    attachment.mime.to_ascii_lowercase().starts_with("image/")
}

/// Validate one attachment set against `limits` for
/// `direction`. The outbound file-count refusal is reported
/// before the total-size refusal when both would trip. A set
/// exactly AT a limit is accepted (the caps are maxima).
pub fn check_attachments(attachments: &[Attachment], limits: &AttachmentLimits, direction: AttachmentDirection) -> AttachmentDecision {
    if direction == AttachmentDirection::Outbound {
        if let Some(limit) = limits.outbound_max_files {
            if attachments.len() > limit {
                return AttachmentDecision::Refused(AttachmentRefusal::TooManyFiles { count: attachments.len(), limit });
            }
        }
    }
    let total = attachment_total_bytes(attachments);
    let cap = match direction {
        AttachmentDirection::Outbound => limits.outbound_max_total_bytes,
        AttachmentDirection::Inbound => limits.inbound_max_total_bytes,
    };
    if let Some(limit) = cap {
        if total > limit {
            return AttachmentDecision::Refused(AttachmentRefusal::TotalTooLarge { direction, total_bytes: total, limit_bytes: limit });
        }
    }
    AttachmentDecision::Accepted
}

/// Convenience over [`check_attachments`] for a whole message.
pub fn check_message_attachments(message: &Message, limits: &AttachmentLimits, direction: AttachmentDirection) -> AttachmentDecision {
    check_attachments(&message.attachments, limits, direction)
}

// ---------------------------------------------------------------------------
// Retention, restore / undelete, and auto-purge (M-28, core level)
// ---------------------------------------------------------------------------

/// Auto-purge retention schedules for the Trash and Spam system
/// folders, as policy data. `None` disables auto-purge for that
/// folder. Retention is measured from the instant a message
/// ENTERED the folder (its folder-entry timestamp, supplied by
/// the caller — this core does not stamp folder entry on
/// [`Message`]), never from the message's own date: a years-old
/// message deleted today gets the full retention window.
/// The Stalwart substrate's retention/expunge execution stays
/// the substrate remainder, never claimed here; this layer is
/// the policy + decision logic a purge job and a restore action
/// consult.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub trash_retention_secs: Option<i64>,
    pub spam_retention_secs: Option<i64>,
}

impl RetentionPolicy {
    /// Deployment default: 30 days for both Trash and Spam.
    /// Carried as data — a deployment sets its own schedules via
    /// the struct fields; the per-folder, from-folder-entry
    /// semantics are the parity requirement, not these numbers.
    pub fn default_schedules() -> Self {
        RetentionPolicy { trash_retention_secs: Some(30 * 86_400), spam_retention_secs: Some(30 * 86_400) }
    }

    /// The retention window for a system folder, if that folder
    /// is purgeable at all. Only Trash and Spam ever purge.
    pub fn retention_for(&self, folder: SystemFolder) -> Option<i64> {
        match folder {
            SystemFolder::Trash => self.trash_retention_secs,
            SystemFolder::Spam => self.spam_retention_secs,
            _ => None,
        }
    }
}

/// Whether a message that entered `folder` at `entered_at` is
/// due for permanent purge at `now` under `policy`. Due exactly
/// AT the retention boundary. A folder-entry timestamp in the
/// future (clock skew) is never due, and a non-positive
/// retention disables purging for safety.
pub fn purge_due(folder: SystemFolder, entered_at: i64, now: i64, policy: &RetentionPolicy) -> bool {
    match policy.retention_for(folder) {
        Some(retention) if retention > 0 => now >= entered_at.saturating_add(retention),
        _ => false,
    }
}

/// Plan one purge sweep: the ids of exactly the due messages,
/// in input order. Each entry is a message id, the system
/// folder it currently sits in, and its folder-entry instant.
/// Messages in any other folder are never planned, however old.
pub fn plan_purge(entries: &[(MessageId, SystemFolder, i64)], now: i64, policy: &RetentionPolicy) -> Vec<MessageId> {
    entries.iter().filter(|(_, folder, entered_at)| purge_due(*folder, *entered_at, now, policy)).map(|(id, _, _)| id.clone()).collect()
}

/// Why a restore was refused, when it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreRefusal {
    /// The message is not in Trash or Spam — there is nothing
    /// to undelete.
    NotDeleted,
    /// The retention window has elapsed: the message is due
    /// for (or past) permanent purge and can no longer be
    /// restored.
    RetentionExpired { folder: SystemFolder, entered_at: i64, retention_secs: i64 },
}

/// The restore verdict for one deleted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreDecision {
    Restorable,
    Refused(RestoreRefusal),
}

/// Decide whether a message in `folder` since `entered_at` can
/// be restored (undeleted) at `now`. Restorable only from Trash
/// or Spam, and only while its retention window has not elapsed
/// — the mirror of [`purge_due`]: at the exact boundary the
/// message is purge-due and no longer restorable. Where a
/// folder's retention is disabled (`None`), a deleted message
/// stays restorable indefinitely.
pub fn decide_restore(folder: SystemFolder, entered_at: i64, now: i64, policy: &RetentionPolicy) -> RestoreDecision {
    match folder {
        SystemFolder::Trash | SystemFolder::Spam => {}
        _ => return RestoreDecision::Refused(RestoreRefusal::NotDeleted),
    }
    if purge_due(folder, entered_at, now, policy) {
        let retention_secs = policy.retention_for(folder).unwrap_or(0);
        return RestoreDecision::Refused(RestoreRefusal::RetentionExpired { folder, entered_at, retention_secs });
    }
    RestoreDecision::Restorable
}

// ---------------------------------------------------------------------------
// Plus-addressing (M-5, core level)
// ---------------------------------------------------------------------------

/// A parsed email address under plus-addressing (spec §2.1 M-5:
/// `name+tag@domain` delivers to the `name@domain` mailbox, with
/// the tag preserved for filtering/labelling). `base_local` and
/// `tag` keep the sender's case (the local part is technically
/// case-sensitive); `domain` is lowercased, matching
/// [`address_domain`]. Delivery matching is case-insensitive —
/// see [`resolve_plus_delivery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlusAddress {
    pub base_local: String,
    pub tag: Option<String>,
    pub domain: String,
}

impl PlusAddress {
    /// The canonical mailbox address: the tag stripped,
    /// `base_local@domain`.
    pub fn canonical(&self) -> String {
        format!("{}@{}", self.base_local, self.domain)
    }
}

/// Parse an address into its plus-addressing parts. The tag is
/// everything after the FIRST `+` in the local part (a tag may
/// itself contain `+`, preserved verbatim). A trailing `+` with
/// an empty tag counts as NO tag. Returns `None` for a string
/// with no `@`, an empty domain, or an empty base local part
/// (`+tag@domain` names no mailbox). A display-name wrapper
/// (`"Bob <bob+tag@x>"`) is read at its bracketed address, the
/// same convention [`external_recipient_count`] uses.
pub fn parse_plus_address(address: &str) -> Option<PlusAddress> {
    let (_, addr) = split_address_header(address);
    let (local, domain) = addr.rsplit_once('@')?;
    let domain = domain.trim().to_ascii_lowercase();
    if domain.is_empty() || local.is_empty() {
        return None;
    }
    let (base_local, tag) = match local.split_once('+') {
        Some((base, rest)) if !base.is_empty() => (base.to_string(), if rest.is_empty() { None } else { Some(rest.to_string()) }),
        Some(_) => return None, // "+tag@domain": an empty base names no mailbox
        None => (local.to_string(), None),
    };
    Some(PlusAddress { base_local, tag, domain })
}

/// The canonical (tag-stripped) form of an address, or `None`
/// when the address does not parse.
pub fn canonical_address(address: &str) -> Option<String> {
    parse_plus_address(address).map(|p| p.canonical())
}

/// Where a plus-addressed recipient delivers: the canonical
/// mailbox (in the recipient's own base-local case) plus the
/// tag it carried (`None` for an untagged recipient).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlusDelivery {
    pub mailbox: String,
    pub tag: Option<String>,
}

/// Resolve a recipient address against the known mailboxes (full
/// `base@domain` addresses): the recipient delivers iff its
/// canonical form matches a known mailbox, compared
/// case-insensitively (deployments treat the local part
/// case-insensitively, the universal practice). The tag is
/// carried through untouched so filter rules (M-8) and clients
/// can file or label on it. An unknown base, an unparseable
/// recipient, or an unparseable mailbox entry never delivers.
/// The Stalwart substrate's recipient-delimiter configuration
/// and the actual LMTP delivery stay the substrate remainder,
/// never claimed here; this layer is the parsing + resolution
/// logic a delivery path consults.
pub fn resolve_plus_delivery(recipient: &str, mailboxes: &[String]) -> Option<PlusDelivery> {
    let parsed = parse_plus_address(recipient)?;
    let canonical = parsed.canonical();
    let hit = mailboxes.iter().any(|m| canonical_address(m).map_or(false, |c| c.eq_ignore_ascii_case(&canonical)));
    if hit { Some(PlusDelivery { mailbox: canonical, tag: parsed.tag }) } else { None }
}

/// Whether two addresses deliver to the same mailbox under
/// plus-addressing: equal canonical forms, compared
/// case-insensitively. Unparseable addresses are never
/// equivalent, not even to themselves.
pub fn same_mailbox(a: &str, b: &str) -> bool {
    match (canonical_address(a), canonical_address(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Signatures + per-address display names (M-25, core level)
// ---------------------------------------------------------------------------

/// One stored signature for one identity (spec §2.1 M-25:
/// signatures per identity, display name per address).
/// `identity` is the full address the signature belongs to; a
/// signature is never usable by another identity (see
/// [`select_signature`]). `plain` is the text form; `html` is
/// the optional rich form a client inserts into an HTML body.
/// Both forms are the owner's own text, carried verbatim — the
/// core adds only the standard `-- ` delimiter on application
/// (see [`apply_signature_plain`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    pub identity: String,
    pub name: String,
    pub plain: String,
    pub html: Option<String>,
    pub is_default: bool,
}

/// Why a signature record or a sender header was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureError {
    /// The signature names no identity address.
    EmptyIdentity,
    /// Neither the plain form nor the HTML form carries text.
    EmptyContent,
    /// A display name carried CR/LF: a header-injection attempt
    /// is refused typed, never sanitized into a different name.
    HeaderInjection,
}

/// Validate a signature record before it is stored: it must
/// belong to a named identity and carry text in at least one
/// form (a whitespace-only plain form with no HTML form is
/// empty; an HTML-only signature is legitimate).
pub fn validate_signature(sig: &Signature) -> std::result::Result<(), SignatureError> {
    if sig.identity.trim().is_empty() {
        return Err(SignatureError::EmptyIdentity);
    }
    let plain_empty = sig.plain.trim().is_empty();
    let html_empty = sig.html.as_deref().map_or(true, |h| h.trim().is_empty());
    if plain_empty && html_empty {
        return Err(SignatureError::EmptyContent);
    }
    Ok(())
}

/// Resolve which signature a compose under `identity` uses: an
/// explicitly requested signature wins, else the identity's
/// default, else none. Ownership is absolute — a requested id
/// belonging to a DIFFERENT identity is ignored (the identity's
/// own default applies), never returned; an identity with no
/// signatures gets `None`, never a neighbour's default.
/// Identity matching is case-insensitive, the same convention
/// as [`resolve_plus_delivery`].
pub fn select_signature<'a>(signatures: &'a [Signature], identity: &str, requested_id: Option<&str>) -> Option<&'a Signature> {
    let owned = |s: &&Signature| s.identity.trim().eq_ignore_ascii_case(identity.trim());
    if let Some(id) = requested_id {
        if let Some(hit) = signatures.iter().filter(owned).find(|s| s.id == id) {
            return Some(hit);
        }
    }
    signatures.iter().filter(owned).find(|s| s.is_default)
}

/// The standard signature delimiter line (RFC 3676 §4.3: a line
/// containing exactly `-- ` introduces the signature block).
pub const SIGNATURE_DELIMITER: &str = "-- ";

/// Append a signature to a plain-text body under the standard
/// delimiter. Idempotent: a body that already ends with this
/// signature's applied form is returned unchanged, so re-editing
/// or re-sending a draft never stacks duplicates. An empty
/// plain form appends nothing.
pub fn apply_signature_plain(body: &str, sig: &Signature) -> String {
    let plain = sig.plain.trim_end();
    if plain.is_empty() {
        return body.to_string();
    }
    let applied = format!("{SIGNATURE_DELIMITER}\n{plain}");
    let trimmed = body.trim_end_matches(['\n', '\r']);
    if trimmed.ends_with(&applied) {
        return body.to_string();
    }
    if trimmed.trim().is_empty() {
        return applied;
    }
    format!("{trimmed}\n\n{applied}")
}

/// Remove a signature previously added by
/// [`apply_signature_plain`]: a body consisting of only the
/// signature becomes empty; a body ending in the applied form
/// loses exactly that suffix. Anything else is returned
/// unchanged. Composers use this when the sender identity
/// switches, so the old identity's signature is REPLACED by the
/// new one instead of stacking beneath it.
pub fn strip_signature_plain(body: &str, sig: &Signature) -> String {
    let plain = sig.plain.trim_end();
    if plain.is_empty() {
        return body.to_string();
    }
    let applied = format!("{SIGNATURE_DELIMITER}\n{plain}");
    let trimmed = body.trim_end_matches(['\n', '\r']);
    if trimmed == applied {
        return String::new();
    }
    match trimmed.strip_suffix(&format!("\n\n{applied}")) {
        Some(prefix) => prefix.to_string(),
        None => body.to_string(),
    }
}

/// Insert a signature's HTML form into an HTML body: before the
/// closing `</body>` when one is present, appended otherwise.
/// Returns `None` when the signature has no (non-empty) HTML
/// form — a plain-only signature never fabricates markup. A
/// body already containing the form is returned unchanged.
pub fn apply_signature_html(body_html: &str, sig: &Signature) -> Option<String> {
    let html = sig.html.as_deref().filter(|h| !h.trim().is_empty())?;
    if body_html.contains(html) {
        return Some(body_html.to_string());
    }
    let lower = body_html.to_ascii_lowercase();
    match lower.find("</body>") {
        Some(pos) => Some(format!("{}{}{}", &body_html[..pos], html, &body_html[pos..])),
        None => Some(format!("{body_html}{html}")),
    }
}

/// Render the `From` header value for an address with its
/// per-address display name: `"Name" <address>` with the name
/// quoted and its quotes/backslashes escaped, or the bare
/// address when no name is set. A display name containing CR
/// or LF is a header-injection attempt and is refused typed
/// ([`SignatureError::HeaderInjection`]), never folded or
/// silently stripped.
pub fn format_sender(address: &str, display_name: Option<&str>) -> std::result::Result<String, SignatureError> {
    let address = address.trim();
    let name = match display_name {
        Some(n) if !n.trim().is_empty() => n.trim(),
        _ => return Ok(address.to_string()),
    };
    if name.contains('\r') || name.contains('\n') {
        return Err(SignatureError::HeaderInjection);
    }
    let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\" <{address}>"))
}

// ---------------------------------------------------------------------------
// Vacation responder (M-9, core level)
// ---------------------------------------------------------------------------

/// The default minimum interval between two vacation replies to
/// the same sender, in days. Carried as data: the Sieve
/// `vacation` extension's `:days` is deployment configuration,
/// and 7 days is the common default. A deployment sets its own
/// value on [`VacationConfig`].
pub const DEFAULT_VACATION_INTERVAL_DAYS: u64 = 7;

/// The account-global vacation responder configuration (spec
/// §2.1 M-9: auto-reply / vacation responder). Parity is GLOBAL
/// per the spec — the reference product's responder is
/// account-global and per-address responders are a known
/// reference limitation, so this record deliberately has no
/// per-address form. `subject` is the reply subject when set;
/// when `None`, [`vacation_reply_subject`] derives a `Re:` form
/// from the incoming subject. `interval_days` is the minimum
/// interval between replies to the same sender (the Sieve
/// `:days` semantic). `starts_at` / `ends_at` are optional
/// unix-second activation bounds: the window is
/// `starts_at <= now < ends_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacationConfig {
    pub enabled: bool,
    pub subject: Option<String>,
    pub body: String,
    pub interval_days: u64,
    pub starts_at: Option<i64>,
    pub ends_at: Option<i64>,
}

impl VacationConfig {
    /// An enabled responder with the default interval and no
    /// activation window.
    pub fn new(body: impl Into<String>) -> Self {
        VacationConfig {
            enabled: true,
            subject: None,
            body: body.into(),
            interval_days: DEFAULT_VACATION_INTERVAL_DAYS,
            starts_at: None,
            ends_at: None,
        }
    }
}

/// Why a vacation configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VacationError {
    /// The reply body carries no text.
    EmptyBody,
    /// A zero-day interval would reply to every message from a
    /// sender — the exact mail-loop shape the interval exists
    /// to prevent — so it is refused, never clamped.
    ZeroInterval,
}

/// Validate a vacation configuration before it is stored: the
/// body must carry text and the interval must be at least one
/// day. Validation applies whether or not the responder is
/// currently enabled, so enabling a stored configuration never
/// activates a broken one.
pub fn validate_vacation(cfg: &VacationConfig) -> std::result::Result<(), VacationError> {
    if cfg.body.trim().is_empty() {
        return Err(VacationError::EmptyBody);
    }
    if cfg.interval_days == 0 {
        return Err(VacationError::ZeroInterval);
    }
    Ok(())
}

/// The facts about one incoming message that the vacation
/// decision consults. Header values are carried verbatim as
/// reported by the receiving layer; the decision interprets
/// them, it never rewrites them. `has_list_id` is the presence
/// of a `List-Id` header (mailing-list traffic never receives
/// vacation replies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacationTrigger {
    pub sender: String,
    pub auto_submitted: Option<String>,
    pub precedence: Option<String>,
    pub has_list_id: bool,
}

/// Why the vacation responder stays silent for one message.
/// Every variant is a deliberate silence: a vacation reply to
/// the wrong message is a mail loop or a leak of the account
/// holder's absence to a list, so the guards are enumerated,
/// never a single opaque refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VacationSkip {
    /// The responder is disabled.
    Disabled,
    /// The activation window has not opened yet.
    NotYetActive,
    /// The activation window has closed.
    Expired,
    /// The sender is empty or not a parseable address: there
    /// is nobody to reply to.
    EmptySender,
    /// The sender is one of the account's own addresses
    /// (plus-addressed forms included, via [`same_mailbox`]):
    /// the responder never answers itself.
    OwnAddress,
    /// `Auto-Submitted` is present with any value other than
    /// `no`: automated mail never receives vacation replies.
    AutoSubmitted,
    /// `Precedence: bulk` / `junk` / `list`: bulk senders
    /// never receive vacation replies.
    BulkOrListPrecedence,
    /// The message carries a `List-Id`: mailing-list posts
    /// never receive vacation replies.
    MailingList,
    /// This sender already received a reply inside the
    /// configured interval.
    RecentlySent,
}

/// The vacation decision for one incoming message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VacationDecision {
    Reply,
    Skip(VacationSkip),
}

/// Decide whether the vacation responder replies to one
/// incoming message. Pure and deterministic: the caller
/// supplies the configuration, the account's own address, the
/// message facts, the reply history as `(sender, unix seconds)`
/// pairs, and `now`. Guard order is fixed — enablement, then
/// the activation window, then sender sanity, then the
/// loop-prevention guards, then the per-sender interval — so
/// the reported skip reason is stable. The interval is
/// measured per sender under [`same_mailbox`] equivalence
/// (plus-addressed forms of a sender share one interval); a
/// sender is due again exactly AT the interval boundary, and
/// a history timestamp in the future suppresses (it is inside
/// any interval) rather than being trusted as long ago. This
/// layer decides only: Sieve script generation and delivery
/// are the Stalwart substrate's, never performed here.
pub fn decide_vacation(
    cfg: &VacationConfig,
    account_address: &str,
    trigger: &VacationTrigger,
    history: &[(String, i64)],
    now: i64,
) -> VacationDecision {
    if !cfg.enabled {
        return VacationDecision::Skip(VacationSkip::Disabled);
    }
    if let Some(start) = cfg.starts_at {
        if now < start {
            return VacationDecision::Skip(VacationSkip::NotYetActive);
        }
    }
    if let Some(end) = cfg.ends_at {
        if now >= end {
            return VacationDecision::Skip(VacationSkip::Expired);
        }
    }
    let sender = trigger.sender.trim();
    if sender.is_empty() || parse_plus_address(sender).is_none() {
        return VacationDecision::Skip(VacationSkip::EmptySender);
    }
    if same_mailbox(sender, account_address) {
        return VacationDecision::Skip(VacationSkip::OwnAddress);
    }
    if let Some(auto) = trigger.auto_submitted.as_deref() {
        if !auto.trim().eq_ignore_ascii_case("no") {
            return VacationDecision::Skip(VacationSkip::AutoSubmitted);
        }
    }
    if let Some(prec) = trigger.precedence.as_deref() {
        let prec = prec.trim().to_ascii_lowercase();
        if prec == "bulk" || prec == "junk" || prec == "list" {
            return VacationDecision::Skip(VacationSkip::BulkOrListPrecedence);
        }
    }
    if trigger.has_list_id {
        return VacationDecision::Skip(VacationSkip::MailingList);
    }
    let interval_secs = (cfg.interval_days as i64).saturating_mul(86_400);
    let recently = history
        .iter()
        .filter(|(who, _)| same_mailbox(who, sender))
        .any(|(_, at)| now.saturating_sub(*at) < interval_secs);
    if recently {
        return VacationDecision::Skip(VacationSkip::RecentlySent);
    }
    VacationDecision::Reply
}

/// Render the subject of a vacation reply: the configured
/// subject verbatim when one is set (non-empty), otherwise a
/// `Re:` form of the incoming subject — never doubled when the
/// incoming subject already carries the prefix, and
/// `Re: (no subject)` when it carries none.
pub fn vacation_reply_subject(cfg: &VacationConfig, original_subject: &str) -> String {
    if let Some(subject) = cfg.subject.as_deref() {
        if !subject.trim().is_empty() {
            return subject.to_string();
        }
    }
    let original = original_subject.trim();
    if original.is_empty() {
        return "Re: (no subject)".to_string();
    }
    if original.get(..3).map_or(false, |head| head.eq_ignore_ascii_case("re:")) {
        return original.to_string();
    }
    format!("Re: {original}")
}

// ---------------------------------------------------------------------------
// Contact groups as recipient lists + address autocomplete (M-24, core level)
// ---------------------------------------------------------------------------

/// One address-book contact (spec §2.1 M-24). `email` is the
/// address used when the contact is a recipient; `name` is the
/// display name autocomplete matches first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactEntry {
    pub name: String,
    pub email: String,
}

/// A named contact group used as a recipient list (spec §2.1
/// M-24). `members` are addresses or the names of other groups;
/// a member token without `@` is read as a group name, a token
/// with `@` as an address — the same distinction
/// [`expand_recipients`] applies at the top level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactGroup {
    pub name: String,
    pub members: Vec<String>,
}

/// Why recipient expansion was refused. Every variant is typed
/// so a composer can name the exact problem; an unknown or
/// malformed recipient is never silently dropped, because a
/// dropped recipient is a message that silently never arrives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecipientError {
    /// A bare token (no `@`) names no known group.
    UnknownGroup(String),
    /// A group exists but carries no members.
    EmptyGroup(String),
    /// A token with `@` is not a parseable address.
    InvalidAddress(String),
    /// Group expansion looped back on itself; the cycle path
    /// (group names in visit order, the repeated name last).
    GroupCycle(Vec<String>),
}

fn find_group<'a>(groups: &'a [ContactGroup], name: &str) -> Option<&'a ContactGroup> {
    groups
        .iter()
        .find(|g| g.name.trim().eq_ignore_ascii_case(name.trim()))
}

fn expand_token(
    token: &str,
    groups: &[ContactGroup],
    stack: &mut Vec<String>,
    out: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
) -> std::result::Result<(), RecipientError> {
    let token = token.trim();
    if token.contains('@') {
        if parse_plus_address(token).is_none() {
            return Err(RecipientError::InvalidAddress(token.to_string()));
        }
        let key = token.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(token.to_string());
        }
        return Ok(());
    }
    let group = find_group(groups, token)
        .ok_or_else(|| RecipientError::UnknownGroup(token.to_string()))?;
    if group.members.is_empty() {
        return Err(RecipientError::EmptyGroup(group.name.clone()));
    }
    if stack.iter().any(|n| n.eq_ignore_ascii_case(&group.name)) {
        let mut cycle = stack.clone();
        cycle.push(group.name.clone());
        return Err(RecipientError::GroupCycle(cycle));
    }
    stack.push(group.name.clone());
    for member in &group.members {
        expand_token(member, groups, stack, out, seen)?;
    }
    stack.pop();
    Ok(())
}

/// Expand a recipient list into plain addresses (spec §2.1
/// M-24: contact groups used as recipient lists). Each token is
/// either an address (carried through after a parse check) or a
/// group name (expanded recursively). Expansion de-duplicates
/// addresses case-insensitively, preserving first-occurrence
/// order and spelling. Pure: the contacts store (Stalwart
/// JMAP/CardDAV) supplies the groups; this layer only resolves.
pub fn expand_recipients(
    recipients: &[String],
    groups: &[ContactGroup],
) -> std::result::Result<Vec<String>, RecipientError> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for token in recipients {
        let mut stack = Vec::new();
        expand_token(token, groups, &mut stack, &mut out, &mut seen)?;
    }
    Ok(out)
}

/// One autocomplete suggestion: a contact (with its address) or
/// a group (address `None`; choosing it expands via
/// [`expand_recipients`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutocompleteSuggestion {
    pub label: String,
    pub address: Option<String>,
    pub is_group: bool,
}

/// Rank address-book suggestions for a composer query (spec
/// §2.1 M-24: address auto-complete from contacts). Matching is
/// case-insensitive. Rank order: contact-name prefix, then
/// address prefix, then name substring, then address substring;
/// groups match on name only and rank with name matches.
/// Within a rank, label order is stable (case-insensitive
/// alphabetical). An empty or whitespace query yields NOTHING —
/// autocomplete never dumps the whole address book unqueried —
/// and `limit == 0` yields nothing; otherwise at most `limit`
/// suggestions are returned.
pub fn autocomplete_contacts(
    query: &str,
    contacts: &[ContactEntry],
    groups: &[ContactGroup],
    limit: usize,
) -> Vec<AutocompleteSuggestion> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(u8, String, AutocompleteSuggestion)> = Vec::new();
    for c in contacts {
        let name = c.name.to_ascii_lowercase();
        let email = c.email.to_ascii_lowercase();
        let rank = if name.starts_with(&q) {
            0
        } else if email.starts_with(&q) {
            1
        } else if name.contains(&q) {
            2
        } else if email.contains(&q) {
            3
        } else {
            continue;
        };
        ranked.push((
            rank,
            c.name.to_ascii_lowercase(),
            AutocompleteSuggestion {
                label: c.name.clone(),
                address: Some(c.email.clone()),
                is_group: false,
            },
        ));
    }
    for g in groups {
        let name = g.name.to_ascii_lowercase();
        let rank = if name.starts_with(&q) {
            0
        } else if name.contains(&q) {
            2
        } else {
            continue;
        };
        ranked.push((
            rank,
            g.name.to_ascii_lowercase(),
            AutocompleteSuggestion {
                label: g.name.clone(),
                address: None,
                is_group: true,
            },
        ));
    }
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(limit);
    ranked.into_iter().map(|(_, _, s)| s).collect()
}

// ---------------------------------------------------------------------------
// Catch-all address per domain (M-7, core level; M-6 / Q-8 interplay)
// ---------------------------------------------------------------------------

/// The catch-all configuration for ONE custom domain (spec
/// §2.1 M-7: a catch-all address per domain; M-6 carries the
/// multi-domain plane this is configured on). `domain` is the
/// bare domain (`example.com`, no `@`). `catch_all_mailbox` is
/// the full address that receives mail for otherwise-unknown
/// local parts on the domain, or `None` when catch-all is OFF
/// for the domain — off is a real state, never an implicit
/// fallback to some default mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCatchAll {
    pub domain: String,
    pub catch_all_mailbox: Option<String>,
}

/// Why a [`DomainCatchAll`] configuration was refused. Every
/// variant is typed so an admin surface can name the exact
/// problem; a misconfigured catch-all is never silently
/// accepted, because a wrong catch-all quietly reroutes other
/// people's mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CatchAllError {
    /// The domain is empty or all whitespace.
    EmptyDomain,
    /// The domain is not a bare dotted domain (it carries an
    /// `@`, whitespace, an empty label, or no dot at all).
    InvalidDomain(String),
    /// The catch-all address does not parse as an address.
    InvalidCatchAllAddress(String),
    /// The catch-all address lives on a different domain than
    /// the one being configured — a catch-all for a domain is
    /// a mailbox ON that domain.
    CatchAllDomainMismatch { domain: String, catch_all_domain: String },
}

/// Validate one domain's catch-all configuration. A disabled
/// catch-all (`None`) is always valid. An enabled one must
/// parse and must live on the configured domain itself.
pub fn validate_catch_all(cfg: &DomainCatchAll) -> std::result::Result<(), CatchAllError> {
    let domain = cfg.domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        return Err(CatchAllError::EmptyDomain);
    }
    let labels_ok = domain.contains('.')
        && !domain.contains('@')
        && !domain.chars().any(|c| c.is_whitespace())
        && domain.split('.').all(|label| !label.is_empty());
    if !labels_ok {
        return Err(CatchAllError::InvalidDomain(cfg.domain.clone()));
    }
    if let Some(target) = &cfg.catch_all_mailbox {
        let parsed = parse_plus_address(target)
            .ok_or_else(|| CatchAllError::InvalidCatchAllAddress(target.clone()))?;
        if !parsed.domain.eq_ignore_ascii_case(&domain) {
            return Err(CatchAllError::CatchAllDomainMismatch {
                domain,
                catch_all_domain: parsed.domain,
            });
        }
    }
    Ok(())
}

/// Where an inbound recipient resolves under catch-all routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CatchAllDelivery {
    /// The recipient names a known mailbox (under
    /// plus-addressing, M-5): it delivers there directly and
    /// catch-all never engages.
    Direct { mailbox: String, tag: Option<String> },
    /// The recipient names NO known mailbox, but its domain
    /// has catch-all enabled: it delivers to the domain's
    /// catch-all mailbox. This is exactly quirk Q-8 — with
    /// catch-all on, mail to a deleted or never-existent local
    /// part still lands in the catch-all mailbox; deleting an
    /// address does not stop its mail. `original_recipient` is
    /// the recipient as addressed (tag preserved), so the
    /// catch-all reader can see who it was sent to.
    CatchAll { mailbox: String, original_recipient: String, tag: Option<String> },
    /// No known mailbox and no usable catch-all: the recipient
    /// does not deliver. Nothing is ever rerouted to a mailbox
    /// that was not configured for it.
    Undeliverable,
}

/// Resolve an inbound recipient against the known mailboxes
/// and the per-domain catch-all configurations (spec §2.1
/// M-7). Order is absolute: a direct mailbox match (M-5
/// canonical, case-insensitive) always wins; catch-all engages
/// only for a parseable recipient whose domain has a catch-all
/// configuration that is enabled AND whose catch-all mailbox
/// is itself a known mailbox. A subdomain never inherits its
/// parent domain's catch-all, and one domain's catch-all never
/// catches another domain's mail. An unparseable recipient
/// never delivers. The Stalwart substrate's catch-all routing
/// rules and the actual LMTP delivery stay the substrate
/// remainder, never claimed here; this layer is the resolution
/// logic a delivery path consults.
pub fn resolve_catch_all_delivery(
    recipient: &str,
    mailboxes: &[String],
    configs: &[DomainCatchAll],
) -> CatchAllDelivery {
    if let Some(direct) = resolve_plus_delivery(recipient, mailboxes) {
        return CatchAllDelivery::Direct { mailbox: direct.mailbox, tag: direct.tag };
    }
    let parsed = match parse_plus_address(recipient) {
        Some(p) => p,
        None => return CatchAllDelivery::Undeliverable,
    };
    let cfg = configs
        .iter()
        .find(|c| c.domain.trim().eq_ignore_ascii_case(&parsed.domain));
    let target = match cfg.and_then(|c| c.catch_all_mailbox.as_ref()) {
        Some(t) => t,
        None => return CatchAllDelivery::Undeliverable,
    };
    // The catch-all mailbox must itself be a known mailbox,
    // resolved under the same canonical rules; a configuration
    // pointing at a nonexistent mailbox delivers nowhere
    // rather than inventing a destination.
    let mailbox = match resolve_plus_delivery(target, mailboxes) {
        Some(d) => d.mailbox,
        None => return CatchAllDelivery::Undeliverable,
    };
    let original_recipient = match &parsed.tag {
        Some(tag) => format!("{}+{}@{}", parsed.base_local, tag, parsed.domain),
        None => parsed.canonical(),
    };
    CatchAllDelivery::CatchAll { mailbox, original_recipient, tag: parsed.tag }
}


// ---------------------------------------------------------------------------
// Custom domains — multi-domain plane (M-6, core level)
// ---------------------------------------------------------------------------

/// One custom domain on an account/deployment (spec §2.1 M-6:
/// custom domains, multiple, with per-domain catch-all — the
/// catch-all itself is M-7, carried here as configuration).
/// `domain` is the bare domain, compared case-insensitively
/// and stored as given. `enabled=false` is a real state: a
/// disabled domain routes nothing and discovers nothing.
/// At most one domain in a set may be `is_primary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDomain {
    pub domain: String,
    pub enabled: bool,
    pub is_primary: bool,
    pub catch_all_mailbox: Option<String>,
}

/// Why a custom-domain set was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustomDomainError {
    EmptyDomain,
    InvalidDomain(String),
    DuplicateDomain(String),
    MultiplePrimaries,
    InvalidCatchAllAddress(String),
    CatchAllDomainMismatch { domain: String, catch_all_domain: String },
}

/// Normalised (trimmed, lowercased) domain form for comparison.
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().to_ascii_lowercase()
}

/// Validate a whole custom-domain set: every domain must be a
/// bare dotted domain, duplicates (case-insensitive) are
/// refused, at most one primary is allowed, and any enabled
/// catch-all must parse and live on its own domain (the M-7
/// rule, reused — never re-implemented differently here).
pub fn validate_custom_domains(domains: &[CustomDomain]) -> std::result::Result<(), CustomDomainError> {
    let mut seen: Vec<String> = Vec::new();
    let mut primaries = 0usize;
    for d in domains {
        let norm = normalize_domain(&d.domain);
        if norm.is_empty() {
            return Err(CustomDomainError::EmptyDomain);
        }
        let labels_ok = norm.contains('.')
            && !norm.contains('@')
            && !norm.chars().any(|c| c.is_whitespace())
            && norm.split('.').all(|label| !label.is_empty());
        if !labels_ok {
            return Err(CustomDomainError::InvalidDomain(d.domain.clone()));
        }
        if seen.contains(&norm) {
            return Err(CustomDomainError::DuplicateDomain(norm));
        }
        seen.push(norm.clone());
        if d.is_primary {
            primaries += 1;
        }
        if let Some(target) = &d.catch_all_mailbox {
            let parsed = parse_plus_address(target)
                .ok_or_else(|| CustomDomainError::InvalidCatchAllAddress(target.clone()))?;
            if !parsed.domain.eq_ignore_ascii_case(&norm) {
                return Err(CustomDomainError::CatchAllDomainMismatch {
                    domain: norm,
                    catch_all_domain: parsed.domain,
                });
            }
        }
    }
    if primaries > 1 {
        return Err(CustomDomainError::MultiplePrimaries);
    }
    Ok(())
}

/// The enabled custom domain that exactly matches `domain`
/// (case-insensitive). Subdomains never inherit a parent
/// domain's configuration, and disabled domains never match.
pub fn find_custom_domain<'a>(domain: &str, domains: &'a [CustomDomain]) -> Option<&'a CustomDomain> {
    let norm = normalize_domain(domain);
    domains.iter().find(|d| d.enabled && normalize_domain(&d.domain) == norm)
}

/// Whether an address belongs to an enabled custom domain.
/// Unparseable addresses belong to no domain.
pub fn address_on_custom_domain(address: &str, domains: &[CustomDomain]) -> bool {
    match parse_plus_address(address) {
        Some(p) => find_custom_domain(&p.domain, domains).is_some(),
        None => false,
    }
}

/// The primary domain in a set, if one is designated and enabled.
pub fn primary_custom_domain(domains: &[CustomDomain]) -> Option<&CustomDomain> {
    domains.iter().find(|d| d.enabled && d.is_primary)
}

/// Derive the M-7 catch-all configurations from a custom-domain
/// set: only enabled domains contribute, each with its own
/// catch-all (possibly disabled). This is the bridge a delivery
/// path uses so M-6 configuration and M-7 resolution can never
/// drift apart.
pub fn catch_all_configs(domains: &[CustomDomain]) -> Vec<DomainCatchAll> {
    domains
        .iter()
        .filter(|d| d.enabled)
        .map(|d| DomainCatchAll {
            domain: normalize_domain(&d.domain),
            catch_all_mailbox: d.catch_all_mailbox.clone(),
        })
        .collect()
}


// ---------------------------------------------------------------------------
// Filters / rules (M-8, core level)
// ---------------------------------------------------------------------------

/// One condition of a [`FilterRule`] (spec M-8: match on
/// sender / subject / body / attachment, plus recipient).
/// Text matching is case-insensitive substring unless the
/// variant says `Is` (case-insensitive exact, after trim).
/// Address conditions read display-name forms at the
/// bracketed address, as elsewhere in this crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum FilterCondition {
    FromContains(String),
    FromIs(String),
    RecipientContains(String),
    SubjectContains(String),
    SubjectIs(String),
    BodyContains(String),
    HasAttachment(bool),
    AttachmentNameContains(String),
    AttachmentMimeIs(String),
}

/// One action of a [`FilterRule`] (spec M-8: file into
/// folder, label, forward, delete, mark).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum FilterAction {
    MoveToFolder(FolderId),
    ApplyLabel(LabelId),
    MarkRead,
    MarkStarred,
    ForwardTo(String),
    Delete,
}

/// How a rule's conditions combine: `true` = ALL must hold
/// (AND, the Sieve `allof` shape), `false` = ANY (Sieve `anyof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_all: bool,
    pub conditions: Vec<FilterCondition>,
    pub actions: Vec<FilterAction>,
    /// When true, no later rule is evaluated after this rule matches.
    pub stop_processing: bool,
}

/// Why a filter rule was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterError {
    EmptyId,
    EmptyName,
    NoConditions,
    NoActions,
    EmptyPattern,
    InvalidForwardAddress(String),
}

/// Validate one rule: id and name present, at least one
/// condition and one action, no empty text pattern, and every
/// forward target parses as an address (the M-5 parser).
pub fn validate_filter_rule(rule: &FilterRule) -> std::result::Result<(), FilterError> {
    if rule.id.trim().is_empty() {
        return Err(FilterError::EmptyId);
    }
    if rule.name.trim().is_empty() {
        return Err(FilterError::EmptyName);
    }
    if rule.conditions.is_empty() {
        return Err(FilterError::NoConditions);
    }
    if rule.actions.is_empty() {
        return Err(FilterError::NoActions);
    }
    for c in &rule.conditions {
        let pat = match c {
            FilterCondition::FromContains(s)
            | FilterCondition::FromIs(s)
            | FilterCondition::RecipientContains(s)
            | FilterCondition::SubjectContains(s)
            | FilterCondition::SubjectIs(s)
            | FilterCondition::BodyContains(s)
            | FilterCondition::AttachmentNameContains(s)
            | FilterCondition::AttachmentMimeIs(s) => Some(s.as_str()),
            FilterCondition::HasAttachment(_) => None,
        };
        if let Some(s) = pat {
            if s.trim().is_empty() {
                return Err(FilterError::EmptyPattern);
            }
        }
    }
    for a in &rule.actions {
        if let FilterAction::ForwardTo(addr) = a {
            if parse_plus_address(addr).is_none() {
                return Err(FilterError::InvalidForwardAddress(addr.clone()));
            }
        }
    }
    Ok(())
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

fn address_text(raw: &str) -> String {
    // Display-name forms are read at the bracketed address.
    if let (Some(l), Some(r)) = (raw.find('<'), raw.rfind('>')) {
        if l < r {
            return raw[l + 1..r].trim().to_string();
        }
    }
    raw.trim().to_string()
}

fn condition_matches(c: &FilterCondition, m: &Message) -> bool {
    match c {
        FilterCondition::FromContains(p) => contains_ci(&address_text(&m.from), p),
        FilterCondition::FromIs(p) => address_text(&m.from).eq_ignore_ascii_case(p.trim()),
        FilterCondition::RecipientContains(p) => m
            .to
            .iter()
            .chain(&m.cc)
            .chain(&m.bcc)
            .any(|a| contains_ci(&address_text(a), p)),
        FilterCondition::SubjectContains(p) => contains_ci(&m.subject, p),
        FilterCondition::SubjectIs(p) => m.subject.trim().eq_ignore_ascii_case(p.trim()),
        FilterCondition::BodyContains(p) => {
            contains_ci(&m.body_text, p)
                || m.body_html.as_deref().map_or(false, |h| contains_ci(h, p))
        }
        FilterCondition::HasAttachment(want) => (!m.attachments.is_empty()) == *want,
        FilterCondition::AttachmentNameContains(p) => {
            m.attachments.iter().any(|a| contains_ci(&a.name, p))
        }
        FilterCondition::AttachmentMimeIs(p) => {
            m.attachments.iter().any(|a| a.mime.eq_ignore_ascii_case(p.trim()))
        }
    }
}

/// Whether `rule` matches `message`. A disabled rule never
/// matches; a rule with no conditions never matches (validation
/// refuses that shape, and matching stays safe on it).
pub fn filter_matches(rule: &FilterRule, message: &Message) -> bool {
    if !rule.enabled || rule.conditions.is_empty() {
        return false;
    }
    if rule.match_all {
        rule.conditions.iter().all(|c| condition_matches(c, message))
    } else {
        rule.conditions.iter().any(|c| condition_matches(c, message))
    }
}

/// The combined effect of every matching rule, in rule order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOutcome {
    /// Ids of the rules that matched, in evaluation order.
    pub matched_rule_ids: Vec<String>,
    /// Final folder if any matching rule moved the message
    /// (the LAST move wins, as in Sieve fileinto sequencing).
    pub move_to_folder: Option<FolderId>,
    /// Labels to apply, de-duplicated in first-seen order.
    pub label_ids: Vec<LabelId>,
    pub mark_read: bool,
    pub mark_starred: bool,
    /// Forward targets, validated by the caller via
    /// [`validate_filter_rule`], de-duplicated case-insensitively.
    pub forward_to: Vec<String>,
    /// A matching Delete action. Deletion is reported, never
    /// hidden inside a move: callers route it to Trash.
    pub delete: bool,
    /// True when a matching rule had `stop_processing` set.
    pub stopped: bool,
}

/// Evaluate `rules` against `message` in slice order. Disabled
/// and non-matching rules contribute nothing. Evaluation stops
/// after the first matching rule with `stop_processing`.
pub fn evaluate_filters(message: &Message, rules: &[FilterRule]) -> FilterOutcome {
    let mut out = FilterOutcome::default();
    for rule in rules {
        if !filter_matches(rule, message) {
            continue;
        }
        out.matched_rule_ids.push(rule.id.clone());
        for a in &rule.actions {
            match a {
                FilterAction::MoveToFolder(f) => out.move_to_folder = Some(f.clone()),
                FilterAction::ApplyLabel(l) => {
                    if !out.label_ids.contains(l) {
                        out.label_ids.push(l.clone());
                    }
                }
                FilterAction::MarkRead => out.mark_read = true,
                FilterAction::MarkStarred => out.mark_starred = true,
                FilterAction::ForwardTo(addr) => {
                    if !out.forward_to.iter().any(|x| x.eq_ignore_ascii_case(addr)) {
                        out.forward_to.push(addr.clone());
                    }
                }
                FilterAction::Delete => out.delete = true,
            }
        }
        if rule.stop_processing {
            out.stopped = true;
            break;
        }
    }
    out
}


// ---------------------------------------------------------------------------
// M-18 — sender authentication: DMARC policy + SPF/DKIM alignment (core)
// ---------------------------------------------------------------------------

/// The result of an SPF evaluation, as reported by the MTA
/// (spec M-18). The core never evaluates SPF itself: DNS and
/// the SPF machinery are the Stalwart substrate's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpfResult {
    None,
    Neutral,
    Pass,
    Fail,
    SoftFail,
    TempError,
    PermError,
}

/// The result of verifying one DKIM signature, as reported
/// by the MTA (spec M-18). Signature cryptography is the
/// substrate's job; the core consumes the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DkimResult {
    None,
    Pass,
    Fail,
    TempError,
    PermError,
}

/// DMARC identifier-alignment mode: `r` (relaxed, the RFC
/// default) or `s` (strict).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlignmentMode {
    #[default]
    Relaxed,
    Strict,
}

/// A DMARC disposition policy (`p=` / `sp=` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

/// A parsed DMARC record for one domain (spec M-18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcRecord {
    /// The domain the record was published at (`_dmarc.<domain>`),
    /// normalized lower-case.
    pub domain: String,
    /// Policy for the domain itself (`p=`, required).
    pub policy: DmarcPolicy,
    /// Policy for subdomains (`sp=`; defaults to `policy`).
    pub subdomain_policy: DmarcPolicy,
    /// Percentage of failing mail the policy applies to
    /// (`pct=`, 0..=100; defaults to 100).
    pub pct: u8,
    /// DKIM alignment mode (`adkim=`; defaults to relaxed).
    pub adkim: AlignmentMode,
    /// SPF alignment mode (`aspf=`; defaults to relaxed).
    pub aspf: AlignmentMode,
}

/// Why a DMARC record was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DmarcError {
    EmptyDomain,
    MissingVersion,
    MissingPolicy,
    UnknownPolicy(String),
    InvalidPct(String),
    InvalidAlignment(String),
}

fn parse_policy(v: &str) -> std::result::Result<DmarcPolicy, DmarcError> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Ok(DmarcPolicy::None),
        "quarantine" => Ok(DmarcPolicy::Quarantine),
        "reject" => Ok(DmarcPolicy::Reject),
        other => Err(DmarcError::UnknownPolicy(other.to_string())),
    }
}

fn parse_alignment(v: &str) -> std::result::Result<AlignmentMode, DmarcError> {
    match v.to_ascii_lowercase().as_str() {
        "r" => Ok(AlignmentMode::Relaxed),
        "s" => Ok(AlignmentMode::Strict),
        other => Err(DmarcError::InvalidAlignment(other.to_string())),
    }
}

/// Parse a DMARC TXT record (`v=DMARC1; p=reject; ...`) for
/// `domain`. Unknown tags are ignored, as the RFC requires;
/// a missing version or policy, an unknown policy value, a
/// `pct` outside 0..=100, or a bad alignment value is a
/// typed refusal — a malformed record is never half-applied.
pub fn parse_dmarc_record(domain: &str, record: &str) -> std::result::Result<DmarcRecord, DmarcError> {
    let domain = normalize_domain(domain);
    if domain.is_empty() || !domain.contains('.') {
        return Err(DmarcError::EmptyDomain);
    }
    let mut version_seen = false;
    let mut policy: Option<DmarcPolicy> = None;
    let mut subdomain_policy: Option<DmarcPolicy> = None;
    let mut pct: u8 = 100;
    let mut adkim = AlignmentMode::Relaxed;
    let mut aspf = AlignmentMode::Relaxed;
    for part in record.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((tag, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match tag.trim().to_ascii_lowercase().as_str() {
            "v" => {
                if !value.eq_ignore_ascii_case("DMARC1") {
                    return Err(DmarcError::MissingVersion);
                }
                version_seen = true;
            }
            "p" => policy = Some(parse_policy(value)?),
            "sp" => subdomain_policy = Some(parse_policy(value)?),
            "pct" => {
                pct = value
                    .parse::<u8>()
                    .ok()
                    .filter(|n| *n <= 100)
                    .ok_or_else(|| DmarcError::InvalidPct(value.to_string()))?;
            }
            "adkim" => adkim = parse_alignment(value)?,
            "aspf" => aspf = parse_alignment(value)?,
            _ => {}
        }
    }
    if !version_seen {
        return Err(DmarcError::MissingVersion);
    }
    let policy = policy.ok_or(DmarcError::MissingPolicy)?;
    Ok(DmarcRecord {
        domain,
        policy,
        subdomain_policy: subdomain_policy.unwrap_or(policy),
        pct,
        adkim,
        aspf,
    })
}

/// Render the canonical DMARC record for a domain, so the
/// outbound publishing side and [`parse_dmarc_record`]
/// cannot drift (round-trip tested).
pub fn render_dmarc_record(rec: &DmarcRecord) -> String {
    let pol = |p: DmarcPolicy| match p {
        DmarcPolicy::None => "none",
        DmarcPolicy::Quarantine => "quarantine",
        DmarcPolicy::Reject => "reject",
    };
    let alg = |a: AlignmentMode| match a {
        AlignmentMode::Relaxed => "r",
        AlignmentMode::Strict => "s",
    };
    format!(
        "v=DMARC1; p={}; sp={}; pct={}; adkim={}; aspf={}",
        pol(rec.policy),
        pol(rec.subdomain_policy),
        rec.pct,
        alg(rec.adkim),
        alg(rec.aspf)
    )
}

/// The registrable domain used for relaxed alignment:
/// deliberately the last two labels, lower-cased. This is
/// a simplification — a production deployment consults the
/// public-suffix list — and it is stated here, never hidden.
pub fn registrable_domain(domain: &str) -> String {
    let d = normalize_domain(domain);
    let labels: Vec<&str> = d.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 2 {
        return d;
    }
    labels[labels.len() - 2..].join(".")
}

/// Whether two identifier domains align under `mode`:
/// strict requires exact equality (case-insensitive);
/// relaxed requires the same registrable domain.
pub fn domains_aligned(a: &str, b: &str, mode: AlignmentMode) -> bool {
    match mode {
        AlignmentMode::Strict => normalize_domain(a) == normalize_domain(b),
        AlignmentMode::Relaxed => registrable_domain(a) == registrable_domain(b),
    }
}

/// The DMARC outcome for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DmarcOutcome {
    /// An aligned SPF or DKIM pass.
    Pass,
    /// Neither mechanism passed in alignment.
    Fail,
    /// No DMARC record for the From domain.
    NoPolicy,
}

/// What the receiver should do with the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DmarcDisposition {
    Accept,
    Quarantine,
    Reject,
}

/// The full DMARC verdict (spec M-18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmarcVerdict {
    pub outcome: DmarcOutcome,
    pub disposition: DmarcDisposition,
    /// SPF passed AND its domain aligned with the From domain.
    pub spf_aligned: bool,
    /// At least one DKIM signature passed AND aligned.
    pub dkim_aligned: bool,
    /// True when the record's policy actually governed the
    /// disposition (a failure inside the `pct` sample).
    pub policy_applied: bool,
}

/// Evaluate DMARC for one message. `from_domain` is the
/// RFC5322.From domain; `spf` is the MTA's SPF result and
/// the domain it authenticated; `dkim` carries each
/// signature's `d=` domain and verdict; `record` is the
/// From domain's parsed DMARC record, if one is published.
/// `sample_roll` is a caller-supplied value in 0..100: the
/// policy applies to a failure when `sample_roll < pct`,
/// keeping the decision deterministic and testable (the
/// house convention — no hidden randomness in the core).
pub fn evaluate_dmarc(
    from_domain: &str,
    spf: (SpfResult, &str),
    dkim: &[(String, DkimResult)],
    record: Option<&DmarcRecord>,
    sample_roll: u8,
) -> DmarcVerdict {
    let Some(rec) = record else {
        return DmarcVerdict {
            outcome: DmarcOutcome::NoPolicy,
            disposition: DmarcDisposition::Accept,
            spf_aligned: false,
            dkim_aligned: false,
            policy_applied: false,
        };
    };
    let spf_aligned = spf.0 == SpfResult::Pass && domains_aligned(spf.1, from_domain, rec.aspf);
    let dkim_aligned = dkim
        .iter()
        .any(|(d, r)| *r == DkimResult::Pass && domains_aligned(d, from_domain, rec.adkim));
    if spf_aligned || dkim_aligned {
        return DmarcVerdict {
            outcome: DmarcOutcome::Pass,
            disposition: DmarcDisposition::Accept,
            spf_aligned,
            dkim_aligned,
            policy_applied: false,
        };
    }
    // Failure: the subdomain policy governs mail whose From
    // domain is a strict subdomain of the record's domain.
    let from_norm = normalize_domain(from_domain);
    let is_subdomain = from_norm != rec.domain && domains_aligned(&from_norm, &rec.domain, AlignmentMode::Relaxed);
    let policy = if is_subdomain { rec.subdomain_policy } else { rec.policy };
    let policy_applied = sample_roll < rec.pct;
    let disposition = if !policy_applied {
        DmarcDisposition::Accept
    } else {
        match policy {
            DmarcPolicy::None => DmarcDisposition::Accept,
            DmarcPolicy::Quarantine => DmarcDisposition::Quarantine,
            DmarcPolicy::Reject => DmarcDisposition::Reject,
        }
    };
    DmarcVerdict {
        outcome: DmarcOutcome::Fail,
        disposition,
        spf_aligned,
        dkim_aligned,
        policy_applied,
    }
}

// ---------------------------------------------------------------------------
// M-20 — OpenPGP interop: Web Key Directory (WKD) key discovery
// ---------------------------------------------------------------------------

/// Why a WKD address was refused (spec M-20). A malformed
/// address never produces a lookup URL: key discovery against
/// a guessed address would fetch the wrong key or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WkdError {
    EmptyAddress,
    MissingAt,
    MultipleAt,
    EmptyLocalPart,
    EmptyDomain,
}

/// SHA-1 (FIPS 180-1), implemented in-crate: WKD hashes the
/// local part with SHA-1 and no SHA-1 implementation is
/// otherwise in this crate's dependency set. Correctness is
/// pinned against the RFC 3174 test vectors in the test
/// module. Recorded obligation, mirroring il-vpn-core's
/// X25519 note: swap in an audited implementation if one
/// enters the tree's dependency set for other reasons.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// z-base-32 encoding (RFC 6189 alphabet), as the WKD draft
/// requires for the hashed local part: 20 bytes encode to
/// exactly 32 characters with no padding.
fn zbase32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// Split an address into (lower-cased local part, lower-cased
/// domain) for WKD. Display-name wrappers are read at the
/// bracketed address, as elsewhere in this crate; the local
/// part is lower-cased before hashing per the WKD draft (the
/// hash is over the lower-cased local part).
fn wkd_address_parts(address: &str) -> std::result::Result<(String, String), WkdError> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(WkdError::EmptyAddress);
    }
    let bare = match (trimmed.find('<'), trimmed.find('>')) {
        (Some(l), Some(r)) if r > l => &trimmed[l + 1..r],
        _ => trimmed,
    };
    let bare = bare.trim();
    let at_count = bare.matches('@').count();
    if at_count == 0 {
        return Err(WkdError::MissingAt);
    }
    if at_count > 1 {
        return Err(WkdError::MultipleAt);
    }
    let (local, domain) = bare.split_once('@').unwrap();
    if local.trim().is_empty() {
        return Err(WkdError::EmptyLocalPart);
    }
    if domain.trim().is_empty() {
        return Err(WkdError::EmptyDomain);
    }
    Ok((local.trim().to_lowercase(), domain.trim().to_lowercase()))
}

/// The WKD hashed local part for `address`: z-base-32 of
/// SHA-1 over the lower-cased local part (32 chars).
pub fn wkd_hashed_local_part(address: &str) -> std::result::Result<String, WkdError> {
    let (local, _) = wkd_address_parts(address)?;
    Ok(zbase32_encode(&sha1_digest(local.as_bytes())))
}

/// Percent-encode the `l=` query value: everything outside
/// the RFC 3986 unreserved set is encoded, so a `+` or other
/// significant character in a local part survives verbatim.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The two WKD lookup URLs for one address (spec M-20), in
/// the draft's lookup order: the advanced method
/// (`openpgpkey.` subdomain) is tried first, the direct
/// method (mail domain itself) second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkdUrls {
    pub local_part: String,
    pub domain: String,
    pub hashed_local_part: String,
    pub advanced_url: String,
    pub direct_url: String,
}

/// Build the WKD lookup URLs for `address`. NOT built: the
/// HTTPS fetch itself (this tree's services speak std::net
/// HTTP with no TLS stack — the fetch is client work, W6),
/// OpenPGP encryption cryptography (the client PGP layer,
/// G-C1), and publishing this suite's own keys under
/// `.well-known` (proxy/static configuration). A key fetched
/// via WKD is a discovery result, never a trust decision —
/// see [`decide_pgp_send`], which carries the key's source
/// so callers apply their own trust policy.
pub fn wkd_lookup_urls(address: &str) -> std::result::Result<WkdUrls, WkdError> {
    let (local, domain) = wkd_address_parts(address)?;
    let hashed = zbase32_encode(&sha1_digest(local.as_bytes()));
    let l = percent_encode(&local);
    Ok(WkdUrls {
        advanced_url: format!(
            "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hashed}?l={l}"
        ),
        direct_url: format!(
            "https://{domain}/.well-known/openpgpkey/hu/{hashed}?l={l}"
        ),
        local_part: local,
        domain,
        hashed_local_part: hashed,
    })
}

/// Where a usable OpenPGP key for a recipient came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgpKeySource {
    /// Already in the sender's local keyring — authoritative.
    LocalKeyring,
    /// Discovered via WKD (spec M-20) in this lookup.
    WebKeyDirectory,
}

/// The send decision for one external recipient (spec M-20
/// interop, feeding the M-19 E2EE story): encrypt only when
/// a key is actually in hand. With no key the decision is an
/// explicit unencrypted send — the core never labels a
/// message end-to-end encrypted without a key (the M-19
/// honesty rule, stated in the spec and in this crate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgpSendDecision {
    Encrypt { fingerprint: String, source: PgpKeySource },
    SendUnencryptedNoKey,
}

/// Normalize a fingerprint for comparison/display: spaces
/// removed, upper-cased. Blank input is no fingerprint.
fn normalize_fingerprint(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_uppercase())
    }
}

/// Decide how to send to an external PGP correspondent. A
/// local-keyring key wins over a WKD-discovered one (the
/// local keyring is the sender's curated record; WKD is a
/// discovery fallback). Either fingerprint may be absent.
pub fn decide_pgp_send(
    local_fingerprint: Option<&str>,
    wkd_fingerprint: Option<&str>,
) -> PgpSendDecision {
    if let Some(fp) = local_fingerprint.and_then(normalize_fingerprint) {
        return PgpSendDecision::Encrypt { fingerprint: fp, source: PgpKeySource::LocalKeyring };
    }
    if let Some(fp) = wkd_fingerprint.and_then(normalize_fingerprint) {
        return PgpSendDecision::Encrypt { fingerprint: fp, source: PgpKeySource::WebKeyDirectory };
    }
    PgpSendDecision::SendUnencryptedNoKey
}


// ---------------------------------------------------------------------------
// M-19 — zero-access / E2EE story: encryption classification (core)
// ---------------------------------------------------------------------------

/// The encryption class of one outbound message to one
/// recipient (spec M-19). The class is a claim the UI may
/// make about the message, so it is computed from what is
/// actually in hand — never from intent. Only the first two
/// variants are end-to-end encrypted.
///
/// Honesty rules (spec M-19, stated in the spec itself and
/// carried here verbatim in effect): on this self-hosted
/// single-operator server, "provider cannot read it" means
/// "no third party holds it"; for anything that is not
/// end-to-end encrypted, operator-side plaintext exists by
/// design (standard for self-hosted mail) and the class
/// says so — it is never rounded up to an E2EE claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailEncryptionClass {
    /// Suite-to-suite mail: sender and recipient are both
    /// accounts on this suite, whose keys the suite holds —
    /// the auto-E2EE posture of spec M-19 (Proton-to-Proton
    /// in the reference product).
    InternalEndToEnd,
    /// External recipient with an OpenPGP key actually in
    /// hand (spec M-20 discovery feeds this): client-side
    /// OpenPGP end-to-end encryption.
    ExternalPgpEndToEnd { source: PgpKeySource },
    /// External recipient without a key, sent through the
    /// password-protected portal (spec M-21/M-22): the
    /// payload is sealed under a key derived from the
    /// recipient password, so the operator holds ciphertext
    /// only — but delivery rides a shared secret, so this
    /// is NOT labeled end-to-end encrypted.
    PasswordProtectedPortal,
    /// Everything else: TLS in transit and disk encryption
    /// at rest at most. The operator can read the stored
    /// plaintext. Never labeled end-to-end encrypted.
    TransportTlsOnly,
}

impl MailEncryptionClass {
    /// True only for the two genuinely end-to-end classes.
    pub fn is_end_to_end(&self) -> bool {
        matches!(
            self,
            MailEncryptionClass::InternalEndToEnd
                | MailEncryptionClass::ExternalPgpEndToEnd { .. }
        )
    }

    /// Whether the server operator can read the message
    /// content. False for both E2EE classes and for the
    /// portal class (ciphertext sealed under the recipient
    /// password); true for transport-only mail, by design.
    pub fn operator_can_read(&self) -> bool {
        matches!(self, MailEncryptionClass::TransportTlsOnly)
    }

    /// The honest user-facing label for this class. The
    /// transport-only label deliberately never contains the
    /// words "end-to-end".
    pub fn label(&self) -> &'static str {
        match self {
            MailEncryptionClass::InternalEndToEnd => {
                "End-to-end encrypted (suite account)"
            }
            MailEncryptionClass::ExternalPgpEndToEnd { .. } => {
                "End-to-end encrypted (OpenPGP)"
            }
            MailEncryptionClass::PasswordProtectedPortal => {
                "Password-protected (portal)"
            }
            MailEncryptionClass::TransportTlsOnly => {
                "TLS in transit only — stored readable by the server operator"
            }
        }
    }
}

/// Classify one outbound send (spec M-19). Precedence is
/// absolute: an internal (suite) recipient is the auto-E2EE
/// class; for an external recipient a PGP key in hand beats
/// the portal fallback (a real key is stronger than a shared
/// password); the portal applies only when the sender set a
/// portal password; anything else is transport-only, stated
/// plainly.
pub fn classify_outbound_send(
    recipient_is_internal: bool,
    pgp: &PgpSendDecision,
    portal_password_set: bool,
) -> MailEncryptionClass {
    if recipient_is_internal {
        return MailEncryptionClass::InternalEndToEnd;
    }
    if let PgpSendDecision::Encrypt { source, .. } = pgp {
        return MailEncryptionClass::ExternalPgpEndToEnd { source: *source };
    }
    if portal_password_set {
        return MailEncryptionClass::PasswordProtectedPortal;
    }
    MailEncryptionClass::TransportTlsOnly
}

/// How one stored message is protected at rest (spec M-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredMailProtection {
    /// The stored bytes are OpenPGP ciphertext: no one
    /// without the recipient's private key can read them,
    /// the operator included.
    PgpCiphertext,
    /// The stored bytes are plaintext on an encrypted disk
    /// (LUKS): protected against disk theft, readable by
    /// the operator. This is the interim at-rest state the
    /// spec names — labeled honestly, never pre-claimed as
    /// zero-access.
    DiskEncryptedPlaintext,
    /// Plaintext on an unencrypted disk.
    Plaintext,
}

/// Classify stored mail from the two facts that decide it:
/// whether the message itself is PGP-encrypted, and whether
/// the volume is disk-encrypted.
pub fn classify_stored_mail(
    pgp_encrypted: bool,
    disk_encrypted: bool,
) -> StoredMailProtection {
    if pgp_encrypted {
        StoredMailProtection::PgpCiphertext
    } else if disk_encrypted {
        StoredMailProtection::DiskEncryptedPlaintext
    } else {
        StoredMailProtection::Plaintext
    }
}

impl StoredMailProtection {
    /// Whether the operator (the "provider" on a third-party
    /// service; here the owner-operator) can read the stored
    /// content. Disk encryption does NOT change this answer:
    /// LUKS protects a stolen disk, not a running server.
    pub fn operator_can_read(&self) -> bool {
        !matches!(self, StoredMailProtection::PgpCiphertext)
    }
}

// ---------------------------------------------------------------------------
// M-1 / M-2 / M-3 — native protocol access (core policy)
// ---------------------------------------------------------------------------
//
// Spec M-1 (SMTP send/receive, IMAP, POP3), M-2 (JMAP) and
// M-3 (desktop client access without a Bridge crutch) are
// Stalwart-substrate rows: the server itself is the named
// substrate (configs/stalwart draft), never claimed here.
// What this core owns is the ACCESS POLICY a deployment and
// its clients are configured against, stated honestly:
// every protocol is served natively by the open-standard
// server, so no local Bridge shim exists or is needed
// (contrast quirk Q-18: the reference product's Bridge is a
// localhost IMAP/SMTP shim with a per-machine generated
// password because its server speaks no standard protocol;
// POP3 does not exist there at all). Here the credential is
// the account credential, POP3 is a first-class protocol,
// and plaintext access is refused by policy, not by hope.

/// One natively served mail protocol (spec M-1/M-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailProtocol {
    /// SMTP message submission (RFC 6409).
    SmtpSubmission,
    /// SMTP relay / transfer between servers (RFC 5321).
    SmtpRelay,
    /// IMAP mailbox access (RFC 9051).
    Imap,
    /// POP3 mailbox access (RFC 1939) — offered natively;
    /// the reference product offers no POP3 at all (Q-18).
    Pop3,
    /// JMAP mail access (RFC 8620/8621), the modern sync
    /// protocol of spec M-2, incl. push.
    Jmap,
}

impl MailProtocol {
    /// The standard port for the protocol's TLS form.
    pub fn tls_port(&self) -> u16 {
        match self {
            MailProtocol::SmtpSubmission => 465,
            MailProtocol::SmtpRelay => 25,
            MailProtocol::Imap => 993,
            MailProtocol::Pop3 => 995,
            MailProtocol::Jmap => 443,
        }
    }

    /// Whether a client session on this protocol must be
    /// TLS-protected before any credential or mail data is
    /// exchanged. Relay is the one exception: inter-server
    /// SMTP negotiates opportunistic STARTTLS by design, so
    /// the policy requires TLS to be OFFERED and recorded,
    /// not pre-established (see [`decide_client_access`],
    /// which governs client protocols only).
    pub fn client_requires_tls(&self) -> bool {
        !matches!(self, MailProtocol::SmtpRelay)
    }

    /// Short stable name for configuration surfaces.
    pub fn name(&self) -> &'static str {
        match self {
            MailProtocol::SmtpSubmission => "smtp-submission",
            MailProtocol::SmtpRelay => "smtp-relay",
            MailProtocol::Imap => "imap",
            MailProtocol::Pop3 => "pop3",
            MailProtocol::Jmap => "jmap",
        }
    }
}

/// Which protocols a deployment serves, and where (spec
/// M-1..M-3 access policy). `enforce_tls` is the deployment
/// switch behind [`MailProtocol::client_requires_tls`]: a
/// deployment that disables it is refused by validation —
/// the suite never offers a plaintext client protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolAccess {
    pub hostname: String,
    pub smtp_submission: bool,
    pub smtp_relay: bool,
    pub imap: bool,
    pub pop3: bool,
    pub jmap: bool,
    pub enforce_tls: bool,
}

impl ProtocolAccess {
    /// The full native profile: every protocol of M-1/M-2
    /// served with TLS enforced — the deployment shape the
    /// spec's M-3 row promises desktop clients.
    pub fn full_native(hostname: &str) -> Self {
        ProtocolAccess {
            hostname: hostname.to_string(),
            smtp_submission: true,
            smtp_relay: true,
            imap: true,
            pop3: true,
            jmap: true,
            enforce_tls: true,
        }
    }

    /// Whether this deployment serves `protocol`.
    pub fn enabled(&self, protocol: MailProtocol) -> bool {
        match protocol {
            MailProtocol::SmtpSubmission => self.smtp_submission,
            MailProtocol::SmtpRelay => self.smtp_relay,
            MailProtocol::Imap => self.imap,
            MailProtocol::Pop3 => self.pop3,
            MailProtocol::Jmap => self.jmap,
        }
    }
}

/// Why a protocol-access configuration was refused (spec
/// M-1..M-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolAccessError {
    /// No hostname to serve or advertise.
    EmptyHostname,
    /// Every protocol disabled: a mail deployment that
    /// serves nothing is a configuration error, not a
    /// quiet no-op.
    NoProtocolEnabled,
    /// TLS enforcement switched off: client protocols would
    /// carry credentials in plaintext.
    TlsNotEnforced,
}

/// Validate a protocol-access configuration.
pub fn validate_protocol_access(
    access: &ProtocolAccess,
) -> std::result::Result<(), ProtocolAccessError> {
    if access.hostname.trim().is_empty() {
        return Err(ProtocolAccessError::EmptyHostname);
    }
    if !(access.smtp_submission
        || access.smtp_relay
        || access.imap
        || access.pop3
        || access.jmap)
    {
        return Err(ProtocolAccessError::NoProtocolEnabled);
    }
    if !access.enforce_tls {
        return Err(ProtocolAccessError::TlsNotEnforced);
    }
    Ok(())
}

/// One endpoint in the desktop-client access profile (spec
/// M-3): everything a third-party client needs, served
/// natively — no shim, no generated per-machine password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEndpoint {
    pub protocol: MailProtocol,
    pub hostname: String,
    pub port: u16,
    pub tls_required: bool,
}

/// The desktop-client access profile for a deployment (spec
/// M-3): one endpoint per enabled CLIENT protocol (relay is
/// server-to-server and never advertised to clients). The
/// two honesty fields are the row's whole point, carried as
/// data so no surface can quietly reintroduce a shim:
/// `bridge_required` is always false and `credential` is
/// always the account credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAccessProfile {
    pub endpoints: Vec<ClientEndpoint>,
    pub bridge_required: bool,
    /// Always "account" — the account credential itself,
    /// never a generated Bridge password (contrast Q-18).
    pub credential: &'static str,
}

/// Build the client access profile from a validated
/// deployment configuration. Disabled protocols are simply
/// absent; the profile never advertises what is not served.
pub fn client_access_profile(access: &ProtocolAccess) -> ClientAccessProfile {
    let client_protocols = [
        MailProtocol::SmtpSubmission,
        MailProtocol::Imap,
        MailProtocol::Pop3,
        MailProtocol::Jmap,
    ];
    let endpoints = client_protocols
        .iter()
        .filter(|p| access.enabled(**p))
        .map(|p| ClientEndpoint {
            protocol: *p,
            hostname: access.hostname.clone(),
            port: p.tls_port(),
            tls_required: p.client_requires_tls(),
        })
        .collect();
    ClientAccessProfile {
        endpoints,
        bridge_required: false,
        credential: "account",
    }
}

/// Why one client session was refused (spec M-1..M-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAccessRefusal {
    /// The protocol is not served by this deployment.
    ProtocolDisabled,
    /// The protocol requires TLS and the session has none.
    TlsRequired,
    /// No authenticated account on the session: native
    /// protocols authenticate with the account credential;
    /// anonymous client access is never granted.
    AuthenticationRequired,
}

/// Decide one client session (spec M-1..M-3). Order is
/// absolute: a disabled protocol is refused before transport
/// is considered, and TLS is refused before authentication,
/// so no credential is ever solicited on a plaintext
/// session. Relay is not a client protocol and is refused
/// here as disabled-for-clients by construction (it is
/// never in the client profile).
pub fn decide_client_access(
    access: &ProtocolAccess,
    protocol: MailProtocol,
    tls_established: bool,
    authenticated: bool,
) -> std::result::Result<(), ClientAccessRefusal> {
    if matches!(protocol, MailProtocol::SmtpRelay) || !access.enabled(protocol) {
        return Err(ClientAccessRefusal::ProtocolDisabled);
    }
    if protocol.client_requires_tls() && !tls_established {
        return Err(ClientAccessRefusal::TlsRequired);
    }
    if !authenticated {
        return Err(ClientAccessRefusal::AuthenticationRequired);
    }
    Ok(())
}


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_763_395_200; // fixed fixture instant (2025-11-17 16:00 UTC)

    fn msg(
        id: &str,
        folder: &FolderId,
        header_id: &str,
        subject: &str,
        date: i64,
        body: &str,
    ) -> Message {
        Message {
            id: MessageId(id.to_string()),
            folder_id: folder.clone(),
            label_ids: Vec::new(),
            from: "alice@example.com".to_string(),
            to: vec!["bob@example.com".to_string()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.to_string(),
            date,
            message_id_header: header_id.to_string(),
            in_reply_to: None,
            references: Vec::new(),
            flags: MessageFlags::default(),
            body_text: body.to_string(),
            body_html: None,
            attachments: Vec::new(),
            size_bytes: 0,
            send_status: SendStatus::Regular,
            created_at: date,
            updated_at: date,
        }
    }

    fn mailbox() -> Mailbox {
        Mailbox::new("owner-1".to_string())
    }

    #[test]
    fn threading_by_references_chain() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut a = msg("m-a", &inbox, "<a@x>", "Plan", T0, "root body");
        a.flags.read = true;
        let mut b = msg("m-b", &inbox, "<b@x>", "Re: Plan", T0 + 100, "reply one");
        b.in_reply_to = Some("<a@x>".into());
        b.references = vec!["<a@x>".into()];
        b.from = "bob@example.com".into();
        b.to = vec!["alice@example.com".into()];
        let mut c = msg("m-c", &inbox, "<c@x>", "Re: Plan", T0 + 200, "reply two");
        c.in_reply_to = Some("<b@x>".into());
        c.references = vec!["<a@x>".into(), "<b@x>".into()];
        // Insert out of order; threading must still sort by date.
        mb.add_message(c).unwrap();
        mb.add_message(a).unwrap();
        mb.add_message(b).unwrap();

        let threads = mb.threads();
        assert_eq!(threads.len(), 1);
        let t = &threads[0];
        assert_eq!(t.id, "<a@x>");
        assert_eq!(
            t.message_ids.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
            vec!["m-a", "m-b", "m-c"]
        );
        assert_eq!(t.summary.count, 3);
        assert_eq!(t.summary.unread_count, 2);
        assert_eq!(t.summary.latest_snippet, "reply two");
        assert_eq!(
            t.summary.participants,
            vec!["alice@example.com".to_string(), "bob@example.com".to_string()]
        );
    }

    #[test]
    fn threading_subject_fallback() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        // Two header-less messages sharing a normalized subject thread
        // together; a third WITH threading headers and the same
        // subject must NOT join by subject.
        let a = msg("m-1", &inbox, "<s1@x>", "Lunch plans", T0, "first");
        let b = msg("m-2", &inbox, "<s2@x>", "Re: Lunch plans", T0 + 50, "second");
        let mut c = msg("m-3", &inbox, "<s3@x>", "Re: Lunch plans", T0 + 60, "third");
        c.references = vec!["<elsewhere@x>".into()];
        mb.add_message(a).unwrap();
        mb.add_message(b).unwrap();
        mb.add_message(c).unwrap();

        let threads = mb.threads();
        assert_eq!(threads.len(), 2);
        let fallback = threads.iter().find(|t| t.summary.count == 2).expect("fallback thread");
        assert_eq!(fallback.id, "subject:lunch plans");
        assert_eq!(fallback.message_ids.len(), 2);
        let headed = threads.iter().find(|t| t.summary.count == 1).expect("headed thread");
        assert_eq!(headed.id, "<elsewhere@x>");
        assert_eq!(normalize_subject("  Fwd: Re:  Hello   World "), "hello world");
    }

    #[test]
    fn mime_round_trip_plain_and_html() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut m = msg("m-rt", &inbox, "<rt@x>", "Hello there", T0, "Plain body line.");
        m.body_html = Some("<p>Plain body line.</p>".to_string());
        m.flags.read = true;
        let raw = serialize_message(&m).unwrap();
        assert!(raw.contains("multipart/alternative"));
        let parsed = parse_message(&raw, inbox.clone(), T0).unwrap();
        assert_eq!(parsed.subject, "Hello there");
        assert_eq!(parsed.from, "alice@example.com");
        assert_eq!(parsed.to, vec!["bob@example.com".to_string()]);
        assert_eq!(parsed.date, T0);
        assert_eq!(parsed.message_id_header, "<rt@x>");
        assert_eq!(parsed.body_text, "Plain body line.");
        assert_eq!(parsed.body_html.as_deref(), Some("<p>Plain body line.</p>"));
        assert!(parsed.attachments.is_empty());

        // Plain-only round trip.
        let p = msg("m-rt2", &inbox, "<rt2@x>", "Plain", T0 + 5, "just text");
        let raw2 = serialize_message(&p).unwrap();
        let parsed2 = parse_message(&raw2, inbox, T0).unwrap();
        assert_eq!(parsed2.body_text, "just text");
        assert_eq!(parsed2.body_html, None);
        let _ = &mut mb;
    }

    #[test]
    fn mime_round_trip_attachment_base64() {
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        let mut m = msg("m-att", &inbox, "<att@x>", "With file", T0, "see attached");
        let bytes: Vec<u8> = (0u8..=255).collect();
        m.attachments.push(Attachment {
            name: "data.bin".into(),
            mime: "application/octet-stream".into(),
            size: bytes.len() as u64,
            blob_ref: "blob-42".into(),
            content: Some(bytes.clone()),
        });
        let raw = serialize_message(&m).unwrap();
        assert!(raw.contains("multipart/mixed"));
        assert!(raw.contains("Content-Transfer-Encoding: base64"));
        let parsed = parse_message(&raw, inbox, T0).unwrap();
        assert_eq!(parsed.body_text, "see attached");
        assert_eq!(parsed.attachments.len(), 1);
        let att = &parsed.attachments[0];
        assert_eq!(att.name, "data.bin");
        assert_eq!(att.mime, "application/octet-stream");
        assert_eq!(att.size, 256);
        assert_eq!(att.content.as_deref(), Some(bytes.as_slice()));
    }

    #[test]
    fn mime_encoded_word_subject() {
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        let m = msg("m-ew", &inbox, "<ew@x>", "Réunion — café ☕", T0, "corps");
        let raw = serialize_message(&m).unwrap();
        assert!(raw.contains("=?UTF-8?B?"), "subject must be encoded-word: {raw}");
        let parsed = parse_message(&raw, inbox.clone(), T0).unwrap();
        assert_eq!(parsed.subject, "Réunion — café ☕");
        assert_eq!(parsed.body_text, "corps");

        // Inbound Q-encoded word + quoted-printable body.
        let inbound = "From: a@x\r\nTo: b@x\r\nSubject: =?UTF-8?Q?Caf=C3=A9_menu?=\r\nDate: Tue, 17 Nov 2026 12:00:00 +0000\r\nMessage-ID: <q@x>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9 body";
        let parsed2 = parse_message(inbound, inbox, T0).unwrap();
        assert_eq!(parsed2.subject, "Café menu");
        assert_eq!(parsed2.body_text, "café body");
    }

    #[test]
    fn mime_malformed_typed_error() {
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        // Garbage: header line without a colon.
        assert!(matches!(
            parse_message("this is not a message\r\n\r\nbody", inbox.clone(), T0),
            Err(MimeError::MalformedHeader(_))
        ));
        // Empty input.
        assert!(matches!(parse_message("  ", inbox.clone(), T0), Err(MimeError::EmptyInput)));
        // Bad base64 in a part.
        let bad_b64 = "From: a@x\r\nMessage-ID: <b@x>\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not-base64!!!";
        assert!(matches!(
            parse_message(bad_b64, inbox.clone(), T0),
            Err(MimeError::InvalidBase64)
        ));
        // Unterminated multipart (no closing boundary).
        let bad_mp = "From: a@x\r\nMessage-ID: <c@x>\r\nContent-Type: multipart/mixed; boundary=\"BB\"\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n";
        assert!(matches!(
            parse_message(bad_mp, inbox.clone(), T0),
            Err(MimeError::MalformedMultipart(_))
        ));
        // Unsupported charset in an encoded word.
        let bad_cs = "From: a@x\r\nMessage-ID: <d@x>\r\nSubject: =?ISO-8859-1?B?aGk=?=\r\n\r\nbody";
        assert!(matches!(
            parse_message(bad_cs, inbox, T0),
            Err(MimeError::UnsupportedCharset(_))
        ));
    }

    #[test]
    fn search_terms_and_filters() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let archive = mb.system_folder(SystemFolder::Archive);
        let label = mb.create_label("tax").unwrap();
        let mut m1 = msg("s-1", &inbox, "<s1@x>", "Invoice March", T0 + 300, "payment due soon");
        m1.label_ids = vec![label.clone()];
        m1.attachments.push(Attachment {
            name: "inv.pdf".into(),
            mime: "application/pdf".into(),
            size: 10,
            blob_ref: "b1".into(),
            content: None,
        });
        let mut m2 = msg("s-2", &inbox, "<s2@x>", "Invoice April", T0 + 200, "payment due later");
        m2.flags.read = true;
        let m3 = msg("s-3", &archive, "<s3@x>", "Invoice May", T0 + 100, "payment settled");
        mb.add_message(m1).unwrap();
        mb.add_message(m2).unwrap();
        mb.add_message(m3).unwrap();

        // Terms are AND-ed across fields; ordering date desc.
        let q = SearchQuery { text: "invoice payment".into(), ..Default::default() };
        let hits = mb.search(&q);
        assert_eq!(hits.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), vec!["s-1", "s-2", "s-3"]);
        // Term that only one message satisfies narrows the AND.
        let q = SearchQuery { text: "invoice soon".into(), ..Default::default() };
        assert_eq!(mb.search(&q).len(), 1);
        // Folder filter.
        let q = SearchQuery { folder_id: Some(archive.clone()), ..Default::default() };
        assert_eq!(mb.search(&q)[0].id.as_str(), "s-3");
        // Label + attachment + unread filters combined.
        let q = SearchQuery {
            label_id: Some(label.clone()),
            has_attachment: Some(true),
            unread_only: true,
            ..Default::default()
        };
        let hits = mb.search(&q);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id.as_str(), "s-1");
        // Date range (inclusive).
        let q = SearchQuery { date_from: Some(T0 + 150), date_to: Some(T0 + 250), ..Default::default() };
        let hits = mb.search(&q);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id.as_str(), "s-2");
        // has_attachment = false.
        let q = SearchQuery { has_attachment: Some(false), ..Default::default() };
        assert_eq!(mb.search(&q).len(), 2);
    }

    #[test]
    fn folder_system_immutable_and_custom_move() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        assert_eq!(
            mb.rename_folder(&inbox, "Inbox2"),
            Err(MailError::SystemFolderImmutable)
        );
        assert_eq!(mb.move_folder(&inbox, None), Err(MailError::SystemFolderImmutable));
        assert_eq!(mb.delete_folder(&inbox), Err(MailError::SystemFolderImmutable));

        let parent = mb.create_folder("Projects", None).unwrap();
        let child = mb.create_folder("Apollo", None).unwrap();
        mb.move_folder(&child, Some(parent.clone())).unwrap();
        assert_eq!(mb.folder(&child).unwrap().parent_id, Some(parent.clone()));
        // Cycle: moving the parent under its own child must fail.
        assert_eq!(mb.move_folder(&parent, Some(child.clone())), Err(MailError::FolderCycle));
        // Rename of a custom folder works; sibling conflict fails.
        mb.rename_folder(&child, "Gemini").unwrap();
        assert_eq!(mb.folder(&child).unwrap().name, "Gemini");
        let other = mb.create_folder("Other", Some(parent.clone())).unwrap();
        assert_eq!(mb.rename_folder(&other, "gemini"), Err(MailError::NameConflict));
        // Delete: non-empty (has a child) fails; empty custom works.
        assert_eq!(mb.delete_folder(&parent), Err(MailError::FolderNotEmpty));
        mb.delete_folder(&other).unwrap();
    }

    #[test]
    fn labels_many_to_many() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let l1 = mb.create_label("work").unwrap();
        let l2 = mb.create_label("urgent").unwrap();
        let a = mb.add_message(msg("l-a", &inbox, "<la@x>", "A", T0, "a")).unwrap();
        let b = mb.add_message(msg("l-b", &inbox, "<lb@x>", "B", T0, "b")).unwrap();
        // One label on many messages; many labels on one message.
        mb.apply_label(&a, &l1).unwrap();
        mb.apply_label(&a, &l2).unwrap();
        mb.apply_label(&b, &l1).unwrap();
        // Applying a label never moves the message (Q-5).
        assert_eq!(mb.message(&a).unwrap().folder_id, inbox);
        assert_eq!(mb.message(&a).unwrap().label_ids.len(), 2);
        assert_eq!(mb.message(&b).unwrap().label_ids, vec![l1.clone()]);
        // Idempotent re-apply.
        mb.apply_label(&a, &l1).unwrap();
        assert_eq!(mb.message(&a).unwrap().label_ids.len(), 2);
        // Deleting a label strips it from every message.
        mb.delete_label(&l1).unwrap();
        assert!(mb.message(&a).unwrap().label_ids.iter().all(|l| l != &l1));
        assert!(mb.message(&b).unwrap().label_ids.is_empty());
        // Moving a message keeps its labels.
        let archive = mb.system_folder(SystemFolder::Archive);
        mb.move_message(&a, &archive).unwrap();
        assert_eq!(mb.message(&a).unwrap().label_ids, vec![l2.clone()]);
    }

    #[test]
    fn draft_send_state_machine_legality() {
        let mut mb = mailbox();
        let drafts = mb.system_folder(SystemFolder::Drafts);
        let outbox = mb.system_folder(SystemFolder::Outbox);
        let sent = mb.system_folder(SystemFolder::Sent);
        let d = msg("d-1", &drafts, "<d1@x>", "Draft one", T0, "hello");
        let id = mb.create_draft(d).unwrap();
        assert_eq!(mb.message(&id).unwrap().send_status, SendStatus::Draft);

        // Illegal: Draft cannot be marked sent/failed directly.
        assert!(matches!(
            mb.mark_sent(&id, T0),
            Err(MailError::InvalidSendTransition(SendStatus::Draft))
        ));
        assert!(matches!(
            mb.mark_failed(&id, T0),
            Err(MailError::InvalidSendTransition(SendStatus::Draft))
        ));
        // Legal: Draft -> Queued (moves to Outbox).
        mb.queue_send(&id, T0 + 1).unwrap();
        assert_eq!(mb.message(&id).unwrap().send_status, SendStatus::Queued);
        assert_eq!(mb.message(&id).unwrap().folder_id, outbox);
        // Illegal: re-queue a queued message.
        assert!(matches!(
            mb.queue_send(&id, T0 + 2),
            Err(MailError::InvalidSendTransition(SendStatus::Queued))
        ));
        // Legal: Queued -> Failed -> Queued (retry) -> Sent.
        mb.mark_failed(&id, T0 + 3).unwrap();
        assert_eq!(mb.message(&id).unwrap().send_status, SendStatus::Failed);
        mb.queue_send(&id, T0 + 4).unwrap();
        mb.mark_sent(&id, T0 + 5).unwrap();
        assert_eq!(mb.message(&id).unwrap().send_status, SendStatus::Sent);
        assert_eq!(mb.message(&id).unwrap().folder_id, sent);
        // Terminal: Sent cannot transition anywhere.
        assert!(matches!(
            mb.queue_send(&id, T0 + 6),
            Err(MailError::InvalidSendTransition(SendStatus::Sent))
        ));

        // Validation: no recipient.
        let mut d2 = msg("d-2", &drafts, "<d2@x>", "No rcpt", T0, "x");
        d2.to = Vec::new();
        let id2 = mb.create_draft(d2).unwrap();
        assert_eq!(mb.queue_send(&id2, T0), Err(MailError::NoRecipient));
        // Validation: Q-3 cap — 101 recipients.
        let mut d3 = msg("d-3", &drafts, "<d3@x>", "Too many", T0, "x");
        d3.to = (0..101).map(|i| format!("u{i}@x")).collect();
        let id3 = mb.create_draft(d3).unwrap();
        assert_eq!(mb.queue_send(&id3, T0), Err(MailError::TooManyRecipients));
        // Validation: missing from.
        let mut d4 = msg("d-4", &drafts, "<d4@x>", "No from", T0, "x");
        d4.from = String::new();
        let id4 = mb.create_draft(d4).unwrap();
        assert_eq!(mb.queue_send(&id4, T0), Err(MailError::MissingFrom));
        // A regular received message cannot be queued.
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let rid = mb.add_message(msg("r-1", &inbox, "<r1@x>", "Recv", T0, "y")).unwrap();
        assert!(matches!(
            mb.queue_send(&rid, T0),
            Err(MailError::InvalidSendTransition(SendStatus::Regular))
        ));
    }

    #[test]
    fn size_accounting_sums() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let archive = mb.system_folder(SystemFolder::Archive);
        let mut a = msg("z-1", &inbox, "<z1@x>", "A", T0, "12345");
        a.size_bytes = 100;
        let mut b = msg("z-2", &inbox, "<z2@x>", "B", T0, "x");
        b.size_bytes = 250;
        let mut c = msg("z-3", &archive, "<z3@x>", "C", T0, "x");
        c.size_bytes = 50;
        mb.add_message(a).unwrap();
        mb.add_message(b).unwrap();
        mb.add_message(c).unwrap();
        assert_eq!(mb.folder_size(&inbox), 350);
        assert_eq!(mb.folder_size(&archive), 50);
        assert_eq!(mb.total_size(), 400);
        let by = mb.size_by_folder();
        // Every folder is reported, empty ones as zero.
        assert_eq!(by.len(), mb.folders.len());
        assert!(by.iter().any(|(f, s)| f.as_str() == "spam" && *s == 0));
        // Zero stored size is computed: body 5 bytes, no attachments.
        let mut mb2 = mailbox();
        let inbox2 = mb2.system_folder(SystemFolder::Inbox);
        let d = msg("z-4", &inbox2, "<z4@x>", "D", T0, "12345");
        mb2.add_message(d).unwrap();
        assert_eq!(mb2.total_size(), 5);
    }

    // -- PhishGuard (M-17) -------------------------------------------------

    #[test]
    fn phish_clean_message_is_clean() {
        let links = vec![MailLink {
            text: "example.com/account".into(),
            href: "https://example.com/account".into(),
        }];
        let report = analyze_phishing("Alice <alice@example.com>", None, &links);
        assert_eq!(report.verdict, PhishVerdict::Clean);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn phish_display_name_spoof_is_high() {
        let report = analyze_phishing("\"support@paypal.com\" <x@evil.example>", None, &[]);
        assert_eq!(report.verdict, PhishVerdict::HighRisk);
        assert!(matches!(
            &report.warnings[0],
            PhishWarning::DisplayNameSpoof { claimed_domain, actual_domain }
            if claimed_domain == "paypal.com" && actual_domain == "evil.example"
        ));
        // A display name claiming the sender's OWN domain is fine,
        // and an ordinary personal name never trips the rule.
        let own = analyze_phishing("Example Support <help@example.com>", None, &[]);
        assert_eq!(own.verdict, PhishVerdict::Clean);
        let personal = analyze_phishing("Dr. Smith <dr@clinic.example>", None, &[]);
        assert_eq!(personal.verdict, PhishVerdict::Clean);
    }

    #[test]
    fn phish_reply_to_mismatch_is_caution() {
        let report = analyze_phishing(
            "alice@example.com",
            Some("replies@other.example"),
            &[],
        );
        assert_eq!(report.verdict, PhishVerdict::Caution);
        assert!(matches!(&report.warnings[0], PhishWarning::ReplyToDomainMismatch { .. }));
        // A subdomain reply-to of the same domain is related, not a warning.
        let same = analyze_phishing("alice@example.com", Some("r@mail.example.com"), &[]);
        assert_eq!(same.verdict, PhishVerdict::Clean);
    }

    #[test]
    fn phish_link_text_mismatch_is_high() {
        let links = vec![MailLink {
            text: "https://bank.example/login".into(),
            href: "https://evil.example/login".into(),
        }];
        let report = analyze_phishing("a@bank.example", None, &links);
        assert_eq!(report.verdict, PhishVerdict::HighRisk);
        assert!(matches!(&report.warnings[0], PhishWarning::LinkTextMismatch { .. }));
        // Subdomain of the text host, and a www. variant, are related.
        for href in ["https://login.bank.example/", "https://www.bank.example/login"] {
            let ok = vec![MailLink { text: "bank.example".into(), href: href.into() }];
            assert_eq!(analyze_phishing("a@bank.example", None, &ok).verdict, PhishVerdict::Clean, "{href}");
        }
    }

    #[test]
    fn phish_credentials_ip_and_punycode_links() {
        let links = vec![
            MailLink { text: "sign in".into(), href: "https://bank.example@evil.example/".into() },
            MailLink { text: "mirror".into(), href: "http://192.0.2.7/login".into() },
            MailLink { text: "portal".into(), href: "https://xn--bank-9p4b.example/".into() },
        ];
        let report = analyze_phishing("a@bank.example", None, &links);
        assert_eq!(report.verdict, PhishVerdict::HighRisk);
        assert!(report.warnings.iter().any(|w| matches!(w, PhishWarning::LinkCredentialsInUrl { .. })));
        assert!(report.warnings.iter().any(|w| matches!(w, PhishWarning::LinkIpLiteralHost { .. })));
        assert!(report.warnings.iter().any(|w| matches!(w, PhishWarning::LinkPunycodeHost { .. })));
    }

    #[test]
    fn phish_html_extraction_and_message_level() {
        let html = "<p>Hi <a href=\"https://evil.example/x\">bank.example</a> and \
                    <a href='https://example.com/ok'><b>our site</b></a></p>";
        let links = extract_html_links(html);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].text, "bank.example");
        assert_eq!(links[1].text, "our site");
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        let mut m = msg("p-1", &inbox, "<p1@x>", "Hi", T0, "text");
        m.from = "notice@bank.example".into();
        m.body_html = Some(html.into());
        let report = analyze_message_phishing(&m);
        assert_eq!(report.verdict, PhishVerdict::HighRisk);
        // A text-only message has no rendered links to check.
        let mut plain = m.clone();
        plain.body_html = None;
        assert_eq!(analyze_message_phishing(&plain).verdict, PhishVerdict::Clean);
    }

    #[test]
    fn etag_stable_and_changes_on_edit() {
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        let a = msg("e-1", &inbox, "<e1@x>", "Same", T0, "body");
        let b = msg("e-2", &inbox, "<e1@x>", "Same", T0, "body");
        // ETag is a function of content, not the internal id.
        assert_eq!(a.etag(), b.etag());
        let mut c = a.clone();
        c.subject = "Different".into();
        assert_ne!(a.etag(), c.etag());
    }

    // --- M-29: remote content + read receipts ---

    #[test]
    fn remote_images_extract_only_remote_sources() {
        let html = concat!(
            "<p>hi</p>",
            "<img src=\"https://cdn.example.com/a.png\">",
            "<img src='http://img.example.org/b.jpg'>",
            "<img src=\"//static.example.net/c.png\">",
            "<img src=\"cid:logo123\">",
            "<img src=\"data:image/png;base64,AAAA\">",
            "<img src=\"/local/d.png\">",
            "<img alt=\"no src at all\">",
        );
        let images = extract_remote_images(html);
        assert_eq!(images.len(), 3);
        assert_eq!(images[0].host, "cdn.example.com");
        assert_eq!(images[1].host, "img.example.org");
        assert_eq!(images[2].host, "static.example.net");
        assert!(images.iter().all(|i| !i.tracking_pixel));
    }

    #[test]
    fn remote_content_blocked_by_default() {
        let html = "<p>x</p><img src=\"https://t.example.com/pixel.gif\" width=\"1\" height=\"1\"><img src=\"https://cdn.example.com/photo.png\" alt=\"photo\">";
        let policy = RemoteContentPolicy::new();
        let (out, report) = sanitize_remote_content(html, &policy, "News <news@sender.example>", false);
        assert_eq!(report.blocked_urls.len(), 2);
        assert_eq!(report.allowed_urls.len(), 0);
        assert_eq!(report.tracking_pixels_blocked, 1);
        assert!(!out.contains("https://"), "blocked URLs must leave the document: {out}");
        assert!(out.contains("alt=\"photo\""), "tag + alt text survive: {out}");
    }

    #[test]
    fn remote_content_per_sender_and_domain_allowance() {
        let html = "<img src=\"https://cdn.example.com/a.png\">";
        let mut by_addr = RemoteContentPolicy::new();
        by_addr.allow_sender("Alice <Alice@Example.COM>");
        let (out, report) = sanitize_remote_content(html, &by_addr, "alice@example.com", false);
        assert_eq!(out, html);
        assert_eq!(report.allowed_urls.len(), 1);
        // A different sender at the same domain is NOT covered by an
        // address allowance.
        let (_, report2) = sanitize_remote_content(html, &by_addr, "mallory@example.com", false);
        assert_eq!(report2.blocked_urls.len(), 1);
        // A domain allowance covers any sender at exactly that domain…
        let mut by_domain = RemoteContentPolicy::new();
        by_domain.allow_domain("Example.com");
        let (_, report3) = sanitize_remote_content(html, &by_domain, "anyone@example.com", false);
        assert_eq!(report3.allowed_urls.len(), 1);
        // …but never a subdomain or a lookalike suffix domain.
        let (_, report4) = sanitize_remote_content(html, &by_domain, "a@sub.example.com", false);
        assert_eq!(report4.blocked_urls.len(), 1);
        let (_, report5) = sanitize_remote_content(html, &by_domain, "a@notexample.com", false);
        assert_eq!(report5.blocked_urls.len(), 1);
    }

    #[test]
    fn remote_content_one_message_load_choice() {
        let html = "<img src=\"https://cdn.example.com/a.png\">";
        let policy = RemoteContentPolicy::new();
        let (out, report) = sanitize_remote_content(html, &policy, "stranger@elsewhere.example", true);
        assert_eq!(out, html);
        assert_eq!(report.allowed_urls.len(), 1);
        assert_eq!(report.tracking_pixels_allowed, 0);
    }

    #[test]
    fn tracking_pixel_heuristic_shapes() {
        let html = concat!(
            "<img src=\"https://t.example/1.gif\" width=\"1\" height=\"1\">",
            "<img src=\"https://t.example/2.gif\" style=\"display:none\">",
            "<img src=\"https://t.example/3.gif\" width=\"0\" height=\"0\">",
            "<img src=\"https://t.example/big.png\" width=\"600\" height=\"400\">",
            "<img src=\"https://t.example/wide.png\" width=\"1\">",
        );
        let images = extract_remote_images(html);
        let pixels: Vec<bool> = images.iter().map(|i| i.tracking_pixel).collect();
        assert_eq!(pixels, vec![true, true, true, false, false]);
    }

    #[test]
    fn read_receipt_never_automatic() {
        assert_eq!(decide_read_receipt(false, false), ReadReceiptDecision::NotRequested);
        assert_eq!(decide_read_receipt(false, true), ReadReceiptDecision::NotRequested);
        assert_eq!(decide_read_receipt(true, false), ReadReceiptDecision::RefusedNoConsent);
        assert_eq!(decide_read_receipt(true, true), ReadReceiptDecision::AllowedByReaderConsent);
    }

    #[test]
    fn sanitize_message_remote_content_uses_sender() {
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut m = msg("m-rc", &inbox, "<rc@x>", "Hi", T0, "text body");
        m.body_html = Some("<img src=\"https://t.example/p.gif\" width=\"1\" height=\"1\">".to_string());
        mb.add_message(m).unwrap();
        let stored = mb.message(&MessageId("m-rc".to_string())).unwrap();
        let policy = RemoteContentPolicy::new();
        let (out, report) = sanitize_message_remote_content(stored, &policy, false);
        assert_eq!(report.tracking_pixels_blocked, 1);
        assert!(!out.contains("https://"));
        // No HTML body → empty result, empty report.
        let mut plain = msg("m-plain", &inbox, "<p@x>", "Plain", T0, "text only");
        plain.body_html = None;
        let (out2, report2) = sanitize_message_remote_content(&plain, &policy, false);
        assert_eq!(out2, "");
        assert_eq!(report2, RemoteContentReport::default());
    }

    // --- M-30: sending quota (Q-1 recipient counting, Q-4 internal exemption) ---

    #[test]
    fn quota_counts_recipients_not_messages() {
        let policy = SendingQuotaPolicy::reference_free();
        let mut q = SendingQuota::new();
        // One message to 10 people costs 10, not 1 (Q-1).
        assert_eq!(q.record_send(&policy, 10, T0), QuotaDecision::Allowed);
        assert_eq!(q.usage(T0), (10, 10));
        // A zero-recipient record is a no-op.
        assert_eq!(q.record_send(&policy, 0, T0), QuotaDecision::Allowed);
        assert_eq!(q.usage(T0), (10, 10));
    }

    #[test]
    fn quota_hourly_limit_blocks_and_records_nothing() {
        let policy = SendingQuotaPolicy { hourly_recipient_limit: Some(5), daily_recipient_limit: None };
        let mut q = SendingQuota::new();
        assert_eq!(q.record_send(&policy, 5, T0), QuotaDecision::Allowed);
        // Exactly at the limit the next single recipient is refused…
        assert_eq!(
            q.record_send(&policy, 1, T0),
            QuotaDecision::Refused(QuotaRefusal::HourlyLimitReached)
        );
        // …and the refusal recorded nothing.
        assert_eq!(q.usage(T0), (5, 5));
        // A send that lands exactly on the limit is allowed.
        let mut q2 = SendingQuota::new();
        assert_eq!(q2.record_send(&policy, 5, T0), QuotaDecision::Allowed);
        assert_eq!(q2.usage(T0).0, 5);
    }

    #[test]
    fn quota_daily_limit_blocks_when_hourly_would_allow() {
        let policy = SendingQuotaPolicy { hourly_recipient_limit: Some(100), daily_recipient_limit: Some(12) };
        let mut q = SendingQuota::new();
        assert_eq!(q.record_send(&policy, 10, T0), QuotaDecision::Allowed);
        assert_eq!(
            q.record_send(&policy, 3, T0 + 60),
            QuotaDecision::Refused(QuotaRefusal::DailyLimitReached)
        );
        assert_eq!(q.usage(T0 + 60), (10, 10));
    }

    #[test]
    fn quota_windows_expire() {
        let policy = SendingQuotaPolicy::reference_free();
        let mut q = SendingQuota::new();
        assert_eq!(q.record_send(&policy, 50, T0), QuotaDecision::Allowed);
        // One second before the hour turns, still full.
        assert_eq!(
            q.check(&policy, 1, T0 + 3_599),
            QuotaDecision::Refused(QuotaRefusal::HourlyLimitReached)
        );
        // At T0+3600 the T0 events have left the hourly window
        // (half-open), so a fresh 50 fits the hour exactly; the
        // daily window still holds the first 50, so 50+50=100 is
        // under the daily 150. A 51st recipient in the same send
        // trips the hourly limit first.
        assert_eq!(q.check(&policy, 50, T0 + 3_600), QuotaDecision::Allowed);
        assert_eq!(
            q.check(&policy, 51, T0 + 3_600),
            QuotaDecision::Refused(QuotaRefusal::HourlyLimitReached)
        );
        // After a full day, both windows are clear.
        assert_eq!(q.usage(T0 + 86_400), (0, 0));
    }

    #[test]
    fn quota_internal_recipients_are_free() {
        let inbox = mailbox().system_folder(SystemFolder::Inbox);
        let mut m = msg("m-q", &inbox, "<q@x>", "Hi", T0, "body");
        m.to = vec![
            "teammate@own.example".to_string(),
            "Boss <boss@OWN.example>".to_string(),
            "outsider@elsewhere.example".to_string(),
            "sub@sub.own.example".to_string(),
        ];
        m.cc = vec!["second@own.example".to_string()];
        let own = vec!["own.example".to_string()];
        // to: internal, internal (display-name + case), external,
        // subdomain-external; cc: internal. External cost = 2.
        assert_eq!(external_recipient_count(&m, &own), 2);
        let policy = SendingQuotaPolicy { hourly_recipient_limit: Some(2), daily_recipient_limit: Some(2) };
        let mut q = SendingQuota::new();
        assert_eq!(q.record_message(&policy, &m, &own, T0), QuotaDecision::Allowed);
        assert_eq!(q.usage(T0), (2, 2));
    }

    // -- Attachment limits (M-26) ------------------------------------------

    fn att(name: &str, mime: &str, size: u64) -> Attachment {
        Attachment { name: name.into(), mime: mime.into(), size, blob_ref: format!("blob-{name}"), content: None }
    }

    #[test]
    fn attach_reference_policy_values_are_pinned() {
        let limits = AttachmentLimits::reference_proton();
        assert_eq!(limits.outbound_max_files, Some(100));
        assert_eq!(limits.outbound_max_total_bytes, Some(25_000_000));
        assert_eq!(limits.inbound_max_total_bytes, Some(50_000_000));
    }

    #[test]
    fn attach_empty_and_small_sets_are_accepted() {
        let limits = AttachmentLimits::reference_proton();
        assert_eq!(check_attachments(&[], &limits, AttachmentDirection::Outbound), AttachmentDecision::Accepted);
        assert_eq!(check_attachments(&[], &limits, AttachmentDirection::Inbound), AttachmentDecision::Accepted);
        let set = vec![att("a.pdf", "application/pdf", 1_000_000), att("b.png", "image/png", 2_000_000)];
        assert_eq!(attachment_total_bytes(&set), 3_000_000);
        assert_eq!(check_attachments(&set, &limits, AttachmentDirection::Outbound), AttachmentDecision::Accepted);
    }

    #[test]
    fn attach_too_many_files_refused_outbound_only() {
        let limits = AttachmentLimits { outbound_max_files: Some(2), outbound_max_total_bytes: None, inbound_max_total_bytes: None };
        let set = vec![att("1", "text/plain", 1), att("2", "text/plain", 1), att("3", "text/plain", 1)];
        assert_eq!(
            check_attachments(&set, &limits, AttachmentDirection::Outbound),
            AttachmentDecision::Refused(AttachmentRefusal::TooManyFiles { count: 3, limit: 2 })
        );
        // Q-2 states no inbound file count: the same set is
        // accepted inbound (no inbound total limit set here).
        assert_eq!(check_attachments(&set, &limits, AttachmentDirection::Inbound), AttachmentDecision::Accepted);
        // Exactly at the cap is accepted.
        assert_eq!(check_attachments(&set[..2], &limits, AttachmentDirection::Outbound), AttachmentDecision::Accepted);
    }

    #[test]
    fn attach_total_too_large_is_typed_and_exact_limit_accepted() {
        let limits = AttachmentLimits { outbound_max_files: None, outbound_max_total_bytes: Some(10), inbound_max_total_bytes: Some(20) };
        let set = vec![att("a", "application/octet-stream", 6), att("b", "application/octet-stream", 5)];
        assert_eq!(
            check_attachments(&set, &limits, AttachmentDirection::Outbound),
            AttachmentDecision::Refused(AttachmentRefusal::TotalTooLarge { direction: AttachmentDirection::Outbound, total_bytes: 11, limit_bytes: 10 })
        );
        // The same 11 bytes fit the larger inbound cap.
        assert_eq!(check_attachments(&set, &limits, AttachmentDirection::Inbound), AttachmentDecision::Accepted);
        let exact = vec![att("a", "application/octet-stream", 10)];
        assert_eq!(check_attachments(&exact, &limits, AttachmentDirection::Outbound), AttachmentDecision::Accepted);
    }

    #[test]
    fn attach_file_count_refusal_precedes_total_refusal() {
        let limits = AttachmentLimits { outbound_max_files: Some(1), outbound_max_total_bytes: Some(1), inbound_max_total_bytes: None };
        let set = vec![att("a", "text/plain", 5), att("b", "text/plain", 5)];
        assert_eq!(
            check_attachments(&set, &limits, AttachmentDirection::Outbound),
            AttachmentDecision::Refused(AttachmentRefusal::TooManyFiles { count: 2, limit: 1 })
        );
    }

    #[test]
    fn attach_message_level_and_inline_images_count() {
        let limits = AttachmentLimits::reference_proton();
        let mut mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut m = msg("m26-1", &inbox, "<m26@x>", "pics", T0, "hi");
        m.attachments = vec![
            att("photo.jpg", "image/jpeg", 20_000_000),
            att("doc.pdf", "application/pdf", 6_000_000),
        ];
        assert!(is_inline_image(&m.attachments[0]));
        assert!(!is_inline_image(&m.attachments[1]));
        // 26 MB total: over the 25 MB outbound cap (the inline
        // image counts), under the ~50 MB inbound cap.
        assert_eq!(
            check_message_attachments(&m, &limits, AttachmentDirection::Outbound),
            AttachmentDecision::Refused(AttachmentRefusal::TotalTooLarge { direction: AttachmentDirection::Outbound, total_bytes: 26_000_000, limit_bytes: 25_000_000 })
        );
        assert_eq!(check_message_attachments(&m, &limits, AttachmentDirection::Inbound), AttachmentDecision::Accepted);
    }

    #[test]
    fn retention_due_exactly_at_boundary_not_before() {
        let policy = RetentionPolicy { trash_retention_secs: Some(100), spam_retention_secs: Some(50) };
        assert!(!purge_due(SystemFolder::Trash, T0, T0 + 99, &policy));
        assert!(purge_due(SystemFolder::Trash, T0, T0 + 100, &policy));
        assert!(!purge_due(SystemFolder::Spam, T0, T0 + 49, &policy));
        assert!(purge_due(SystemFolder::Spam, T0, T0 + 50, &policy));
    }

    #[test]
    fn retention_only_trash_and_spam_purge_and_none_disables() {
        let policy = RetentionPolicy::default_schedules();
        assert!(!purge_due(SystemFolder::Inbox, T0, T0 + 999_999_999, &policy));
        assert!(!purge_due(SystemFolder::Archive, T0, T0 + 999_999_999, &policy));
        let off = RetentionPolicy { trash_retention_secs: None, spam_retention_secs: Some(0) };
        assert!(!purge_due(SystemFolder::Trash, T0, T0 + 999_999_999, &off));
        // Non-positive retention is disabled for safety.
        assert!(!purge_due(SystemFolder::Spam, T0, T0 + 999_999_999, &off));
    }

    #[test]
    fn retention_future_entry_never_due() {
        let policy = RetentionPolicy::default_schedules();
        assert!(!purge_due(SystemFolder::Trash, T0 + 10_000, T0, &policy));
    }

    #[test]
    fn retention_plan_purge_returns_only_due_in_order() {
        let policy = RetentionPolicy { trash_retention_secs: Some(100), spam_retention_secs: Some(50) };
        let entries = vec![
            (MessageId("a".into()), SystemFolder::Trash, T0),
            (MessageId("b".into()), SystemFolder::Inbox, T0 - 999_999),
            (MessageId("c".into()), SystemFolder::Spam, T0),
            (MessageId("d".into()), SystemFolder::Trash, T0 + 90),
        ];
        assert_eq!(plan_purge(&entries, T0 + 100, &policy), vec![MessageId("a".into()), MessageId("c".into())]);
    }

    #[test]
    fn restore_restorable_within_window_expired_at_boundary() {
        let policy = RetentionPolicy { trash_retention_secs: Some(100), spam_retention_secs: None };
        assert_eq!(decide_restore(SystemFolder::Trash, T0, T0 + 99, &policy), RestoreDecision::Restorable);
        assert_eq!(
            decide_restore(SystemFolder::Trash, T0, T0 + 100, &policy),
            RestoreDecision::Refused(RestoreRefusal::RetentionExpired { folder: SystemFolder::Trash, entered_at: T0, retention_secs: 100 })
        );
        // Disabled retention: restorable indefinitely.
        assert_eq!(decide_restore(SystemFolder::Spam, T0, T0 + 999_999_999, &policy), RestoreDecision::Restorable);
    }

    #[test]
    fn restore_refused_for_non_deleted_folders() {
        let policy = RetentionPolicy::default_schedules();
        assert_eq!(decide_restore(SystemFolder::Inbox, T0, T0, &policy), RestoreDecision::Refused(RestoreRefusal::NotDeleted));
        assert_eq!(decide_restore(SystemFolder::Sent, T0, T0, &policy), RestoreDecision::Refused(RestoreRefusal::NotDeleted));
    }

    #[test]
    fn plus_parse_tag_and_canonical() {
        let p = parse_plus_address("Enmanuel+Shopping@Example.COM").expect("parses");
        assert_eq!(p.base_local, "Enmanuel");
        assert_eq!(p.tag.as_deref(), Some("Shopping"));
        assert_eq!(p.domain, "example.com");
        assert_eq!(p.canonical(), "Enmanuel@example.com");
        assert_eq!(canonical_address("enmanuel+shopping@example.com").as_deref(), Some("enmanuel@example.com"));
    }

    #[test]
    fn plus_parse_no_tag_and_trailing_plus() {
        let plain = parse_plus_address("enmanuel@example.com").expect("parses");
        assert_eq!(plain.tag, None);
        assert_eq!(plain.canonical(), "enmanuel@example.com");
        // A trailing '+' with an empty tag counts as no tag.
        let trailing = parse_plus_address("enmanuel+@example.com").expect("parses");
        assert_eq!(trailing.base_local, "enmanuel");
        assert_eq!(trailing.tag, None);
    }

    #[test]
    fn plus_parse_multi_plus_tag_preserved() {
        // The tag is everything after the FIRST '+', verbatim.
        let p = parse_plus_address("enmanuel+a+b+c@example.com").expect("parses");
        assert_eq!(p.base_local, "enmanuel");
        assert_eq!(p.tag.as_deref(), Some("a+b+c"));
    }

    #[test]
    fn plus_parse_invalid_forms_and_display_name() {
        assert_eq!(parse_plus_address("not-an-address"), None);
        assert_eq!(parse_plus_address("+tag@example.com"), None);
        assert_eq!(parse_plus_address("enmanuel@"), None);
        assert_eq!(parse_plus_address("@example.com"), None);
        // A display-name wrapper is read at its bracketed address.
        let wrapped = parse_plus_address("\"Bob\" <bob+lists@example.com>").expect("parses");
        assert_eq!(wrapped.base_local, "bob");
        assert_eq!(wrapped.tag.as_deref(), Some("lists"));
    }

    #[test]
    fn plus_resolve_known_mailbox_carries_tag() {
        let boxes = vec!["enmanuel@example.com".to_string(), "team@example.com".to_string()];
        let d = resolve_plus_delivery("enmanuel+receipts@example.com", &boxes).expect("delivers");
        assert_eq!(d.mailbox, "enmanuel@example.com");
        assert_eq!(d.tag.as_deref(), Some("receipts"));
        let untagged = resolve_plus_delivery("team@example.com", &boxes).expect("delivers");
        assert_eq!(untagged.tag, None);
    }

    #[test]
    fn plus_resolve_unknown_and_case_insensitive() {
        let boxes = vec!["Enmanuel@Example.com".to_string()];
        // Matching is case-insensitive on base and domain.
        let d = resolve_plus_delivery("ENMANUEL+News@EXAMPLE.COM", &boxes).expect("delivers");
        assert_eq!(d.tag.as_deref(), Some("News"));
        // Unknown base, other domain, and garbage never deliver.
        assert_eq!(resolve_plus_delivery("nobody+x@example.com", &boxes), None);
        assert_eq!(resolve_plus_delivery("enmanuel+x@other.com", &boxes), None);
        assert_eq!(resolve_plus_delivery("garbage", &boxes), None);
    }

    #[test]
    fn plus_same_mailbox_equivalence() {
        assert!(same_mailbox("enmanuel+a@example.com", "enmanuel+b@example.com"));
        assert!(same_mailbox("Enmanuel@example.com", "enmanuel+tag@EXAMPLE.com"));
        assert!(!same_mailbox("enmanuel@example.com", "enmanuel@other.com"));
        assert!(!same_mailbox("enmanuel@example.com", "other@example.com"));
        assert!(!same_mailbox("garbage", "garbage"));
    }

    // -- Signatures + display names (M-25) ----------------------------------

    fn sig(id: &str, identity: &str, plain: &str, is_default: bool) -> Signature {
        Signature { id: id.into(), identity: identity.into(), name: id.into(), plain: plain.into(), html: None, is_default }
    }

    #[test]
    fn sig_validate_typed_refusals() {
        assert_eq!(validate_signature(&sig("a", "me@example.com", "Regards", true)), Ok(()));
        assert_eq!(validate_signature(&sig("a", "  ", "Regards", true)), Err(SignatureError::EmptyIdentity));
        assert_eq!(validate_signature(&sig("a", "me@example.com", "   ", true)), Err(SignatureError::EmptyContent));
        // An HTML-only signature is legitimate content.
        let mut html_only = sig("a", "me@example.com", "", true);
        html_only.html = Some("<b>Regards</b>".into());
        assert_eq!(validate_signature(&html_only), Ok(()));
    }

    #[test]
    fn sig_select_default_and_requested() {
        let sigs = vec![
            sig("work", "me@example.com", "Work sig", true),
            sig("short", "me@example.com", "— E", false),
            sig("other", "team@example.com", "Team sig", true),
        ];
        // No request → the identity's own default.
        assert_eq!(select_signature(&sigs, "me@example.com", None).map(|s| s.id.as_str()), Some("work"));
        // An explicit request wins over the default.
        assert_eq!(select_signature(&sigs, "me@example.com", Some("short")).map(|s| s.id.as_str()), Some("short"));
        // Identity matching is case-insensitive.
        assert_eq!(select_signature(&sigs, "ME@Example.COM", None).map(|s| s.id.as_str()), Some("work"));
    }

    #[test]
    fn sig_select_never_crosses_identity() {
        let sigs = vec![
            sig("work", "me@example.com", "Work sig", true),
            sig("other", "team@example.com", "Team sig", true),
        ];
        // Requesting another identity's signature falls back to
        // the caller's OWN default — the foreign one never leaks.
        assert_eq!(select_signature(&sigs, "me@example.com", Some("other")).map(|s| s.id.as_str()), Some("work"));
        // An identity with no signatures gets none.
        assert_eq!(select_signature(&sigs, "nobody@example.com", None), None);
        assert_eq!(select_signature(&sigs, "nobody@example.com", Some("work")), None);
    }

    #[test]
    fn sig_apply_plain_delimiter_and_idempotent() {
        let s = sig("work", "me@example.com", "Enmanuel D. Mejia\nFounder, Interstitium Labs", true);
        let once = apply_signature_plain("Hello team,", &s);
        assert_eq!(once, "Hello team,\n\n-- \nEnmanuel D. Mejia\nFounder, Interstitium Labs");
        // Re-applying (re-edit / re-send of a draft) never stacks.
        assert_eq!(apply_signature_plain(&once, &s), once);
        // An empty body is just the signature block.
        assert_eq!(apply_signature_plain("", &s), "-- \nEnmanuel D. Mejia\nFounder, Interstitium Labs");
    }

    #[test]
    fn sig_strip_supports_identity_switch() {
        let a = sig("a", "me@example.com", "Personal sig", true);
        let b = sig("b", "work@example.com", "Work sig", true);
        let composed = apply_signature_plain("Body text", &a);
        // Switching identity strips A, then applies B — no stack.
        let switched = apply_signature_plain(&strip_signature_plain(&composed, &a), &b);
        assert_eq!(switched, "Body text\n\n-- \nWork sig");
        assert!(!switched.contains("Personal sig"));
        // A body that is only a signature strips to empty, and a
        // body without the signature is untouched.
        assert_eq!(strip_signature_plain(&apply_signature_plain("", &a), &a), "");
        assert_eq!(strip_signature_plain("No signature here", &a), "No signature here");
    }

    #[test]
    fn sig_apply_html_insertion_and_absence() {
        let mut s = sig("work", "me@example.com", "Plain sig", true);
        // Plain-only signature: no markup is ever fabricated.
        assert_eq!(apply_signature_html("<body><p>Hi</p></body>", &s), None);
        s.html = Some("<div class=\"sig\">Work sig</div>".into());
        // Inserted before </body>, and re-applying is a no-op.
        let once = apply_signature_html("<body><p>Hi</p></body>", &s).expect("html applies");
        assert_eq!(once, "<body><p>Hi</p><div class=\"sig\">Work sig</div></body>");
        assert_eq!(apply_signature_html(&once, &s).as_deref(), Some(once.as_str()));
        // No </body>: appended at the end.
        assert_eq!(apply_signature_html("<p>Hi</p>", &s).as_deref(), Some("<p>Hi</p><div class=\"sig\">Work sig</div>"));
    }

    #[test]
    fn sig_format_sender_quoting_and_injection() {
        assert_eq!(format_sender("me@example.com", None).as_deref(), Ok("me@example.com"));
        assert_eq!(format_sender("me@example.com", Some("  ")).as_deref(), Ok("me@example.com"));
        assert_eq!(format_sender("me@example.com", Some("Enmanuel D. Mejia")).as_deref(), Ok("\"Enmanuel D. Mejia\" <me@example.com>"));
        // Quotes inside a name are escaped, not structural.
        assert_eq!(format_sender("me@example.com", Some("E \"Hana\" M")).as_deref(), Ok("\"E \\\"Hana\\\" M\" <me@example.com>"));
        // CR/LF in a display name is refused typed, never folded.
        assert_eq!(format_sender("me@example.com", Some("Evil\r\nBcc: x@y.z")), Err(SignatureError::HeaderInjection));
    }

    // -- Vacation responder (M-9) ---------------------------------------------

    fn vac_cfg() -> VacationConfig {
        VacationConfig::new("I am away and will reply on my return.")
    }

    fn vac_trigger(sender: &str) -> VacationTrigger {
        VacationTrigger {
            sender: sender.to_string(),
            auto_submitted: None,
            precedence: None,
            has_list_id: false,
        }
    }

    #[test]
    fn vac_disabled_and_window() {
        let account = "me@example.com";
        let trig = vac_trigger("alice@example.com");
        let mut cfg = vac_cfg();
        cfg.enabled = false;
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Skip(VacationSkip::Disabled));
        // The window is starts_at <= now < ends_at.
        let mut cfg = vac_cfg();
        cfg.starts_at = Some(T0 + 60);
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Skip(VacationSkip::NotYetActive));
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0 + 60), VacationDecision::Reply);
        cfg.starts_at = None;
        cfg.ends_at = Some(T0 + 60);
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0 + 59), VacationDecision::Reply);
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0 + 60), VacationDecision::Skip(VacationSkip::Expired));
    }

    #[test]
    fn vac_happy_path_replies() {
        let cfg = vac_cfg();
        assert_eq!(
            decide_vacation(&cfg, "me@example.com", &vac_trigger("alice@example.com"), &[], T0),
            VacationDecision::Reply
        );
        // Display-name wrapped senders are read at the address.
        assert_eq!(
            decide_vacation(&cfg, "me@example.com", &vac_trigger("\"Alice\" <alice@example.com>"), &[], T0),
            VacationDecision::Reply
        );
    }

    #[test]
    fn vac_loop_guards() {
        let cfg = vac_cfg();
        let account = "me@example.com";
        // Any Auto-Submitted value other than "no" silences the reply.
        let mut trig = vac_trigger("bot@example.com");
        trig.auto_submitted = Some("auto-replied".into());
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Skip(VacationSkip::AutoSubmitted));
        trig.auto_submitted = Some(" No ".into());
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Reply);
        // Bulk / junk / list precedence silences; ordinary precedence does not.
        for prec in ["bulk", "Junk", " list "] {
            let mut trig = vac_trigger("news@example.com");
            trig.precedence = Some(prec.into());
            assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Skip(VacationSkip::BulkOrListPrecedence));
        }
        let mut trig = vac_trigger("alice@example.com");
        trig.precedence = Some("first-class".into());
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Reply);
        // A List-Id silences even an ordinary-looking sender.
        trig.has_list_id = true;
        assert_eq!(decide_vacation(&cfg, account, &trig, &[], T0), VacationDecision::Skip(VacationSkip::MailingList));
    }

    #[test]
    fn vac_own_and_empty_sender() {
        let cfg = vac_cfg();
        let account = "me@example.com";
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("ME@Example.com"), &[], T0),
            VacationDecision::Skip(VacationSkip::OwnAddress)
        );
        // A plus-addressed form of the account is still the account.
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("me+self@example.com"), &[], T0),
            VacationDecision::Skip(VacationSkip::OwnAddress)
        );
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("  "), &[], T0),
            VacationDecision::Skip(VacationSkip::EmptySender)
        );
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("not-an-address"), &[], T0),
            VacationDecision::Skip(VacationSkip::EmptySender)
        );
    }

    #[test]
    fn vac_interval_per_sender_and_boundary() {
        let cfg = vac_cfg(); // default interval: 7 days
        let account = "me@example.com";
        let day = 86_400i64;
        let history = vec![("alice@example.com".to_string(), T0)];
        // One day later: still inside the interval.
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("alice@example.com"), &history, T0 + day),
            VacationDecision::Skip(VacationSkip::RecentlySent)
        );
        // A plus-addressed form of the same sender shares the interval.
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("alice+lists@example.com"), &history, T0 + day),
            VacationDecision::Skip(VacationSkip::RecentlySent)
        );
        // Exactly at the 7-day boundary the sender is due again.
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("alice@example.com"), &history, T0 + 7 * day),
            VacationDecision::Reply
        );
        // A different sender is unaffected by Alice's history.
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("bob@example.com"), &history, T0 + day),
            VacationDecision::Reply
        );
        // A history timestamp in the future suppresses, never counts as long ago.
        let future = vec![("alice@example.com".to_string(), T0 + day)];
        assert_eq!(
            decide_vacation(&cfg, account, &vac_trigger("alice@example.com"), &future, T0),
            VacationDecision::Skip(VacationSkip::RecentlySent)
        );
    }

    #[test]
    fn vac_validate_typed_refusals() {
        assert_eq!(validate_vacation(&vac_cfg()), Ok(()));
        let mut cfg = vac_cfg();
        cfg.body = "   ".into();
        assert_eq!(validate_vacation(&cfg), Err(VacationError::EmptyBody));
        // A zero interval is refused even while disabled: enabling a
        // stored configuration never activates a broken one.
        let mut cfg = vac_cfg();
        cfg.interval_days = 0;
        cfg.enabled = false;
        assert_eq!(validate_vacation(&cfg), Err(VacationError::ZeroInterval));
    }

    #[test]
    fn vac_reply_subject_rules() {
        let mut cfg = vac_cfg();
        // A configured subject wins verbatim.
        cfg.subject = Some("Away until Monday".into());
        assert_eq!(vacation_reply_subject(&cfg, "Hello"), "Away until Monday");
        // Unconfigured: a Re: form that never doubles.
        cfg.subject = None;
        assert_eq!(vacation_reply_subject(&cfg, "Hello"), "Re: Hello");
        assert_eq!(vacation_reply_subject(&cfg, "Re: Hello"), "Re: Hello");
        assert_eq!(vacation_reply_subject(&cfg, "re: Hello"), "re: Hello");
        assert_eq!(vacation_reply_subject(&cfg, "  "), "Re: (no subject)");
        // An empty configured subject falls back to the Re: form.
        cfg.subject = Some("   ".into());
        assert_eq!(vacation_reply_subject(&cfg, "Hello"), "Re: Hello");
    }

    fn m24_groups() -> Vec<ContactGroup> {
        vec![
            ContactGroup { name: "Team".to_string(), members: vec!["alice@example.com".to_string(), "Core".to_string()] },
            ContactGroup { name: "Core".to_string(), members: vec!["bob@example.com".to_string(), "carol@example.com".to_string()] },
        ]
    }

    #[test]
    fn m24_group_expansion_nested_and_ordered() {
        let out = expand_recipients(&["Team".to_string()], &m24_groups()).unwrap();
        assert_eq!(out, vec!["alice@example.com", "bob@example.com", "carol@example.com"]);
    }

    #[test]
    fn m24_expansion_dedups_case_insensitively() {
        let out = expand_recipients(
            &["ALICE@example.com".to_string(), "Team".to_string(), "alice@EXAMPLE.com".to_string()],
            &m24_groups(),
        )
        .unwrap();
        assert_eq!(out, vec!["ALICE@example.com", "bob@example.com", "carol@example.com"]);
    }

    #[test]
    fn m24_unknown_group_and_invalid_address_typed() {
        assert_eq!(
            expand_recipients(&["Nope".to_string()], &m24_groups()),
            Err(RecipientError::UnknownGroup("Nope".to_string()))
        );
        assert_eq!(
            expand_recipients(&["bad@".to_string()], &m24_groups()),
            Err(RecipientError::InvalidAddress("bad@".to_string()))
        );
    }

    #[test]
    fn m24_group_cycle_refused_typed() {
        let groups = vec![
            ContactGroup { name: "A".to_string(), members: vec!["B".to_string()] },
            ContactGroup { name: "B".to_string(), members: vec!["A".to_string()] },
        ];
        assert_eq!(
            expand_recipients(&["A".to_string()], &groups),
            Err(RecipientError::GroupCycle(vec!["A".to_string(), "B".to_string(), "A".to_string()]))
        );
    }

    #[test]
    fn m24_empty_group_refused_typed() {
        let groups = vec![ContactGroup { name: "Empty".to_string(), members: Vec::new() }];
        assert_eq!(
            expand_recipients(&["Empty".to_string()], &groups),
            Err(RecipientError::EmptyGroup("Empty".to_string()))
        );
    }

    #[test]
    fn m24_autocomplete_ranking_and_groups() {
        let contacts = vec![
            ContactEntry { name: "Zed Alice".to_string(), email: "zed@example.com".to_string() },
            ContactEntry { name: "Alice A".to_string(), email: "alicea@example.com".to_string() },
            ContactEntry { name: "Bob".to_string(), email: "alicebob@example.com".to_string() },
        ];
        let out = autocomplete_contacts("alice", &contacts, &m24_groups(), 10);
        let labels: Vec<&str> = out.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, vec!["Alice A", "Bob", "Zed Alice"]);
        let team = autocomplete_contacts("te", &contacts, &m24_groups(), 10);
        assert_eq!(team.len(), 1);
        assert!(team[0].is_group && team[0].address.is_none());
    }

    #[test]
    fn m24_autocomplete_empty_query_and_limit() {
        let contacts = vec![ContactEntry { name: "Alice".to_string(), email: "alice@example.com".to_string() }];
        assert!(autocomplete_contacts("", &contacts, &m24_groups(), 10).is_empty());
        assert!(autocomplete_contacts("  ", &contacts, &m24_groups(), 10).is_empty());
        assert!(autocomplete_contacts("a", &contacts, &m24_groups(), 0).is_empty());
        assert_eq!(autocomplete_contacts("a", &contacts, &m24_groups(), 1).len(), 1);
        assert!(autocomplete_contacts("nomatch", &contacts, &m24_groups(), 10).is_empty());
    }

    fn m7_mailboxes() -> Vec<String> {
        vec!["alice@example.com".to_string(), "postmaster@example.com".to_string()]
    }

    fn m7_configs() -> Vec<DomainCatchAll> {
        vec![DomainCatchAll {
            domain: "example.com".to_string(),
            catch_all_mailbox: Some("postmaster@example.com".to_string()),
        }]
    }

    #[test]
    fn m7_direct_match_wins_over_catch_all() {
        // A known mailbox delivers directly — catch-all never
        // engages — and the catch-all mailbox itself is an
        // ordinary direct mailbox when addressed.
        assert_eq!(
            resolve_catch_all_delivery("alice+news@example.com", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::Direct { mailbox: "alice@example.com".to_string(), tag: Some("news".to_string()) }
        );
        assert_eq!(
            resolve_catch_all_delivery("Postmaster@Example.COM", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::Direct { mailbox: "Postmaster@example.com".to_string(), tag: None }
        );
    }

    #[test]
    fn m7_unknown_local_part_lands_in_catch_all() {
        // Q-8: a never-existent local part — and equally a
        // deleted one, indistinguishable at delivery time —
        // lands in the catch-all mailbox with the original
        // recipient preserved.
        assert_eq!(
            resolve_catch_all_delivery("never-existed@example.com", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::CatchAll {
                mailbox: "postmaster@example.com".to_string(),
                original_recipient: "never-existed@example.com".to_string(),
                tag: None,
            }
        );
    }

    #[test]
    fn m7_catch_all_carries_plus_tag() {
        assert_eq!(
            resolve_catch_all_delivery("nobody+news@example.com", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::CatchAll {
                mailbox: "postmaster@example.com".to_string(),
                original_recipient: "nobody+news@example.com".to_string(),
                tag: Some("news".to_string()),
            }
        );
    }

    #[test]
    fn m7_no_config_or_disabled_is_undeliverable() {
        assert_eq!(
            resolve_catch_all_delivery("nobody@example.com", &m7_mailboxes(), &[]),
            CatchAllDelivery::Undeliverable
        );
        let disabled = vec![DomainCatchAll { domain: "example.com".to_string(), catch_all_mailbox: None }];
        assert_eq!(
            resolve_catch_all_delivery("nobody@example.com", &m7_mailboxes(), &disabled),
            CatchAllDelivery::Undeliverable
        );
        assert_eq!(
            resolve_catch_all_delivery("not-an-address", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::Undeliverable
        );
    }

    #[test]
    fn m7_other_domain_and_subdomain_never_caught() {
        assert_eq!(
            resolve_catch_all_delivery("nobody@other.org", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::Undeliverable
        );
        assert_eq!(
            resolve_catch_all_delivery("nobody@sub.example.com", &m7_mailboxes(), &m7_configs()),
            CatchAllDelivery::Undeliverable
        );
    }

    #[test]
    fn m7_catch_all_target_must_be_known_mailbox() {
        let ghost = vec![DomainCatchAll {
            domain: "example.com".to_string(),
            catch_all_mailbox: Some("ghost@example.com".to_string()),
        }];
        assert_eq!(
            resolve_catch_all_delivery("nobody@example.com", &m7_mailboxes(), &ghost),
            CatchAllDelivery::Undeliverable
        );
    }

    #[test]
    fn m7_validate_typed_refusals() {
        assert_eq!(
            validate_catch_all(&DomainCatchAll { domain: "  ".to_string(), catch_all_mailbox: None }),
            Err(CatchAllError::EmptyDomain)
        );
        assert_eq!(
            validate_catch_all(&DomainCatchAll { domain: "alice@example.com".to_string(), catch_all_mailbox: None }),
            Err(CatchAllError::InvalidDomain("alice@example.com".to_string()))
        );
        assert_eq!(
            validate_catch_all(&DomainCatchAll { domain: "nodot".to_string(), catch_all_mailbox: None }),
            Err(CatchAllError::InvalidDomain("nodot".to_string()))
        );
        assert_eq!(
            validate_catch_all(&DomainCatchAll {
                domain: "example.com".to_string(),
                catch_all_mailbox: Some("bad@".to_string()),
            }),
            Err(CatchAllError::InvalidCatchAllAddress("bad@".to_string()))
        );
        assert_eq!(
            validate_catch_all(&DomainCatchAll {
                domain: "example.com".to_string(),
                catch_all_mailbox: Some("postmaster@other.org".to_string()),
            }),
            Err(CatchAllError::CatchAllDomainMismatch {
                domain: "example.com".to_string(),
                catch_all_domain: "other.org".to_string(),
            })
        );
        // Disabled and correctly-configured catch-alls pass.
        assert!(validate_catch_all(&DomainCatchAll { domain: "example.com".to_string(), catch_all_mailbox: None }).is_ok());
        assert!(validate_catch_all(&m7_configs()[0]).is_ok());
    }

    fn m6_domains() -> Vec<CustomDomain> {
        vec![
            CustomDomain { domain: "example.com".to_string(), enabled: true, is_primary: true, catch_all_mailbox: Some("postmaster@example.com".to_string()) },
            CustomDomain { domain: "Example.ORG".to_string(), enabled: true, is_primary: false, catch_all_mailbox: Some("inbox@example.org".to_string()) },
            CustomDomain { domain: "disabled.net".to_string(), enabled: false, is_primary: false, catch_all_mailbox: None },
        ]
    }

    #[test]
    fn m6_valid_multi_domain_set_passes() {
        assert!(validate_custom_domains(&m6_domains()).is_ok());
        assert!(validate_custom_domains(&[]).is_ok());
    }

    #[test]
    fn m6_duplicate_domain_refused_case_insensitively() {
        let mut ds = m6_domains();
        ds.push(CustomDomain { domain: "EXAMPLE.com".to_string(), enabled: true, is_primary: false, catch_all_mailbox: None });
        assert_eq!(validate_custom_domains(&ds), Err(CustomDomainError::DuplicateDomain("example.com".to_string())));
    }

    #[test]
    fn m6_multiple_primaries_refused() {
        let mut ds = m6_domains();
        ds[1].is_primary = true;
        assert_eq!(validate_custom_domains(&ds), Err(CustomDomainError::MultiplePrimaries));
    }

    #[test]
    fn m6_invalid_domains_and_catch_all_refused() {
        let bad = vec![CustomDomain { domain: "nodot".to_string(), enabled: true, is_primary: false, catch_all_mailbox: None }];
        assert_eq!(validate_custom_domains(&bad), Err(CustomDomainError::InvalidDomain("nodot".to_string())));
        let empty = vec![CustomDomain { domain: "  ".to_string(), enabled: true, is_primary: false, catch_all_mailbox: None }];
        assert_eq!(validate_custom_domains(&empty), Err(CustomDomainError::EmptyDomain));
        let mismatch = vec![CustomDomain { domain: "example.com".to_string(), enabled: true, is_primary: false, catch_all_mailbox: Some("postmaster@other.org".to_string()) }];
        assert_eq!(
            validate_custom_domains(&mismatch),
            Err(CustomDomainError::CatchAllDomainMismatch { domain: "example.com".to_string(), catch_all_domain: "other.org".to_string() })
        );
    }

    #[test]
    fn m6_find_domain_exact_enabled_only() {
        let ds = m6_domains();
        assert_eq!(find_custom_domain("EXAMPLE.COM", &ds).map(|d| d.domain.as_str()), Some("example.com"));
        assert!(find_custom_domain("sub.example.com", &ds).is_none());
        assert!(find_custom_domain("disabled.net", &ds).is_none());
        assert!(find_custom_domain("unknown.io", &ds).is_none());
        assert!(address_on_custom_domain("alice+tag@example.org", &ds));
        assert!(!address_on_custom_domain("alice@disabled.net", &ds));
        assert!(!address_on_custom_domain("not-an-address", &ds));
    }

    #[test]
    fn m6_primary_domain() {
        let ds = m6_domains();
        assert_eq!(primary_custom_domain(&ds).map(|d| d.domain.as_str()), Some("example.com"));
        let none_primary: Vec<CustomDomain> = ds.iter().cloned().map(|mut d| { d.is_primary = false; d }).collect();
        assert!(primary_custom_domain(&none_primary).is_none());
    }

    #[test]
    fn m6_catch_all_configs_feed_m7_resolution_per_domain() {
        let ds = m6_domains();
        let configs = catch_all_configs(&ds);
        // Disabled domain contributes nothing.
        assert_eq!(configs.len(), 2);
        let mailboxes = vec!["postmaster@example.com".to_string(), "inbox@example.org".to_string()];
        assert_eq!(
            resolve_catch_all_delivery("nobody@example.org", &mailboxes, &configs),
            CatchAllDelivery::CatchAll { mailbox: "inbox@example.org".to_string(), original_recipient: "nobody@example.org".to_string(), tag: None }
        );
        assert_eq!(
            resolve_catch_all_delivery("nobody@example.com", &mailboxes, &configs),
            CatchAllDelivery::CatchAll { mailbox: "postmaster@example.com".to_string(), original_recipient: "nobody@example.com".to_string(), tag: None }
        );
        assert_eq!(resolve_catch_all_delivery("nobody@disabled.net", &mailboxes, &configs), CatchAllDelivery::Undeliverable);
    }

    // ---- M-8 filters ----

    fn rule(id: &str, conds: Vec<FilterCondition>, acts: Vec<FilterAction>) -> FilterRule {
        FilterRule { id: id.into(), name: id.into(), enabled: true, match_all: true, conditions: conds, actions: acts, stop_processing: false }
    }

    #[test]
    fn m8_sender_rule_moves_and_labels() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let m = msg("f1", &inbox, "<f1@x>", "Hello", T0, "body");
        let r = rule("r1", vec![FilterCondition::FromContains("ALICE@".into())], vec![FilterAction::MoveToFolder(FolderId("work".into())), FilterAction::ApplyLabel(LabelId("l1".into()))]);
        assert!(validate_filter_rule(&r).is_ok());
        assert!(filter_matches(&r, &m));
        let out = evaluate_filters(&m, &[r]);
        assert_eq!(out.matched_rule_ids, vec!["r1".to_string()]);
        assert_eq!(out.move_to_folder, Some(FolderId("work".into())));
        assert_eq!(out.label_ids, vec![LabelId("l1".into())]);
        assert!(!out.delete);
    }

    #[test]
    fn m8_all_vs_any_and_disabled() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let m = msg("f2", &inbox, "<f2@x>", "Invoice 42", T0, "please pay");
        let conds = vec![FilterCondition::SubjectContains("invoice".into()), FilterCondition::BodyContains("lottery".into())];
        let mut all = rule("all", conds.clone(), vec![FilterAction::MarkRead]);
        assert!(!filter_matches(&all, &m));
        all.match_all = false;
        assert!(filter_matches(&all, &m));
        all.enabled = false;
        assert!(!filter_matches(&all, &m));
        assert!(evaluate_filters(&m, &[all]).matched_rule_ids.is_empty());
    }

    #[test]
    fn m8_attachment_conditions() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut m = msg("f3", &inbox, "<f3@x>", "Doc", T0, "see attached");
        m.attachments.push(Attachment { name: "Report.PDF".into(), mime: "application/pdf".into(), size: 10, blob_ref: "b1".into(), content: None });
        let r = rule("att", vec![FilterCondition::HasAttachment(true), FilterCondition::AttachmentNameContains("report".into()), FilterCondition::AttachmentMimeIs("APPLICATION/PDF".into())], vec![FilterAction::MarkStarred]);
        assert!(filter_matches(&r, &m));
        let no_att = rule("noatt", vec![FilterCondition::HasAttachment(false)], vec![FilterAction::MarkRead]);
        assert!(!filter_matches(&no_att, &m));
        let out = evaluate_filters(&m, &[r]);
        assert!(out.mark_starred);
    }

    #[test]
    fn m8_recipient_and_exact_matches() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let mut m = msg("f4", &inbox, "<f4@x>", "Exact Subject", T0, "body");
        m.from = "Alice <alice@example.com>".into();
        m.cc = vec!["team@example.com".into()];
        let r = rule("exact", vec![FilterCondition::FromIs("alice@example.com".into()), FilterCondition::RecipientContains("TEAM@".into()), FilterCondition::SubjectIs("exact subject".into())], vec![FilterAction::MarkRead]);
        assert!(filter_matches(&r, &m));
        let wrong = rule("wrong", vec![FilterCondition::SubjectIs("other".into())], vec![FilterAction::MarkRead]);
        assert!(!filter_matches(&wrong, &m));
    }

    #[test]
    fn m8_stop_processing_and_last_move_wins() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let m = msg("f5", &inbox, "<f5@x>", "News", T0, "daily news");
        let mut r1 = rule("first", vec![FilterCondition::BodyContains("news".into())], vec![FilterAction::MoveToFolder(FolderId("a".into()))]);
        r1.stop_processing = true;
        let r2 = rule("second", vec![FilterCondition::BodyContains("news".into())], vec![FilterAction::MoveToFolder(FolderId("b".into())), FilterAction::Delete]);
        let out = evaluate_filters(&m, &[r1, r2]);
        assert_eq!(out.matched_rule_ids, vec!["first".to_string()]);
        assert_eq!(out.move_to_folder, Some(FolderId("a".into())));
        assert!(out.stopped && !out.delete);
        // Without stop, both run and the last move wins.
        let mut r1b = rule("first", vec![FilterCondition::BodyContains("news".into())], vec![FilterAction::MoveToFolder(FolderId("a".into()))]);
        r1b.stop_processing = false;
        let out2 = evaluate_filters(&m, &[r1b, rule("second", vec![FilterCondition::BodyContains("news".into())], vec![FilterAction::MoveToFolder(FolderId("b".into()))])]);
        assert_eq!(out2.move_to_folder, Some(FolderId("b".into())));
    }

    #[test]
    fn m8_forward_dedup_and_delete_reported() {
        let mb = mailbox();
        let inbox = mb.system_folder(SystemFolder::Inbox);
        let m = msg("f6", &inbox, "<f6@x>", "Alert", T0, "alert body");
        let r1 = rule("fw1", vec![FilterCondition::SubjectContains("alert".into())], vec![FilterAction::ForwardTo("ops@example.com".into())]);
        let r2 = rule("fw2", vec![FilterCondition::BodyContains("alert".into())], vec![FilterAction::ForwardTo("OPS@example.com".into()), FilterAction::Delete]);
        let out = evaluate_filters(&m, &[r1, r2]);
        assert_eq!(out.forward_to, vec!["ops@example.com".to_string()]);
        assert!(out.delete);
        assert_eq!(out.matched_rule_ids.len(), 2);
    }

    #[test]
    fn m8_validation_refuses_typed() {
        let mut r = rule("", vec![FilterCondition::SubjectContains("x".into())], vec![FilterAction::MarkRead]);
        assert_eq!(validate_filter_rule(&r), Err(FilterError::EmptyId));
        r.id = "ok".into(); r.name = "ok".into(); r.conditions.clear();
        assert_eq!(validate_filter_rule(&r), Err(FilterError::NoConditions));
        r.conditions = vec![FilterCondition::SubjectContains("  ".into())];
        assert_eq!(validate_filter_rule(&r), Err(FilterError::EmptyPattern));
        r.conditions = vec![FilterCondition::SubjectContains("x".into())];
        r.actions = vec![FilterAction::ForwardTo("not-an-address".into())];
        assert_eq!(validate_filter_rule(&r), Err(FilterError::InvalidForwardAddress("not-an-address".into())));
        r.actions.clear();
        assert_eq!(validate_filter_rule(&r), Err(FilterError::NoActions));
    }


    // ---- M-18 sender authentication ----

    #[test]
    fn m18_parse_defaults_and_roundtrip() {
        let rec = parse_dmarc_record("Example.COM", "v=DMARC1; p=reject").unwrap();
        assert_eq!(rec.domain, "example.com");
        assert_eq!(rec.policy, DmarcPolicy::Reject);
        assert_eq!(rec.subdomain_policy, DmarcPolicy::Reject);
        assert_eq!(rec.pct, 100);
        assert_eq!(rec.adkim, AlignmentMode::Relaxed);
        assert_eq!(rec.aspf, AlignmentMode::Relaxed);
        let rendered = render_dmarc_record(&rec);
        assert_eq!(parse_dmarc_record("example.com", &rendered).unwrap(), rec);
        let full = parse_dmarc_record("example.com", "v=DMARC1; p=quarantine; sp=none; pct=50; adkim=s; rua=mailto:d@example.com").unwrap();
        assert_eq!(full.subdomain_policy, DmarcPolicy::None);
        assert_eq!(full.pct, 50);
        assert_eq!(full.adkim, AlignmentMode::Strict);
    }

    #[test]
    fn m18_parse_refusals_typed() {
        assert_eq!(parse_dmarc_record("", "v=DMARC1; p=none"), Err(DmarcError::EmptyDomain));
        assert_eq!(parse_dmarc_record("example.com", "p=reject"), Err(DmarcError::MissingVersion));
        assert_eq!(parse_dmarc_record("example.com", "v=DMARC1"), Err(DmarcError::MissingPolicy));
        assert_eq!(parse_dmarc_record("example.com", "v=DMARC1; p=destroy"), Err(DmarcError::UnknownPolicy("destroy".into())));
        assert_eq!(parse_dmarc_record("example.com", "v=DMARC1; p=none; pct=101"), Err(DmarcError::InvalidPct("101".into())));
        assert_eq!(parse_dmarc_record("example.com", "v=DMARC1; p=none; aspf=x"), Err(DmarcError::InvalidAlignment("x".into())));
    }

    #[test]
    fn m18_alignment_relaxed_vs_strict() {
        assert!(domains_aligned("mail.example.com", "example.com", AlignmentMode::Relaxed));
        assert!(!domains_aligned("mail.example.com", "example.com", AlignmentMode::Strict));
        assert!(domains_aligned("EXAMPLE.com", "example.com", AlignmentMode::Strict));
        assert!(!domains_aligned("example.com.evil.net", "example.com", AlignmentMode::Relaxed));
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
    }

    #[test]
    fn m18_pass_via_aligned_spf() {
        let rec = parse_dmarc_record("example.com", "v=DMARC1; p=reject").unwrap();
        let v = evaluate_dmarc("example.com", (SpfResult::Pass, "mail.example.com"), &[], Some(&rec), 0);
        assert_eq!(v.outcome, DmarcOutcome::Pass);
        assert_eq!(v.disposition, DmarcDisposition::Accept);
        assert!(v.spf_aligned && !v.dkim_aligned);
        // SPF passes but for an unrelated domain: no alignment, no pass.
        let v2 = evaluate_dmarc("example.com", (SpfResult::Pass, "other.net"), &[], Some(&rec), 0);
        assert_eq!(v2.outcome, DmarcOutcome::Fail);
        assert!(!v2.spf_aligned);
    }

    #[test]
    fn m18_pass_via_aligned_dkim_despite_spf_fail() {
        let rec = parse_dmarc_record("example.com", "v=DMARC1; p=reject; adkim=s").unwrap();
        let sigs = vec![("other.net".to_string(), DkimResult::Pass), ("example.com".to_string(), DkimResult::Pass)];
        let v = evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &sigs, Some(&rec), 0);
        assert_eq!(v.outcome, DmarcOutcome::Pass);
        assert!(v.dkim_aligned);
        // Strict adkim: a subdomain signature does not align.
        let sub = vec![("mail.example.com".to_string(), DkimResult::Pass)];
        let v2 = evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &sub, Some(&rec), 0);
        assert_eq!(v2.outcome, DmarcOutcome::Fail);
        // A failed signature never aligns even on the exact domain.
        let failed = vec![("example.com".to_string(), DkimResult::Fail)];
        assert_eq!(evaluate_dmarc("example.com", (SpfResult::None, ""), &failed, Some(&rec), 0).outcome, DmarcOutcome::Fail);
    }

    #[test]
    fn m18_fail_dispositions_and_subdomain_policy() {
        let rec = parse_dmarc_record("example.com", "v=DMARC1; p=reject; sp=quarantine").unwrap();
        let v = evaluate_dmarc("example.com", (SpfResult::SoftFail, "example.com"), &[], Some(&rec), 0);
        assert_eq!(v.disposition, DmarcDisposition::Reject);
        assert!(v.policy_applied);
        let sub = evaluate_dmarc("news.example.com", (SpfResult::Fail, "news.example.com"), &[], Some(&rec), 0);
        assert_eq!(sub.outcome, DmarcOutcome::Fail);
        assert_eq!(sub.disposition, DmarcDisposition::Quarantine);
        let none_rec = parse_dmarc_record("example.com", "v=DMARC1; p=none").unwrap();
        assert_eq!(evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &[], Some(&none_rec), 0).disposition, DmarcDisposition::Accept);
    }

    #[test]
    fn m18_no_record_and_pct_sampling() {
        let v = evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &[], None, 0);
        assert_eq!(v.outcome, DmarcOutcome::NoPolicy);
        assert_eq!(v.disposition, DmarcDisposition::Accept);
        let rec = parse_dmarc_record("example.com", "v=DMARC1; p=reject; pct=50").unwrap();
        let inside = evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &[], Some(&rec), 49);
        assert!(inside.policy_applied && inside.disposition == DmarcDisposition::Reject);
        let outside = evaluate_dmarc("example.com", (SpfResult::Fail, "example.com"), &[], Some(&rec), 50);
        assert!(!outside.policy_applied && outside.disposition == DmarcDisposition::Accept);
        assert_eq!(outside.outcome, DmarcOutcome::Fail);
    }

    // ---- M-20 WKD / OpenPGP interop ----

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn m20_sha1_rfc3174_vectors() {
        assert_eq!(hex(&sha1_digest(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex(&sha1_digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hex(&sha1_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(hex(&sha1_digest(&million)), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    #[test]
    fn m20_wkd_hash_matches_draft_example() {
        // The WKD draft's worked example: joe.doe@example.org.
        assert_eq!(
            wkd_hashed_local_part("joe.doe@example.org").unwrap(),
            "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
        );
        assert_eq!(wkd_hashed_local_part("joe.doe@example.org").unwrap().len(), 32);
    }

    #[test]
    fn m20_wkd_urls_advanced_and_direct() {
        let urls = wkd_lookup_urls("joe.doe@example.org").unwrap();
        assert_eq!(
            urls.advanced_url,
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=joe.doe"
        );
        assert_eq!(
            urls.direct_url,
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=joe.doe"
        );
        assert_eq!(urls.local_part, "joe.doe");
        assert_eq!(urls.domain, "example.org");
    }

    #[test]
    fn m20_wkd_display_name_and_case() {
        // The hash is over the lower-cased local part, so case
        // and a display-name wrapper change nothing.
        let urls = wkd_lookup_urls("Joe Doe <Joe.Doe@Example.ORG>").unwrap();
        assert_eq!(urls.hashed_local_part, "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(urls.domain, "example.org");
        assert!(urls.direct_url.ends_with("?l=joe.doe"));
    }

    #[test]
    fn m20_wkd_refusals_typed() {
        assert_eq!(wkd_lookup_urls(""), Err(WkdError::EmptyAddress));
        assert_eq!(wkd_lookup_urls("   "), Err(WkdError::EmptyAddress));
        assert_eq!(wkd_lookup_urls("joe.doe"), Err(WkdError::MissingAt));
        assert_eq!(wkd_lookup_urls("a@b@example.org"), Err(WkdError::MultipleAt));
        assert_eq!(wkd_lookup_urls("@example.org"), Err(WkdError::EmptyLocalPart));
        assert_eq!(wkd_lookup_urls("joe@"), Err(WkdError::EmptyDomain));
    }

    #[test]
    fn m20_wkd_percent_encoding() {
        let urls = wkd_lookup_urls("joe+tag@example.org").unwrap();
        assert!(urls.direct_url.ends_with("?l=joe%2Btag"));
        // The hash covers the full local part, tag included.
        assert_ne!(urls.hashed_local_part, "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
    }

    #[test]
    fn m20_decide_pgp_send() {
        let local = decide_pgp_send(Some("abcd 1234"), Some("ffff 0000"));
        assert_eq!(
            local,
            PgpSendDecision::Encrypt {
                fingerprint: "ABCD1234".into(),
                source: PgpKeySource::LocalKeyring
            }
        );
        let wkd = decide_pgp_send(None, Some("ffff0000"));
        assert_eq!(
            wkd,
            PgpSendDecision::Encrypt {
                fingerprint: "FFFF0000".into(),
                source: PgpKeySource::WebKeyDirectory
            }
        );
        assert_eq!(decide_pgp_send(None, None), PgpSendDecision::SendUnencryptedNoKey);
        assert_eq!(
            decide_pgp_send(Some("  "), Some("")),
            PgpSendDecision::SendUnencryptedNoKey
        );
    }

    #[test]
    fn m19_internal_recipient_is_end_to_end() {
        let class = classify_outbound_send(
            true,
            &PgpSendDecision::SendUnencryptedNoKey,
            false,
        );
        assert_eq!(class, MailEncryptionClass::InternalEndToEnd);
        assert!(class.is_end_to_end());
        assert!(!class.operator_can_read());
    }

    #[test]
    fn m19_external_with_local_key_is_pgp_end_to_end() {
        let pgp = decide_pgp_send(Some("abcd 1234"), None);
        let class = classify_outbound_send(false, &pgp, false);
        assert_eq!(
            class,
            MailEncryptionClass::ExternalPgpEndToEnd {
                source: PgpKeySource::LocalKeyring
            }
        );
        assert!(class.is_end_to_end());
        assert!(!class.operator_can_read());
    }

    #[test]
    fn m19_external_with_wkd_key_is_pgp_end_to_end() {
        let pgp = decide_pgp_send(None, Some("ffff0000"));
        let class = classify_outbound_send(false, &pgp, false);
        assert_eq!(
            class,
            MailEncryptionClass::ExternalPgpEndToEnd {
                source: PgpKeySource::WebKeyDirectory
            }
        );
        assert!(class.is_end_to_end());
    }

    #[test]
    fn m19_external_no_key_with_portal_password_is_portal_not_e2ee() {
        let class = classify_outbound_send(
            false,
            &PgpSendDecision::SendUnencryptedNoKey,
            true,
        );
        assert_eq!(class, MailEncryptionClass::PasswordProtectedPortal);
        // Sealed under the recipient password: the operator
        // holds ciphertext only — but a shared-secret portal
        // is never labeled end-to-end encrypted.
        assert!(!class.is_end_to_end());
        assert!(!class.operator_can_read());
    }

    #[test]
    fn m19_external_no_key_no_portal_is_transport_only_and_honest() {
        let class = classify_outbound_send(
            false,
            &PgpSendDecision::SendUnencryptedNoKey,
            false,
        );
        assert_eq!(class, MailEncryptionClass::TransportTlsOnly);
        assert!(!class.is_end_to_end());
        assert!(class.operator_can_read());
        assert!(!class.label().contains("End-to-end encrypted"));
    }

    #[test]
    fn m19_pgp_key_beats_portal_fallback() {
        let pgp = decide_pgp_send(Some("abcd1234"), None);
        let class = classify_outbound_send(false, &pgp, true);
        assert_eq!(
            class,
            MailEncryptionClass::ExternalPgpEndToEnd {
                source: PgpKeySource::LocalKeyring
            }
        );
    }

    #[test]
    fn m19_stored_mail_protection_is_honest_about_the_operator() {
        // PGP ciphertext: nobody without the private key reads it.
        let pgp = classify_stored_mail(true, true);
        assert_eq!(pgp, StoredMailProtection::PgpCiphertext);
        assert!(!pgp.operator_can_read());
        // LUKS alone protects a stolen disk, not against the
        // operator of the running server — never zero-access.
        let luks = classify_stored_mail(false, true);
        assert_eq!(luks, StoredMailProtection::DiskEncryptedPlaintext);
        assert!(luks.operator_can_read());
        let plain = classify_stored_mail(false, false);
        assert_eq!(plain, StoredMailProtection::Plaintext);
        assert!(plain.operator_can_read());
    }

    #[test]
    fn m123_protocols_carry_their_standard_tls_ports() {
        assert_eq!(MailProtocol::SmtpSubmission.tls_port(), 465);
        assert_eq!(MailProtocol::SmtpRelay.tls_port(), 25);
        assert_eq!(MailProtocol::Imap.tls_port(), 993);
        assert_eq!(MailProtocol::Pop3.tls_port(), 995);
        assert_eq!(MailProtocol::Jmap.tls_port(), 443);
        // Every client protocol requires TLS; relay alone is
        // opportunistic-STARTTLS by design.
        assert!(MailProtocol::Imap.client_requires_tls());
        assert!(MailProtocol::Pop3.client_requires_tls());
        assert!(MailProtocol::Jmap.client_requires_tls());
        assert!(!MailProtocol::SmtpRelay.client_requires_tls());
    }

    #[test]
    fn m123_full_native_profile_advertises_every_client_protocol() {
        let access = ProtocolAccess::full_native("mail.example.com");
        let profile = client_access_profile(&access);
        // Submission + IMAP + POP3 + JMAP; relay is never a
        // client endpoint.
        assert_eq!(profile.endpoints.len(), 4);
        assert!(profile
            .endpoints
            .iter()
            .any(|e| e.protocol == MailProtocol::Pop3));
        assert!(profile
            .endpoints
            .iter()
            .any(|e| e.protocol == MailProtocol::Jmap));
        assert!(profile
            .endpoints
            .iter()
            .all(|e| e.hostname == "mail.example.com" && e.tls_required));
    }

    #[test]
    fn m123_profile_needs_no_bridge_and_uses_the_account_credential() {
        // The M-3 honesty fields, as data: no shim exists,
        // and the credential is the account credential —
        // never a generated per-machine Bridge password.
        let profile =
            client_access_profile(&ProtocolAccess::full_native("mail.example.com"));
        assert!(!profile.bridge_required);
        assert_eq!(profile.credential, "account");
    }

    #[test]
    fn m123_disabled_protocols_are_absent_and_refused() {
        let mut access = ProtocolAccess::full_native("mail.example.com");
        access.pop3 = false;
        let profile = client_access_profile(&access);
        assert_eq!(profile.endpoints.len(), 3);
        assert_eq!(
            decide_client_access(&access, MailProtocol::Pop3, true, true),
            Err(ClientAccessRefusal::ProtocolDisabled)
        );
    }

    #[test]
    fn m123_validation_refuses_empty_host_nothing_served_and_plaintext() {
        let mut access = ProtocolAccess::full_native("  ");
        assert_eq!(
            validate_protocol_access(&access),
            Err(ProtocolAccessError::EmptyHostname)
        );
        access = ProtocolAccess {
            hostname: "mail.example.com".to_string(),
            smtp_submission: false,
            smtp_relay: false,
            imap: false,
            pop3: false,
            jmap: false,
            enforce_tls: true,
        };
        assert_eq!(
            validate_protocol_access(&access),
            Err(ProtocolAccessError::NoProtocolEnabled)
        );
        access = ProtocolAccess::full_native("mail.example.com");
        access.enforce_tls = false;
        assert_eq!(
            validate_protocol_access(&access),
            Err(ProtocolAccessError::TlsNotEnforced)
        );
        assert_eq!(
            validate_protocol_access(&ProtocolAccess::full_native(
                "mail.example.com"
            )),
            Ok(())
        );
    }

    #[test]
    fn m123_plaintext_session_is_refused_before_authentication() {
        let access = ProtocolAccess::full_native("mail.example.com");
        // No TLS: refused as TlsRequired even when the
        // session is also unauthenticated — no credential is
        // ever solicited on a plaintext session.
        assert_eq!(
            decide_client_access(&access, MailProtocol::Imap, false, false),
            Err(ClientAccessRefusal::TlsRequired)
        );
    }

    #[test]
    fn m123_authenticated_tls_session_is_admitted_and_relay_is_not_a_client() {
        let access = ProtocolAccess::full_native("mail.example.com");
        assert_eq!(
            decide_client_access(&access, MailProtocol::Jmap, true, false),
            Err(ClientAccessRefusal::AuthenticationRequired)
        );
        assert_eq!(
            decide_client_access(&access, MailProtocol::Imap, true, true),
            Ok(())
        );
        // Relay is server-to-server: never admitted as a
        // client session, however it presents.
        assert_eq!(
            decide_client_access(&access, MailProtocol::SmtpRelay, true, true),
            Err(ClientAccessRefusal::ProtocolDisabled)
        );
    }
}
